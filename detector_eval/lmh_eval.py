#!/usr/bin/env python3
"""Evaluate llm-malware-hunter's YARA rules on the frozen corpus.

Inputs (frozen, sha256 recorded in corpus/FROZEN.txt):
  corpus/files/<sha256>.<ext>        27 AI-integrated samples + 151 ordinary malware
  clean_pe/**.exe|dll|...            189 clean PE files (arm C control)
  corpus/armB_eval.json              family labels + paper arm A/B per-sample verdicts
  corpus/armC_clean_pe.json          per-clean-PE CAIRN rule hits (arm A reference)
  corpus/armA_results.json           per-AI-sample CAIRN rule hits (arm A reference)
  corpus/armB_features_clean.json    frozen feature rows (arm B reference)

Detector under test: rules/ai_runtime_malware.yar, snapshot of
https://github.com/fouadbehtaher/llm-malware-hunter at the commit in
rules/PROVENANCE.txt.

Two scans per Android sample:
  raw       the .apk bytes as they sit on disk (what a file-level scanner sees)
  expanded  each zip entry's decompressed bytes (does the rule's content exist
            anywhere inside the package at all)
The 151 control and 189 clean PE files are scanned raw, matching how arms A/B
read them.

Static only: files are read, never executed; nothing is uploaded.

Usage: python3 lmh_eval.py [--out results_lmh.json]
"""
import argparse
import hashlib
import json
import math
import os
import sys
import zipfile

import yara

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)                      # /downloads/llmhunter
CORPUS = os.path.join(BASE, "corpus")
FILES = os.path.join(CORPUS, "files")
CLEAN_PE = os.path.join(BASE, "clean_pe")
RULES = os.path.join(HERE, "rules", "ai_runtime_malware.yar")
CAIRN_NAMES = os.path.join(BASE, "cairn_rule_names.txt")

def promptspy_hashes():
    per = json.load(open(os.path.join(CORPUS, "armB_eval.json")))["per_sample"]
    return sorted(h for h, v in per.items() if v["family"] == "PromptSpy")


def find_sample(h):
    for name in os.listdir(FILES):
        if name.startswith(h):
            return os.path.join(FILES, name)
    raise SystemExit(f"missing corpus file for {h}")


def scan_raw(rules, path):
    try:
        return sorted(m.rule for m in rules.match(path))
    except yara.Error as exc:
        return [f"ERROR: {exc}"]


def scan_apk_expanded(rules, path):
    """Match each decompressed zip entry separately; report entry-level hits."""
    hits = {}
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.file_size == 0:
                continue
            try:
                data = zf.read(info)
            except Exception as exc:              # corrupt entry, encrypted, ...
                hits[info.filename] = [f"READ_ERROR: {exc}"]
                continue
            try:
                m = rules.match(data=data)
            except yara.Error as exc:
                hits[info.filename] = [f"ERROR: {exc}"]
                continue
            if m:
                hits[info.filename] = sorted(x.rule for x in m)
    return hits


def scan_package(rules, path):
    """Match once over the concatenated decompressed bytes of the package.

    An APK splits its evidence across files: classes.dex carries the
    Accessibility/MediaProjection surface, lib/*/lib*.so carries the VNC server.
    A per-file rule can never see both, so Android rules are evaluated at
    package level.
    """
    blob = b""
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.file_size:
                try:
                    blob += zf.read(info) + b"\x00"
                except Exception:
                    pass
    try:
        return sorted(m.rule for m in rules.match(data=blob))
    except yara.Error as exc:
        return [f"ERROR: {exc}"]


def arm_a_allowed():
    """The 38-rule universe and the admissible subset, as in armb_eval.py."""
    universe = [l.strip() for l in open(CAIRN_NAMES) if l.strip()]
    pe = json.load(open(os.path.join(CORPUS, "armC_clean_pe.json")))
    pe_hits = {}
    for r in pe.values():
        for h in r.get("hits", []):
            pe_hits[h] = pe_hits.get(h, 0) + 1
    cap = max(int(math.floor(0.01 * len(pe))), 1)
    allowed = {r for r in universe if pe_hits.get(r, 0) <= cap}
    return universe, allowed, pe_hits, cap, len(pe)


def arm_b_control_fpr(held_out_family="PromptSpy"):
    """Recompute arm B's false-positive rate on the 151 control at its 1%
    clean-PE operating point, using the published procedure (fit on every row
    except the held-out family, threshold at 1% of clean PE)."""
    import numpy as np
    from sklearn.linear_model import LogisticRegression

    gram = [f"{p}_{c}" for p in ("n", "u")
            for c in ("runtime", "endpoint", "role", "schema", "framing")]
    rows = json.load(open(os.path.join(CORPUS, "armB_features_pe.json")))
    for h, r in json.load(open(os.path.join(CORPUS, "armB_features_clean.json"))).items():
        rows.setdefault(h, r)
    pe = json.load(open(os.path.join(CORPUS, "armC_clean_pe.json")))
    per = json.load(open(os.path.join(CORPUS, "armB_eval.json")))["per_sample"]
    fam = {h: v["family"] for h, v in per.items()}

    def X(rs):
        return np.array([[r.get(c, 0.0) for c in gram] for r in rs], dtype=float)

    train = [r for h, r in rows.items()
             if not (r["label"] == "ai" and fam.get(h) == held_out_family)]
    y = np.array([1 if r["label"] == "ai" else 0 for r in train])
    model = LogisticRegression(max_iter=2000, class_weight="balanced",
                               random_state=0)
    model.fit(X(train), y)
    neg = [r for r in rows.values() if r["label"] == "clean_pe"]
    s = np.sort(model.decision_function(X(neg)))
    thr = float(s[-max(int(math.floor(0.01 * len(s))), 1)])
    ctrl = [r for r in rows.values() if r["label"] == "control"]
    flagged = int((model.decision_function(X(ctrl)) > thr).sum())
    return flagged, len(ctrl), thr



def rule_strings():
    """{rule: [string literals]} parsed from each rule's strings: section."""
    import re
    src = open(RULES).read()
    out = {}
    for block in re.split(r"^rule\s+", src, flags=re.M)[1:]:
        name = re.match(r"([A-Za-z0-9_]+)", block).group(1)
        sec = block.split("strings:", 1)[1].split("condition:", 1)[0]
        lits = re.findall(r'\$[A-Za-z0-9_]+\s*=\s*"((?:[^"\\]|\\.)*)"', sec)
        out[name] = lits
    return out


def read_all_bytes(path):
    """Whole file, or every decompressed zip entry if it is a zip container."""
    if zipfile.is_zipfile(path):
        chunks = []
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.file_size:
                    try:
                        chunks.append(zf.read(info))
                    except Exception:
                        pass
        return chunks
    return [open(path, "rb").read()]


def string_presence(sets):
    """Per string literal: how many files in each set contain it (case-insensitive
    presence, a diagnostic of why a rule can or cannot fire)."""
    rs = rule_strings()
    keys = [(f"{rule}::{lit}", lit.lower().encode("utf-8", "ignore"))
            for rule, lits in rs.items() for lit in lits]
    res = {k: {label: 0 for label in sets} for k, _ in keys}
    for label, paths in sets.items():
        for p in paths:
            try:
                chunks = read_all_bytes(p)
            except Exception:
                continue
            blob = b"\x00".join(c.lower() for c in chunks)
            for k, lit in keys:
                if lit in blob:
                    res[k][label] += 1
            del blob
    return res


def scan_all_ai(rules):
    """Every AI-corpus sample, by family: raw and expanded."""
    per = json.load(open(os.path.join(CORPUS, "armB_eval.json")))["per_sample"]
    out = {}
    for h, v in sorted(per.items()):
        p = find_sample(h)
        raw = scan_raw(rules, p)
        is_zip = zipfile.is_zipfile(p)
        exp = scan_apk_expanded(rules, p) if is_zip else {}
        exp_rules = sorted({r for rs in exp.values() for r in rs})
        pkg = scan_package(rules, p) if is_zip else raw
        out[h] = {"family": v["family"], "raw_rules": raw,
                  "expanded_rules": exp_rules, "package_rules": pkg}
    return out


def self_test(rules):
    """The detector's own fixtures: four family mimics must fire, the benign
    corpus must stay silent. Proves the harness and the rules actually work."""
    mimic_dir = os.path.join(BASE, "..", "lmh", "mimic")
    benign_dir = os.path.join(BASE, "..", "lmh", "harness", "benign_corpus")
    mim = {}
    for name in sorted(os.listdir(mimic_dir)):
        mim[name] = scan_raw(rules, os.path.join(mimic_dir, name))
    ben = {}
    for name in sorted(os.listdir(benign_dir)):
        ben[name] = scan_raw(rules, os.path.join(benign_dir, name))
    return {"mimics": mim, "benign": ben}


def main():
    global RULES
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results_lmh.json"))
    ap.add_argument("--rules", default=RULES, help="YARA rule file to evaluate")
    args = ap.parse_args()
    RULES = args.rules

    PROMPTSPY = promptspy_hashes()
    rules = yara.compile(filepath=RULES)
    import re
    rule_names = sorted(set(re.findall(r"^rule\s+([A-Za-z0-9_]+)",
                                       open(RULES).read(), re.M)))

    feat = json.load(open(os.path.join(CORPUS, "armB_features_clean.json")))
    control = sorted(h for h, v in feat.items() if v["label"] == "control")
    clean_pe_paths = sorted(
        json.load(open(os.path.join(CORPUS, "armC_clean_pe.json"))).keys())

    out = {"detector": {"rules_file": os.path.basename(RULES),
                        "repo": "fouadbehtaher/llm-malware-hunter",
                        "rules_sha256": hashlib.sha256(
                            open(RULES, "rb").read()).hexdigest(),
                        "rule_names": rule_names},
           "promptspy": {}, "control": {}, "clean_pe": {}}

    # ---- PromptSpy, raw and expanded -------------------------------------
    ps_raw_flagged = 0
    ps_exp_flagged = 0
    ps_pkg_flagged = 0
    for h in PROMPTSPY:
        p = find_sample(h)
        raw = scan_raw(rules, p)
        exp = scan_apk_expanded(rules, p)
        exp_rules = sorted({r for rs in exp.values() for r in rs})
        pkg = scan_package(rules, p)
        ps_raw_flagged += bool(raw)
        ps_exp_flagged += bool(exp_rules)
        ps_pkg_flagged += bool(pkg)
        out["promptspy"][h] = {"path": os.path.relpath(p, BASE),
                               "size": os.path.getsize(p),
                               "raw_rules": raw,
                               "expanded_rules": exp_rules,
                               "package_rules": pkg,
                               "expanded_entries": {k: v for k, v in exp.items() if v}}

    # ---- control and clean PE, raw ---------------------------------------
    def scan_set(hashes_or_paths, label, resolve):
        flagged = 0
        per_rule = {}
        for item in hashes_or_paths:
            p = resolve(item)
            m = scan_raw(rules, p)
            if m:
                flagged += 1
            for r in m:
                per_rule[r] = per_rule.get(r, 0) + 1
        return flagged, len(hashes_or_paths), per_rule

    ctrl_flagged, ctrl_n, ctrl_rules = scan_set(control, "control", find_sample)
    pe_flagged, pe_n, pe_rules = scan_set(
        clean_pe_paths, "clean_pe", lambda k: os.path.join(BASE, k))
    out["control"] = {"n": ctrl_n, "flagged": ctrl_flagged, "per_rule": ctrl_rules}
    out["clean_pe"] = {"n": pe_n, "flagged": pe_flagged, "per_rule": pe_rules}
    out["promptspy_summary"] = {"n": len(PROMPTSPY),
                                "raw_flagged": ps_raw_flagged,
                                "expanded_flagged": ps_exp_flagged,
                                "package_flagged": ps_pkg_flagged}

    # ---- paper reference numbers on the same sets ------------------------
    universe, allowed, pe_hits, cap, n_pe = arm_a_allowed()
    arma = json.load(open(os.path.join(CORPUS, "armA_results.json")))
    per = json.load(open(os.path.join(CORPUS, "armB_eval.json")))["per_sample"]
    a_ps = sum(1 for h in PROMPTSPY
               if set(arma.get(h, {}).get("hits", [])) & allowed)
    b_ps = sum(1 for h in PROMPTSPY if per[h]["B"])
    a_ctrl = sum(1 for h in control
                 if set(arma.get(h, {}).get("hits", [])) & allowed)
    a_ctrl_raw = sum(1 for h in control if arma.get(h, {}).get("hits"))
    a_pe = sum(1 for r in json.load(
        open(os.path.join(CORPUS, "armC_clean_pe.json"))).values()
        if set(r.get("hits", [])) & allowed)
    b_ctrl_flagged, b_ctrl_n, b_thr = arm_b_control_fpr()
    out["paper_reference"] = {
        "armA": {"promptspy": a_ps, "promptspy_n": len(PROMPTSPY),
                 "control": a_ctrl, "control_any_rule": a_ctrl_raw,
                 "control_n": len(control),
                 "clean_pe": a_pe, "clean_pe_n": n_pe,
                 "admissible_rules": len(allowed), "universe": len(universe),
                 "pe_budget": cap},
        "armB": {"promptspy": b_ps, "promptspy_n": len(PROMPTSPY),
                 "control": b_ctrl_flagged, "control_n": b_ctrl_n,
                 "thr": b_thr},
    }

    out["self_test"] = self_test(rules)
    out["all_ai"] = scan_all_ai(rules)
    out["string_presence"] = string_presence({
        "promptspy": [find_sample(h) for h in PROMPTSPY],
        "ai_other": [find_sample(h) for h, v in
                     json.load(open(os.path.join(CORPUS, "armB_eval.json")))["per_sample"].items()
                     if v["family"] != "PromptSpy"],
        "control": [find_sample(h) for h in control],
        "clean_pe": [os.path.join(BASE, k) for k in clean_pe_paths],
    })

    json.dump(out, open(args.out, "w"), indent=1)
    print(json.dumps(out["promptspy_summary"]))
    print(json.dumps(out["control"]))
    print(json.dumps(out["clean_pe"]))
    print(json.dumps(out["paper_reference"], indent=1))
    print("self_test:", json.dumps(out["self_test"]))
    fam_hits = {}
    for h, v in out["all_ai"].items():
        fam_hits.setdefault(v["family"], [0, 0])
        fam_hits[v["family"]][1] += 1
        if v["raw_rules"] or v["expanded_rules"] or v.get("package_rules"):
            fam_hits[v["family"]][0] += 1
    print("all_ai flagged by family:", json.dumps(fam_hits))
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
