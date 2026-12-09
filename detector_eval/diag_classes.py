#!/usr/bin/env python3
"""Why each rule does or does not fire: per-string-class coverage per set.

Reuses lmh_eval's corpus lists. For each rule, splits its strings into the
classes its condition names ($ep*, $g*, $p*, ...) and counts how many files in
each set contain at least one string of each class. Case sensitivity follows the
rule: a string declared `nocase` is matched case-insensitively, everything else
case-sensitively, so the class counts agree with YARA's own matching.

The condition shape is then evaluated by hand and cross-checked against the
verdicts YARA actually returned, so a disagreement shows up instead of being
silently explained away.
"""
import json
import os
import re

import lmh_eval as L

CLASSES = {
    "MALW_VOLTA_AUTODOXER_Indicators": ["ep", "g", "p"],
    "MALW_PromptLock_Indicators": ["llm", "ps", "pr"],
    "MALW_LAMEHUG_Indicators": ["hf", "c", "p"],
    "MALW_LLM_API_And_Injection_Combo": ["api", "inj"],
}


def parse_rules():
    """{rule: {class: [(literal, nocase_bool), ...]}} from the rule source."""
    src = open(L.RULES).read()
    out = {}
    for block in re.split(r"^rule\s+", src, flags=re.M)[1:]:
        name = re.match(r"([A-Za-z0-9_]+)", block).group(1)
        sec = block.split("strings:", 1)[1].split("condition:", 1)[0]
        cm = {c: [] for c in CLASSES[name]}
        for line in sec.strip().splitlines():
            m = re.match(r'\s*\$([A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\.)*)"(.*)$', line)
            if not m:
                continue
            var, lit, mods = m.group(1), m.group(2), m.group(3)
            cls = re.match(r"([a-z]+)", var)
            if not cls or cls.group(1) not in cm:
                continue
            cm[cls.group(1)].append((lit.replace('\\"', '"'), "nocase" in mods))
        out[name] = cm
    return out


def evaluate(cm, raw_chunks):
    """{class: any_match} and the number of distinct inj strings matched."""
    blob_cs = b"\x00".join(raw_chunks)
    blob_ci = blob_cs.lower()
    sat, counts = {}, {}
    for cls, lits in cm.items():
        hits = 0
        for lit, nocase in lits:
            needle = lit.encode("utf-8", "ignore")
            if (needle.lower() in blob_ci) if nocase else (needle in blob_cs):
                hits += 1
        sat[cls] = hits > 0
        counts[cls] = hits
    return sat, counts


def fires(rule, sat, counts):
    if rule == "MALW_LLM_API_And_Injection_Combo":
        return sat["api"] and counts["inj"] >= 2
    return all(sat.values())


def main():
    rules = parse_rules()
    per = json.load(open(os.path.join(L.CORPUS, "armB_eval.json")))["per_sample"]
    feat = json.load(open(os.path.join(L.CORPUS, "armB_features_clean.json")))
    clean_pe = sorted(json.load(open(os.path.join(L.CORPUS, "armC_clean_pe.json"))).keys())
    yara_verdicts = json.load(open(os.path.join(L.HERE, "results_lmh.json")))

    sets = {
        "promptspy": [L.find_sample(h) for h, v in per.items() if v["family"] == "PromptSpy"],
        "promptlock": [L.find_sample(h) for h, v in per.items() if v["family"] == "PromptLock"],
        "other_ai": [L.find_sample(h) for h, v in per.items()
                     if v["family"] not in ("PromptSpy", "PromptLock")],
        "control": [L.find_sample(h) for h, v in feat.items() if v["label"] == "control"],
        "clean_pe": [os.path.join(L.BASE, k) for k in clean_pe],
    }
    out = {label: {rule: {"n": 0, "class_hits": {}, "fire": 0, "yara_fire": 0}
                   for rule in rules} for label in sets}
    mismatches = []
    for label, paths in sets.items():
        for p in paths:
            try:
                chunks = L.read_all_bytes(p)
            except Exception:
                continue
            for rule, cm in rules.items():
                rec = out[label][rule]
                rec["n"] += 1
                sat, counts = evaluate(cm, chunks)
                mine = fires(rule, sat, counts)
                rec["fire"] += bool(mine)
                for cls, v in sat.items():
                    rec["class_hits"][cls] = rec["class_hits"].get(cls, 0) + bool(v)
                # YARA's own verdict for this file, when we have it
                if label in ("promptspy",):
                    pass
                if label == "control":
                    rec["yara_fire"] = yara_verdicts["control"]["flagged"]
                if label == "clean_pe":
                    rec["yara_fire"] = yara_verdicts["clean_pe"]["flagged"]
    # per-sample cross-check on the 27 AI samples
    for h, v in yara_verdicts["all_ai"].items():
        fam = v["family"]
        label = ("promptspy" if fam == "PromptSpy" else
                 "promptlock" if fam == "PromptLock" else "other_ai")
        p = L.find_sample(h)
        chunks = L.read_all_bytes(p)
        for rule, cm in rules.items():
            sat, counts = evaluate(cm, chunks)
            mine = fires(rule, sat, counts)
            theirs = rule in v["raw_rules"] or rule in v["expanded_rules"]
            if mine != theirs:
                mismatches.append({"file": h[:12], "family": fam, "rule": rule,
                                   "mine": mine, "yara": theirs, "classes": sat})
    json.dump(out, open(os.path.join(L.HERE, "class_coverage.json"), "w"), indent=1)
    print("cross-check mismatches vs YARA:", len(mismatches))
    for m in mismatches:
        print(" ", json.dumps(m))
    for label in sets:
        print("==", label)
        for rule, rec in out[label].items():
            print(f"  {rule:38s} n={rec['n']:3d} fire={rec['fire']:2d} "
                  + " ".join(f"{k}={v}" for k, v in rec["class_hits"].items()))


if __name__ == "__main__":
    main()
