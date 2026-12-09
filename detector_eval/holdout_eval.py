#!/usr/bin/env python3
"""Held-out evaluation: identical harness functions, frozen rules, frozen list.

Uses lmh_eval's scan functions unchanged (scan_raw, scan_apk_expanded,
scan_package) so the instrument is the same one that produced the corpus numbers.
The two control sets are the same 151 ordinary malware samples and 189 clean PE
files, scanned again with the same functions, so the false-positive figures stay
comparable.
"""
import hashlib
import json
import os
import zipfile

import yara

import lmh_eval as L

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
HOLDOUT = os.path.join(BASE, "holdout")
RULES = {"v1": os.path.join(HERE, "rules", "ai_runtime_malware.yar"),
         "v2": os.path.join(HERE, "rules", "ai_runtime_malware_v2.yar")}


def verdict(rules, path):
    is_zip = zipfile.is_zipfile(path)
    raw = L.scan_raw(rules, path)
    pkg = L.scan_package(rules, path) if is_zip else raw
    exp = sorted({r for rs in L.scan_apk_expanded(rules, path).values() for r in rs}) \
        if is_zip else []
    return {"raw": raw, "package": pkg, "expanded": exp,
            "flagged": bool(raw or pkg), "container": is_zip}


def main():
    freeze = json.load(open(os.path.join(HOLDOUT, "HOLDOUT_FREEZE.json")))
    log = json.load(open(os.path.join(HOLDOUT, "pull_log_holdout.json")))
    compiled = {k: yara.compile(filepath=v) for k, v in RULES.items()}

    out = {"freeze_sha256": freeze["selected_hashes_sha256"],
           "rules": {k: hashlib.sha256(open(v, "rb").read()).hexdigest()
                     for k, v in RULES.items()},
           "harness_sha256": hashlib.sha256(open(L.__file__, "rb").read()).hexdigest(),
           "holdout": {}, "control": {}, "clean_pe": {}}

    per_family = {}
    for item in freeze["selected"]:
        h = item["sha256"]
        rec = log.get(h, {})
        if not rec.get("verified"):
            out["holdout"][h] = {"error": "not downloaded"}
            continue
        path = os.path.join(HOLDOUT, "files", rec["file"])
        entry = {"file": rec["file"], "size": rec["size"],
                 "signature": item.get("signature"), "tags": item.get("tags"),
                 "file_type": item.get("file_type"), "found_by": item.get("found_by")}
        for k, rules in compiled.items():
            entry[k] = verdict(rules, path)
        out["holdout"][h] = entry
        fam = item.get("signature") or "tagged"
        r = per_family.setdefault(fam, {"n": 0, "v1": 0, "v2": 0})
        r["n"] += 1
        r["v1"] += entry["v1"]["flagged"]
        r["v2"] += entry["v2"]["flagged"]

    feat = json.load(open(os.path.join(L.CORPUS, "armB_features_clean.json")))
    control = sorted(h for h, v in feat.items() if v["label"] == "control")
    clean_pe = sorted(json.load(open(os.path.join(L.CORPUS, "armC_clean_pe.json"))))

    for label, paths in (("control", [L.find_sample(h) for h in control]),
                         ("clean_pe", [os.path.join(L.BASE, k) for k in clean_pe])):
        rec = {}
        for k, rules in compiled.items():
            fired = 0
            hits = {}
            for p in paths:
                m = L.scan_raw(rules, p)
                if m:
                    fired += 1
                for r in m:
                    hits[r] = hits.get(r, 0) + 1
            rec[k] = {"flagged": fired, "n": len(paths), "per_rule": hits}
        out[label] = rec

    n = sum(v["n"] for v in per_family.values())
    out["summary"] = {
        "n": n,
        "v1_flagged": sum(v["v1"] for v in per_family.values()),
        "v2_flagged": sum(v["v2"] for v in per_family.values()),
        "by_family": per_family,
    }
    json.dump(out, open(os.path.join(HERE, "results_holdout.json"), "w"), indent=1)

    print(f"holdout n={n}")
    print(f"  v1 {out['summary']['v1_flagged']}/{n}   v2 {out['summary']['v2_flagged']}/{n}")
    for fam, v in sorted(per_family.items()):
        print(f"  {fam:16s} n={v['n']:2d} v1={v['v1']:2d} v2={v['v2']:2d}")
    for label in ("control", "clean_pe"):
        print(f"  {label}: v1 {out[label]['v1']['flagged']}/{out[label]['v1']['n']} "
              f"v2 {out[label]['v2']['flagged']}/{out[label]['v2']['n']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
