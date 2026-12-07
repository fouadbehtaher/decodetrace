#!/usr/bin/env python3
"""Regression tests for arm A's operating point.

Run: python3 tests/test_operating_point.py   (exit 0 = pass)

The bug these exist for: armb_eval.py built the admissible rule set by iterating
over the rules that fired on a clean PE file, so every rule that never fired was
dropped instead of kept. Arm A then had no admissible rules and was reported as
0/27 at the 1% operating point, which is what v1.2.0 published.

Works in both layouts: the working directory with corpus/ and the module at the
top level, and the repository with results/ and the module under instrument/.
"""
import json
import os
import sys
from math import comb

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def first(*paths):
    for p in paths:
        if os.path.exists(p):
            return p
    raise SystemExit(f"none of these exist: {paths}")


MODDIR = os.path.dirname(first(os.path.join(ROOT, "armb_eval.py"),
                              os.path.join(ROOT, "instrument", "armb_eval.py")))
ART = first(os.path.join(ROOT, "corpus"), os.path.join(ROOT, "results"))
NAMES = first(os.path.join(MODDIR, "cairn_rule_names.txt"),
              os.path.join(ROOT, "cairn_rule_names.txt"))

sys.path.insert(0, MODDIR)
os.chdir(MODDIR)

from armb_eval import admissible, rule_universe  # noqa: E402

fails = []


def check(name, cond, detail=""):
    if cond:
        print(f"PASS  {name}")
    else:
        print(f"FAIL  {name}  {detail}")
        fails.append(name)


# 1. The unit case. R1 is over budget; R2 and R3 are silent on clean PE and must
#    both be admissible. The old code returned an empty set here.
check("silent rules are admissible",
      admissible(["R1", "R2", "R3"], {"R1": 5}, 1) == {"R2", "R3"},
      admissible(["R1", "R2", "R3"], {"R1": 5}, 1))
check("a rule exactly at the budget is admissible",
      admissible(["R1"], {"R1": 1}, 1) == {"R1"})
check("a rule one over the budget is excluded",
      admissible(["R1"], {"R1": 2}, 1) == set())

# 2. The rule universe is the published 38, not the 12 that fired somewhere.
universe = rule_universe(NAMES)
check("rule universe is 38", len(universe) == 38, len(universe))

# 3. Golden numbers from the frozen artifacts.
pe = json.load(open(os.path.join(ART, "armC_clean_pe.json")))
arma = json.load(open(os.path.join(ART, "armA_results.json")))
ev = json.load(open(os.path.join(ART, "armB_eval.json")))
pe_hits = {}
for r in pe.values():
    for h in r.get("hits", []):
        pe_hits[h] = pe_hits.get(h, 0) + 1
cap = max(int(0.01 * len(pe)), 1)
allowed = admissible(universe, pe_hits, cap)
check("clean PE is 189 files", len(pe) == 189, len(pe))
check("budget is one false positive", cap == 1, cap)
check("36 of 38 rules admissible", len(allowed) == 36, len(allowed))

ai = {h: r for h, r in arma.items() if r["label"] == "ai"}
a_hit = {h: bool(set(r.get("hits", [])) & allowed) for h, r in ai.items()}
check("arm A detects 10 of 27", sum(a_hit.values()) == 10, sum(a_hit.values()))

B = {h: ev["per_sample"][h]["B"] for h in ai if h in ev["per_sample"]}
check("arm B detects 13 of 27", sum(B.values()) == 13, sum(B.values()))
a_only = sum(1 for h in B if a_hit[h] and not B[h])
b_only = sum(1 for h in B if B[h] and not a_hit[h])
m = a_only + b_only
p = min(1.0, 2 * sum(comb(m, i) for i in range(min(a_only, b_only) + 1)) / 2 ** m) if m else 1.0
check("A only 0, B only 3", (a_only, b_only) == (0, 3), (a_only, b_only))
check("exact McNemar p is 0.25", abs(p - 0.25) < 1e-9, p)

# 4. The stored artifacts must agree with the recomputation, so a stale
#    armB_eval.json cannot pass silently.
check("armB_eval.json armA_tpr matches",
      abs(ev["armA_tpr"] - sum(a_hit.values()) / len(ai)) < 1e-9,
      (ev["armA_tpr"], sum(a_hit.values()) / len(ai)))
check("armB_eval.json mcnemar_p matches", abs(ev["mcnemar_p"] - p) < 1e-9, (ev["mcnemar_p"], p))

print()
if fails:
    print(f"{len(fails)} check(s) failed: {fails}")
    sys.exit(1)
print("all checks passed")
