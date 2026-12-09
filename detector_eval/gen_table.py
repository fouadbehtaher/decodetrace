#!/usr/bin/env python3
"""Render TABLE.md from results_lmh.json + class_coverage.json (numbers only)."""
import json, hashlib, os

HERE = os.path.dirname(os.path.abspath(__file__))
d = json.load(open(os.path.join(HERE, "results_lmh.json")))
cc = json.load(open(os.path.join(HERE, "class_coverage.json")))
pr = d["paper_reference"]
ps, ctrl, pe = d["promptspy_summary"], d["control"], d["clean_pe"]

fam = {}
for h, v in d["all_ai"].items():
    r = fam.setdefault(v["family"], {"lmh": 0, "n": 0})
    r["n"] += 1
    r["lmh"] += bool(v["raw_rules"] or v["expanded_rules"])
per = json.load(open(os.path.join(HERE, "..", "corpus", "armB_eval.json")))["per_sample"]
for h, v in per.items():
    r = fam.setdefault(v["family"], {"lmh": 0, "n": 0})
    r.setdefault("A", 0); r.setdefault("B", 0)
    r["A"] += int(v["A"]); r["B"] += int(v["B"])
tot_lmh = sum(r["lmh"] for r in fam.values())
tot_a = sum(r.get("A", 0) for r in fam.values())
tot_b = sum(r.get("B", 0) for r in fam.values())
n_ai = sum(r["n"] for r in fam.values())

def pct(k, n):
    return f"{100*k/n:.1f}%"

L = []
L.append("# llm-malware-hunter against the frozen corpus")
L.append("")
L.append(f"Detector: `ai_runtime_malware.yar`, sha256 `{d['detector']['rules_sha256']}` "
         f"({len(d['detector']['rule_names'])} rules), snapshot of "
         "github.com/fouadbehtaher/llm-malware-hunter at commit "
         "`e756bdda6c9da3d6a3d67afd318013b2ef81278d` (2026-12-05).")
L.append("")
L.append("Corpus: the same frozen files used by the paper (hashes in "
         "`corpus/FROZEN.txt`): 27 AI-integrated samples, 151 ordinary malware, "
         "189 clean PE files. Static reads only; nothing executed, nothing uploaded.")
L.append("")
L.append("## 1. The three sets the paper's operating point is defined on")
L.append("")
L.append("| Detector | PromptSpy (n=6) | ordinary malware (n=151) | clean PE (n=189) |")
L.append("| --- | --- | --- | --- |")
L.append(f"| llm-malware-hunter, 4 YARA rules | {ps['raw_flagged']}/6 "
         f"({pct(ps['raw_flagged'],6)}) | {ctrl['flagged']}/151 (0.0%) | {pe['flagged']}/189 (0.0%) |")
L.append(f"| paper arm A, 38 stock CAIRN rules at the 1% clean-PE budget "
         f"({pr['armA']['admissible_rules']} admissible) | "
         f"{pr['armA']['promptspy']}/6 | {pr['armA']['control']}/151 "
         f"({pr['armA']['control_any_rule']}/151 with all 38 rules) | "
         f"{pr['armA']['clean_pe']}/189 |")
L.append(f"| paper arm B, fitted, 1% clean-PE operating point | "
         f"{pr['armB']['promptspy']}/6 | {pr['armB']['control']}/151 | 1% by construction |")
L.append("")
L.append("PromptSpy is zero for all three detectors: this family is a blind spot, "
         "not a win for any of them. What separates them is what they do on the "
         "other families below.")
L.append("")
L.append("## 2. Every family in the AI corpus (n=27)")
L.append("")
L.append("| Family | n | llm-malware-hunter | arm A | arm B |")
L.append("| --- | --- | --- | --- | --- |")
for f in sorted(fam, key=lambda x: (-fam[x]["n"], x)):
    r = fam[f]
    L.append(f"| {f} | {r['n']} | {r['lmh']} | {r.get('A',0)} | {r.get('B',0)} |")
L.append(f"| **total** | **{n_ai}** | **{tot_lmh} ({pct(tot_lmh,n_ai)})** | "
         f"**{tot_a} ({pct(tot_a,n_ai)})** | **{tot_b} ({pct(tot_b,n_ai)})** |")
L.append("")
L.append("The PromptLock rule is named for the family and catches 0 of the 7 real "
         "PromptLock samples; arm A catches 7 of 7. The two hits llm-malware-hunter "
         "does make are CLOSEDQUORUM samples caught by the generic "
         "`LLM_API_And_Injection_Combo` and `PromptLock_Indicators` rules.")
L.append("")
L.append("## 3. Why it stays silent: which indicator class fails")
L.append("")
L.append("Per rule, how many files in the set contain at least one string of each "
         "class the condition names (case sensitivity as the rule declares it).")
L.append("")
for label, title in (("promptspy", "PromptSpy (n=6, Android APKs, decompressed entries searched)"),
                     ("promptlock", "PromptLock (n=7, real samples)")):
    L.append(f"**{title}**")
    L.append("")
    L.append("| Rule | class coverage | fires |")
    L.append("| --- | --- | --- |")
    for rule, rec in cc[label].items():
        cov = ", ".join(f"{k} {v}/{rec['n']}" for k, v in rec["class_hits"].items())
        L.append(f"| {rule} | {cov} | {rec['fire']}/{rec['n']} |")
    L.append("")
L.append("On PromptSpy the endpoint class and the Windows injection class are "
         "absent from every package, so no combination can fire. On PromptLock the "
         "endpoint class and the prompt class are present in all 7; the "
         "script-engine class is present in none, and that single missing class is "
         "the whole difference between 0/7 and 7/7.")
L.append("")
L.append("## 4. Harness validation")
L.append("")
st = d["self_test"]
L.append(f"- The detector's own fixtures still fire: "
         f"{', '.join(f'{k} -> {v[0]}' for k, v in st['mimics'].items() if v)}.")
L.append(f"- Its benign fixtures stay silent: "
         f"{len(st['benign'])} of {len(st['benign'])} with zero matches.")
L.append("- The hand-evaluated class conditions were cross-checked against YARA's "
         "own verdicts on all 27 AI samples: 0 disagreements.")
L.append("")
L.append("## 5. Limits")
L.append("")
L.append("- Only the four file-level YARA rules were tested. The repo's Sigma rule "
         "needs process-creation telemetry and cannot be evaluated by scanning "
         "files.")
L.append("- The Android samples were scanned twice: as raw `.apk` bytes and with "
         "every decompressed entry searched separately. The second is generous to "
         "the detector (any string anywhere in the package counts) and it also "
         "returns 0/6.")
L.append("- One snapshot of the rules, one corpus, no tuning. This measures the "
         "published rules as they are, which is the point: they are indicator "
         "rules built from vendor reports, and the real samples do not carry the "
         "indicators.")
L.append("- A detector that fires on nothing has a 0% false-positive rate for the "
         "wrong reason. On this corpus llm-malware-hunter is silent, not specific: "
         "0% FPR and 0/6 TPR on PromptSpy is no discrimination at all.")
L.append("")
L.append("## 6. Reproduce")
L.append("")
L.append("```")
L.append("python3 lmh_eval.py        # scans, writes results_lmh.json")
L.append("python3 diag_classes.py    # class coverage, cross-checked against YARA")
L.append("python3 gen_table.py       # renders this table")
L.append("```")
open(os.path.join(HERE, "TABLE.md"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
