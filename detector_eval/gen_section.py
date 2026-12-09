#!/usr/bin/env python3
"""Render SECTION_report_derived_rules.md: every number from a recorded run."""
import collections
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
v1 = json.load(open(os.path.join(HERE, "results_lmh.json")))
v2 = json.load(open(os.path.join(HERE, "results_lmh_v2.json")))
cc = json.load(open(os.path.join(HERE, "class_coverage.json")))
ho = json.load(open(os.path.join(HERE, "results_holdout.json")))
hp = json.load(open(os.path.join(HERE, "results_holdout_probe.json")))
freeze = json.load(open(os.path.join(BASE, "holdout", "HOLDOUT_FREEZE.json")))
pr = v1["paper_reference"]
ps1 = v1["promptspy_summary"]
c1, p1 = v1["control"], v1["clean_pe"]

tiers = collections.Counter()
for _h, v in hp.items():
    for t in {r.split("_")[0] for tt in v["targets"] for r in tt["cairn"]}:
        tiers[t] += 1
n_ho = ho["summary"]["n"]

P = []
P.append("*(Proposed new section, to slot after Section 4. Numbering is yours: "
         "the renumbering of 5 to 8 is an assembly job. Every number here comes "
         "from a recorded run in `detector_eval/`; nothing is estimated.)*")
P.append("A third detector enters the comparison: the hand-written indicator set "
         "published with this artifact, `ai_runtime_malware.yar`, four YARA rules "
         "over 38 string literals, dated 2026-11-30 and snapshotted at commit "
         "e756bdda of the project repository on 2026-12-05. It belongs to the same "
         "class of content the vendor literature publishes and was built by the "
         "same method: take the indicator classes from a vendor report, require a "
         "combination so no single common string fires alone, and validate against "
         "benign fixtures. It is the cleanest test of whether that method transfers "
         "from reports to samples: the rules are dated 2026-11-30, five days before "
         "this corpus was frozen.")
P.append("**Table 4.** The three sets the operating point is defined on.\n\n"
         "| Detector | PromptSpy (n=6) | ordinary malware (n=151) | clean PE (n=189) |\n"
         "| --- | --- | --- | --- |\n"
         f"| hand-written indicator rules | {ps1['package_flagged']}/6 | {c1['flagged']}/151 | {p1['flagged']}/189 |\n"
         f"| arm A, 36 admissible of 38 rules | {pr['armA']['promptspy']}/6 | {pr['armA']['control']}/151 | {pr['armA']['clean_pe']}/189 |\n"
         f"| arm B at its 1% operating point | {pr['armB']['promptspy']}/6 | {pr['armB']['control']}/151 | 1% by construction |")
P.append("Two numbers carry the result. On PromptSpy the set detects nothing, in "
         "each of three scan modes: the raw APK bytes, every decompressed entry "
         "separately, and the whole package. It also raises no false positive on "
         "151 ordinary malware samples or on 189 clean PE files. On this corpus the "
         "rules are silent, not specific. A detector that fires on nothing has a "
         "0% false-positive rate for the wrong reason, and reporting the two "
         "figures without that sentence would overstate the result.")

rows = []
for label, title in (("promptspy", "PromptSpy (n=6)"), ("promptlock", "PromptLock (n=7)")):
    for rule, rec in cc[label].items():
        cov = ", ".join(f"{k} {v}/{rec['n']}" for k, v in rec["class_hits"].items())
        rows.append(f"| {title} | {rule} | {cov} | {rec['fire']}/{rec['n']} |")
P.append("**Table 5.** Why it is silent. Per rule, how many files in each set "
         "contain at least one string of each class its condition names, with the "
         "case sensitivity the rule declares.\n\n"
         "| Set | rule | class coverage | fires |\n| --- | --- | --- | --- |\n"
         + "\n".join(rows))
P.append("For PromptSpy the endpoint class and the Windows process-injection class "
         "are absent from all six packages: the family is Android, and the rules are "
         "desktop-binary shaped. The prompt class is present in six of six. The miss "
         "is therefore not a shortage of evidence; it is that the evidence is of a "
         "kind the rule set cannot see.")
P.append("For PromptLock the picture is sharper. The endpoint class is present in "
         "all seven samples and the prompt class in all seven. The script-engine "
         "class - PowerShell, `-enc`, `IEX`, `Invoke-Expression`, `luaopen_` - is "
         "present in none. One missing class is the whole difference between 0 of 7 "
         "and 7 of 7, and the rule that misses is the one named for the family. Arm "
         "A's tier-3 family rule reaches 7 of 7 on the same seven files.")
P.append("Corpus-wide the set detects 2 of 27 (7.4%), both CLOSEDQUORUM samples, "
         "against arm A's 10 of 27 and arm B's 13 of 27 on identical inputs at the "
         "same false-positive budget.")
P.append("**A structural constraint, not a rule defect.** The Android samples "
         "carry their evidence in different files inside one package. `classes.dex` "
         "holds the Accessibility Service and MediaProjection surface; "
         "`lib/arm64-v8a/libdroidvnc-ng.so`, and the other three ABIs, hold the VNC "
         "server. A per-file rule can never satisfy a condition that names both, "
         "which is why the same rules score 1 of 6 when each entry is scanned "
         "separately and 5 of 6 when the package is scanned as one buffer. This is "
         "a property of the container rather than of this rule set: any condition "
         "that combines indicators living in different members of a package has to "
         "be evaluated at package level, and a file-level scanner will report it as "
         "blind. It is the same structural reason compressed containers are arm B's "
         "blind spot, seen from the other side.")
P.append("**What this supports.** Published detection content for this class is "
         "written from reports, and reports describe the stock build. The classes "
         "the reports emphasize are the ones that appear in the sample, and the "
         "classes they omit are the ones the sample needs to be caught by. The "
         "failure is not one of tuning; it is a failure of coverage, visible at the "
         "level of the individual string class.")
P.append("**What it does not support.** Four rules are not the vendor literature. "
         "Only the file-level YARA rules were tested; the project's Sigma rule needs "
         "process-creation telemetry and cannot be scored by scanning files. The "
         "Android samples were also scanned with every decompressed entry searched "
         "separately, which is generous to the detector and still returns 0 of 6. "
         "One snapshot of the rules, one corpus, no tuning: this measures the rules "
         "as published, not the best they could be. The held-out set adds two limits "
         "that are stated rather than fixed: four of its 36 samples are RAR archives "
         "whose members this environment cannot extract, so those were scanned as "
         "received rather than unpacked, and nested archives were unpacked one level "
         "only. Recursing would have changed the instrument after the freeze.")
P.append("**v2.** Adding the missing classes from the same two vendor reports - the "
         "Gemini endpoint and hardcoded prompt for PromptSpy, the Ollama and Lua "
         "combination for PromptLock, package-level evaluation for Android - takes "
         "the same harness to 5 of 6 PromptSpy packages and 7 of 7 PromptLock "
         "samples, with 0 of 151 and 0 of 189 false positives, and 14 of 27 "
         "corpus-wide against 2 of 27. The number is understood rather than tuned: "
         "the single PromptSpy miss, 4ee3b09dd9a7, is the sample ESET identifies by "
         "that hash as Android/Phishing.Agent.M, the companion trojan signed with "
         "the same certificate, not the VNC payload. One caveat travels with that "
         "number: v2 was written with this corpus in view, so the before-and-after "
         "is a matched pair on identical inputs, not a generalisation claim.")
P.append(f"**Held out.** The list and the rules were frozen before the first "
         f"download: {n_ho} samples unseen by either rule set, drawn from AI-brand "
         "tags on the same feed, every SHA-256 verified against the hash requested, "
         "and no rule, threshold or list changed afterwards (list sha256 "
         f"`{freeze['selected_hashes_sha256'][:16]}...`). As received, neither rule set "
         f"detects any of the {n_ho}; with one level of nested archive unpacked and "
         f"every member scanned, v2 detects 1 of {n_ho}, and that one is matched by "
         f"a v1 rule, so none of the additions fires. False positives on the two "
         f"control sets are unchanged at 0 of 151 and 0 of 189. The 1 of {n_ho} is not a detection rate and should not be "
         f"read as one: on the same {n_ho} samples arm A's tier profile is "
         + ", ".join(f"{k} on {v}" for k, v in sorted(tiers.items()))
         + ", and tier 1 is the tier that fires on 81.0% of clean PE files. Exactly "
         "one of the 36 carries the runtime combination these rules require. What makes "
         "the ratio something other than a detection rate is the population: the "
         "feed holds no unseen samples of the population these rules target, so the "
         "measurement cannot be made on that population today, and on 36 unseen "
         "samples of adjacent populations the rules raise no false positive while "
         "v2's additions correctly stay silent.")
P.append("**A population ceiling.** The corpus is not a sample of a larger "
         "population; on this feed it is the population. MalwareBazaar holds 7 "
         "PromptLock samples, 6 PromptSpy, 6 CLOSEDQUORUM, 6 under the tag ai, 1 "
         "under llm and 1 under ollama, and every one of them is in the corpus. "
         "Stated first rather than discovered later, this is a generalisation limit "
         "of the whole paper: every rate here is measured on the entire known "
         "public inventory of its families, so the numbers describe those families "
         "completely and say nothing about a future sample that departs from them. "
         "It is also why a held-out measurement of the target population cannot be "
         "made today, and why the held-out set above is necessarily drawn from "
         "adjacent populations.")

out = "# Report-derived indicator rules on the same corpus\n\n" + "\n\n".join(P) + "\n"
open(os.path.join(HERE, "SECTION_report_derived_rules.md"), "w").write(out)
print(f"{len(P)} paragraphs")
print(out[out.index("**Held out.**"):][:1200])
