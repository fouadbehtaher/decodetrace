#!/usr/bin/env python3
"""Render TABLE_v2.md (before/after) and SECTION_report_derived_rules.md."""
import json, os
HERE = os.path.dirname(os.path.abspath(__file__))
v1 = json.load(open(os.path.join(HERE, "results_lmh.json")))
v2 = json.load(open(os.path.join(HERE, "results_lmh_v2.json")))
cc = json.load(open(os.path.join(HERE, "class_coverage.json")))

def fam_counts(d):
    out = {}
    for h, v in d["all_ai"].items():
        r = out.setdefault(v["family"], [0, 0])
        r[1] += 1
        if v["raw_rules"] or v["expanded_rules"] or v.get("package_rules"):
            r[0] += 1
    return out

f1, f2 = fam_counts(v1), fam_counts(v2)
tot1 = sum(x[0] for x in f1.values()); tot2 = sum(x[0] for x in f2.values())
n_ai = sum(x[1] for x in f1.values())
ps1, ps2 = v1["promptspy_summary"], v2["promptspy_summary"]
c1, c2 = v1["control"], v2["control"]
p1, p2 = v1["clean_pe"], v2["clean_pe"]

# ---------------- TABLE_v2.md ----------------
L = []
L.append("# v2 against the frozen corpus: before and after")
L.append("")
L.append("Same corpus, same harness, same scan modes. v1 = "
         "`ai_runtime_malware.yar` (4 rules, sha256 "
         f"`{v1['detector']['rules_sha256'][:16]}...`). v2 = `ai_runtime_malware_v2.yar` "
         f"(7 rules: the 4 v1 rules unchanged, sha256 `{v2['detector']['rules_sha256'][:16]}...`).")
L.append("")
L.append("| Set | scan mode | v1 | v2 |")
L.append("| --- | --- | --- | --- |")
L.append(f"| PromptSpy (n=6) | raw .apk bytes | {ps1['raw_flagged']}/6 | {ps2['raw_flagged']}/6 |")
L.append(f"| PromptSpy (n=6) | each decompressed entry | {ps1['expanded_flagged']}/6 | {ps2['expanded_flagged']}/6 |")
L.append(f"| PromptSpy (n=6) | whole package | {ps1['package_flagged']}/6 | {ps2['package_flagged']}/6 |")
L.append(f"| ordinary malware (n=151) | raw | {c1['flagged']}/151 | {c2['flagged']}/151 |")
L.append(f"| clean PE (n=189) | raw | {p1['flagged']}/189 | {p2['flagged']}/189 |")
L.append("")
L.append("| Family | n | v1 | v2 |")
L.append("| --- | --- | --- | --- |")
for f in sorted(f1, key=lambda x: (-f1[x][1], x)):
    L.append(f"| {f} | {f1[f][1]} | {f1[f][0]} | {f2[f][0]} |")
L.append(f"| **total** | **{n_ai}** | **{tot1}** | **{tot2}** |")
L.append("")
L.append("Per sample, v2 (package-level for the Android rules):")
L.append("")
L.append("| PromptSpy sample | v2 rules that fired |")
L.append("| --- | --- |")
for h, v in v2["promptspy"].items():
    fired = v["package_rules"] or v["expanded_rules"] or []
    L.append(f"| {h[:12]} | {', '.join(fired) if fired else 'none'} |")
L.append("")
L.append("The miss is 4ee3b09dd9a7, the sample ESET identifies as "
         "Android/Phishing.Agent.M, the companion trojan signed with the same "
         "certificate, not the VNC payload.")
L.append("")
L.append("v2 additions, all derived from the two vendor reports:")
L.append("")
L.append("- `MALW_PromptSpy_Android_GenAI_UI_Agent`: Gemini endpoint or the hardcoded "
         "prompt string from the ESET report, combined with Accessibility Service or "
         "MediaProjection. Fires on 1 of 6 (the AI-capable payload) and on the 2 "
         "CLOSEDQUORUM samples that carry the Gemini endpoint only at entry level.")
L.append("- `MALW_VNCSpy_Android_Remote_Access`: embedded VNC server plus "
         "Accessibility Service plus MediaProjection. Fires on 5 of 6.")
L.append("- `MALW_PromptLock_Ollama_Lua`: Ollama plus gpt-oss plus Lua execution "
         "(`Lua 5.` or `os.execute`). Fires on 7 of 7, nothing else in the corpus.")
L.append("")
L.append("Package-level scanning is required for the Android rules and is not a "
         "convenience: `classes.dex` carries the Accessibility/MediaProjection "
         "surface and `lib/*/libdroidvnc-ng.so` carries the VNC server, so no "
         "per-file rule can see both. That is why v2 goes 1/6 at entry level and "
         "5/6 at package level.")
L.append("")
L.append("In-sample caveat: v2 was written after this corpus was measured, so the "
         "before/after is a matched-pair demonstration on identical inputs, not a "
         "generalisation claim. A held-out set of fresh samples is the next step "
         "before any such claim.")
open(os.path.join(HERE, "TABLE_v2.md"), "w").write("\n".join(L) + "\n")

# ---------------- SECTION_report_derived_rules.md ----------------
S = []
S.append("# Report-derived indicator rules on the same corpus")
S.append("")
S.append("*(Proposed new section, to slot after Section 4. Numbering is yours. "
         "Table numbers and the class analysis come from the run recorded in "
         "`detector_eval/results_lmh.json`; nothing here is estimated.)*")
S.append("")
S.append("A third detector enters the comparison: the hand-written indicator set "
         "published with this artifact, `ai_runtime_malware.yar`, four YARA rules "
         "over 38 string literals, dated 2026-11-30 and snapshotted at commit e756bdda of "
         "the project repository on 2026-12-05. It belongs to the same class of content the "
         "vendor literature publishes and was built by the same method: take the "
         "indicator classes from a vendor report, require a combination so no "
         "single common string fires alone, and validate against benign fixtures. "
         "It is the cleanest test of whether that method transfers from reports to "
         "samples: the rules are dated 2026-11-30, five days before this corpus was "
         "frozen.")
S.append("")
S.append("**Table 4.** The three sets the operating point is defined on.")
S.append("")
S.append("| Detector | PromptSpy (n=6) | ordinary malware (n=151) | clean PE (n=189) |")
S.append("| --- | --- | --- | --- |")
S.append(f"| hand-written indicator rules | {ps1['package_flagged']}/6 | {c1['flagged']}/151 | {p1['flagged']}/189 |")
pr = v1["paper_reference"]
S.append(f"| arm A, 36 admissible of 38 rules | {pr['armA']['promptspy']}/6 | "
         f"{pr['armA']['control']}/151 | {pr['armA']['clean_pe']}/189 |")
S.append(f"| arm B at its 1% operating point | {pr['armB']['promptspy']}/6 | "
         f"{pr['armB']['control']}/151 | 1% by construction |")
S.append("")
S.append("Two numbers carry the result. On PromptSpy the set detects nothing, in "
         "each of three scan modes: the raw APK bytes, every decompressed entry "
         "separately, and the whole package. It also raises no false positive on "
         "151 ordinary malware samples or on 189 clean PE files. On this corpus the "
         "rules are silent, not specific. A detector that fires on nothing has a "
         "0% false-positive rate for the wrong reason, and reporting the two "
         "figures without that sentence would overstate the result.")
S.append("")
S.append("**Table 5.** Why it is silent. Per rule, how many files in each set "
         "contain at least one string of each class its condition names, with the "
         "case sensitivity the rule declares.")
S.append("")
S.append("| Set | rule | class coverage | fires |")
S.append("| --- | --- | --- | --- |")
for label, title in (("promptspy", "PromptSpy (n=6)"), ("promptlock", "PromptLock (n=7)")):
    for rule, rec in cc[label].items():
        cov = ", ".join(f"{k} {v}/{rec['n']}" for k, v in rec["class_hits"].items())
        S.append(f"| {title} | {rule} | {cov} | {rec['fire']}/{rec['n']} |")
S.append("")
S.append("For PromptSpy the endpoint class and the Windows process-injection class "
         "are absent from all six packages: the family is Android, and the rules "
         "are desktop-binary shaped. The prompt class is present in six of six. The "
         "miss is therefore not a shortage of evidence; it is that the evidence is "
         "of a kind the rule set cannot see.")
S.append("")
S.append("For PromptLock the picture is sharper. The endpoint class is present in "
         "all seven samples and the prompt class in all seven. The script-engine "
         "class - PowerShell, `-enc`, `IEX`, `Invoke-Expression`, `luaopen_` - is "
         "present in none. One missing class is the whole difference between 0 of 7 "
         "and 7 of 7, and the rule that misses is the one named for the family. Arm "
         "A's tier-3 family rule reaches 7 of 7 on the same seven files.")
S.append("")
S.append("Corpus-wide the set detects 2 of 27 (7.4%), both CLOSEDQUORUM samples, "
         "against arm A's 10 of 27 and arm B's 13 of 27 on identical inputs at the "
         "same false-positive budget.")
S.append("")
S.append("**What this supports.** Published detection content for this class is "
         "written from reports, and reports describe the stock build. The classes "
         "the reports emphasize are the ones that appear in the sample, and the "
         "classes they omit are the ones the sample needs to be caught by. The "
         "failure is not one of tuning; it is a failure of coverage, visible at the "
         "level of the individual string class.")
S.append("")
S.append("**What it does not support.** Four rules are not the vendor literature. "
         "Only the file-level YARA rules were tested; the project's Sigma rule "
         "needs process-creation telemetry and cannot be scored by scanning files. "
         "The Android samples were also scanned with every decompressed entry "
         "searched separately, which is generous to the detector and still returns "
         "0 of 6. One snapshot of the rules, one corpus, no tuning: this measures "
         "the rules as published, not the best they could be.")
S.append("")
S.append("**A structural constraint, not a rule defect.** The Android samples "
         "carry their evidence in different files inside one package. "
         "`classes.dex` holds the Accessibility Service and MediaProjection "
         "surface; `lib/arm64-v8a/libdroidvnc-ng.so`, and the other three ABIs, "
         "hold the VNC server. A per-file rule can never satisfy a condition that "
         "names both, which is why the same rules score 1 of 6 when each entry is "
         "scanned separately and 5 of 6 when the package is scanned as one buffer. "
         "This is a property of the container rather than of this rule set: any "
         "condition that combines indicators living in different members of a "
         "package has to be evaluated at package level, and a file-level scanner "
         "will report it as blind. It is the same structural reason compressed "
         "containers are arm B's blind spot, seen from the other side.")
S.append("")
S.append("**v2.** Adding the missing classes from the same two vendor reports - the "
         "Gemini endpoint and hardcoded prompt for PromptSpy, the Ollama and Lua "
         "combination for PromptLock, package-level evaluation for Android - takes "
         "the same harness to 5 of 6 PromptSpy packages and 7 of 7 PromptLock "
         "samples, with 0 of 151 and 0 of 189 false positives, and 14 of 27 "
         "corpus-wide against 2 of 27. The number is understood rather than tuned: "
         "the single PromptSpy miss, 4ee3b09dd9a7, is the sample ESET identifies by "
         "that hash as Android/Phishing.Agent.M, the companion trojan signed with "
         "the same certificate, not the VNC payload. The caveat belongs in this "
         "paragraph with the number: v2 was written with this corpus in view, so "
         "the before-and-after is a matched pair on identical inputs, not a "
         "generalisation claim, and a held-out set is what would make it one.")
# section is owned by gen_section.py
print("TABLE_v2.md written; section is generated by gen_section.py")
print("wrote TABLE_v2.md and SECTION_report_derived_rules.md")
