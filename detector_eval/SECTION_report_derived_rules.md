# Report-derived indicator rules on the same corpus

*(Proposed new section, to slot after Section 4. Numbering is yours: the renumbering of 5 to 8 is an assembly job. Every number here comes from a recorded run in `detector_eval/`; nothing is estimated.)*

A third detector enters the comparison: the hand-written indicator set published with this artifact, `ai_runtime_malware.yar`, four YARA rules over 38 string literals, dated 2026-11-30 and snapshotted at commit e756bdda of the project repository on 2026-12-05. It belongs to the same class of content the vendor literature publishes and was built by the same method: take the indicator classes from a vendor report, require a combination so no single common string fires alone, and validate against benign fixtures. It is the cleanest test of whether that method transfers from reports to samples: the rules are dated 2026-11-30, five days before this corpus was frozen.

**Table 4.** The three sets the operating point is defined on.

| Detector | PromptSpy (n=6) | ordinary malware (n=151) | clean PE (n=189) |
| --- | --- | --- | --- |
| hand-written indicator rules | 0/6 | 0/151 | 0/189 |
| arm A, 36 admissible of 38 rules | 0/6 | 0/151 | 0/189 |
| arm B at its 1% operating point | 0/6 | 0/151 | 1% by construction |

Two numbers carry the result. On PromptSpy the set detects nothing, in each of three scan modes: the raw APK bytes, every decompressed entry separately, and the whole package. It also raises no false positive on 151 ordinary malware samples or on 189 clean PE files. On this corpus the rules are silent, not specific. A detector that fires on nothing has a 0% false-positive rate for the wrong reason, and reporting the two figures without that sentence would overstate the result.

**Table 5.** Why it is silent. Per rule, how many files in each set contain at least one string of each class its condition names, with the case sensitivity the rule declares.

| Set | rule | class coverage | fires |
| --- | --- | --- | --- |
| PromptSpy (n=6) | MALW_VOLTA_AUTODOXER_Indicators | ep 0/6, g 0/6, p 0/6 | 0/6 |
| PromptSpy (n=6) | MALW_PromptLock_Indicators | llm 0/6, ps 0/6, pr 6/6 | 0/6 |
| PromptSpy (n=6) | MALW_LAMEHUG_Indicators | hf 0/6, c 0/6, p 4/6 | 0/6 |
| PromptSpy (n=6) | MALW_LLM_API_And_Injection_Combo | api 1/6, inj 0/6 | 0/6 |
| PromptLock (n=7) | MALW_VOLTA_AUTODOXER_Indicators | ep 7/7, g 0/7, p 0/7 | 0/7 |
| PromptLock (n=7) | MALW_PromptLock_Indicators | llm 7/7, ps 0/7, pr 7/7 | 0/7 |
| PromptLock (n=7) | MALW_LAMEHUG_Indicators | hf 0/7, c 7/7, p 3/7 | 0/7 |
| PromptLock (n=7) | MALW_LLM_API_And_Injection_Combo | api 0/7, inj 3/7 | 0/7 |

For PromptSpy the endpoint class and the Windows process-injection class are absent from all six packages: the family is Android, and the rules are desktop-binary shaped. The prompt class is present in six of six. The miss is therefore not a shortage of evidence; it is that the evidence is of a kind the rule set cannot see.

For PromptLock the picture is sharper. The endpoint class is present in all seven samples and the prompt class in all seven. The script-engine class - PowerShell, `-enc`, `IEX`, `Invoke-Expression`, `luaopen_` - is present in none. One missing class is the whole difference between 0 of 7 and 7 of 7, and the rule that misses is the one named for the family. Arm A's tier-3 family rule reaches 7 of 7 on the same seven files.

Corpus-wide the set detects 2 of 27 (7.4%), both CLOSEDQUORUM samples, against arm A's 10 of 27 and arm B's 13 of 27 on identical inputs at the same false-positive budget.

**A structural constraint, not a rule defect.** The Android samples carry their evidence in different files inside one package. `classes.dex` holds the Accessibility Service and MediaProjection surface; `lib/arm64-v8a/libdroidvnc-ng.so`, and the other three ABIs, hold the VNC server. A per-file rule can never satisfy a condition that names both, which is why the same rules score 1 of 6 when each entry is scanned separately and 5 of 6 when the package is scanned as one buffer. This is a property of the container rather than of this rule set: any condition that combines indicators living in different members of a package has to be evaluated at package level, and a file-level scanner will report it as blind. It is the same structural reason compressed containers are arm B's blind spot, seen from the other side.

**What this supports.** Published detection content for this class is written from reports, and reports describe the stock build. The classes the reports emphasize are the ones that appear in the sample, and the classes they omit are the ones the sample needs to be caught by. The failure is not one of tuning; it is a failure of coverage, visible at the level of the individual string class.

**What it does not support.** Four rules are not the vendor literature. Only the file-level YARA rules were tested; the project's Sigma rule needs process-creation telemetry and cannot be scored by scanning files. The Android samples were also scanned with every decompressed entry searched separately, which is generous to the detector and still returns 0 of 6. One snapshot of the rules, one corpus, no tuning: this measures the rules as published, not the best they could be. The held-out set adds two limits that are stated rather than fixed: four of its 36 samples are RAR archives whose members this environment cannot extract, so those were scanned as received rather than unpacked, and nested archives were unpacked one level only. Recursing would have changed the instrument after the freeze.

**v2.** Adding the missing classes from the same two vendor reports - the Gemini endpoint and hardcoded prompt for PromptSpy, the Ollama and Lua combination for PromptLock, package-level evaluation for Android - takes the same harness to 5 of 6 PromptSpy packages and 7 of 7 PromptLock samples, with 0 of 151 and 0 of 189 false positives, and 14 of 27 corpus-wide against 2 of 27. The number is understood rather than tuned: the single PromptSpy miss, 4ee3b09dd9a7, is the sample ESET identifies by that hash as Android/Phishing.Agent.M, the companion trojan signed with the same certificate, not the VNC payload. One caveat travels with that number: v2 was written with this corpus in view, so the before-and-after is a matched pair on identical inputs, not a generalisation claim.

**Held out.** The list and the rules were frozen before the first download: 36 samples unseen by either rule set, drawn from AI-brand tags on the same feed, every SHA-256 verified against the hash requested, and no rule, threshold or list changed afterwards (list sha256 `57284d19efd636b9...`). As received, neither rule set detects any of the 36; with one level of nested archive unpacked and every member scanned, v2 detects 1 of 36, and that one is matched by a v1 rule, so none of the additions fires. False positives on the two control sets are unchanged at 0 of 151 and 0 of 189. The 1 of 36 is not a detection rate and should not be read as one: on the same 36 samples arm A's tier profile is T1 on 21, T2 on 1, T3 on 2, and tier 1 is the tier that fires on 81.0% of clean PE files. Exactly one of the 36 carries the runtime combination these rules require. What makes the ratio something other than a detection rate is the population: the feed holds no unseen samples of the population these rules target, so the measurement cannot be made on that population today, and on 36 unseen samples of adjacent populations the rules raise no false positive while v2's additions correctly stay silent.

**A population ceiling.** The corpus is not a sample of a larger population; on this feed it is the population. MalwareBazaar holds 7 PromptLock samples, 6 PromptSpy, 6 CLOSEDQUORUM, 6 under the tag ai, 1 under llm and 1 under ollama, and every one of them is in the corpus. Stated first rather than discovered later, this is a generalisation limit of the whole paper: every rate here is measured on the entire known public inventory of its families, so the numbers describe those families completely and say nothing about a future sample that departs from them. It is also why a held-out measurement of the target population cannot be made today, and why the held-out set above is necessarily drawn from adjacent populations.
