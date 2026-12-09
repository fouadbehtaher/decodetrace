# llm-malware-hunter against the frozen corpus

Detector: `ai_runtime_malware.yar`, sha256 `1166cf11e418e1b76185b33a5feefe6b6e73a5901e8af80d000a730f198eac80` (4 rules), snapshot of github.com/fouadbehtaher/llm-malware-hunter at commit `e756bdda6c9da3d6a3d67afd318013b2ef81278d` (2026-12-05).

Corpus: the same frozen files used by the paper (hashes in `corpus/FROZEN.txt`): 27 AI-integrated samples, 151 ordinary malware, 189 clean PE files. Static reads only; nothing executed, nothing uploaded.

## 1. The three sets the paper's operating point is defined on

| Detector | PromptSpy (n=6) | ordinary malware (n=151) | clean PE (n=189) |
| --- | --- | --- | --- |
| llm-malware-hunter, 4 YARA rules | 0/6 (0.0%) | 0/151 (0.0%) | 0/189 (0.0%) |
| paper arm A, 38 stock CAIRN rules at the 1% clean-PE budget (36 admissible) | 0/6 | 0/151 (11/151 with all 38 rules) | 0/189 |
| paper arm B, fitted, 1% clean-PE operating point | 0/6 | 0/151 | 1% by construction |

PromptSpy is zero for all three detectors: this family is a blind spot, not a win for any of them. What separates them is what they do on the other families below.

## 2. Every family in the AI corpus (n=27)

| Family | n | llm-malware-hunter | arm A | arm B |
| --- | --- | --- | --- | --- |
| PromptLock | 7 | 0 | 7 | 7 |
| CLOSEDQUORUM | 6 | 2 | 3 | 4 |
| PromptSpy | 6 | 0 | 0 | 0 |
| tagged | 6 | 0 | 0 | 2 |
| NetSupport | 1 | 0 | 0 | 0 |
| zgRAT | 1 | 0 | 0 | 0 |
| **total** | **27** | **2 (7.4%)** | **10 (37.0%)** | **13 (48.1%)** |

The PromptLock rule is named for the family and catches 0 of the 7 real PromptLock samples; arm A catches 7 of 7. The two hits llm-malware-hunter does make are CLOSEDQUORUM samples caught by the generic `LLM_API_And_Injection_Combo` and `PromptLock_Indicators` rules.

## 3. Why it stays silent: which indicator class fails

Per rule, how many files in the set contain at least one string of each class the condition names (case sensitivity as the rule declares it).

**PromptSpy (n=6, Android APKs, decompressed entries searched)**

| Rule | class coverage | fires |
| --- | --- | --- |
| MALW_VOLTA_AUTODOXER_Indicators | ep 0/6, g 0/6, p 0/6 | 0/6 |
| MALW_PromptLock_Indicators | llm 0/6, ps 0/6, pr 6/6 | 0/6 |
| MALW_LAMEHUG_Indicators | hf 0/6, c 0/6, p 4/6 | 0/6 |
| MALW_LLM_API_And_Injection_Combo | api 1/6, inj 0/6 | 0/6 |

**PromptLock (n=7, real samples)**

| Rule | class coverage | fires |
| --- | --- | --- |
| MALW_VOLTA_AUTODOXER_Indicators | ep 7/7, g 0/7, p 0/7 | 0/7 |
| MALW_PromptLock_Indicators | llm 7/7, ps 0/7, pr 7/7 | 0/7 |
| MALW_LAMEHUG_Indicators | hf 0/7, c 7/7, p 3/7 | 0/7 |
| MALW_LLM_API_And_Injection_Combo | api 0/7, inj 3/7 | 0/7 |

On PromptSpy the endpoint class and the Windows injection class are absent from every package, so no combination can fire. On PromptLock the endpoint class and the prompt class are present in all 7; the script-engine class is present in none, and that single missing class is the whole difference between 0/7 and 7/7.

## 4. Harness validation

- The detector's own fixtures still fire: lamehug_mimic.txt -> MALW_LAMEHUG_Indicators, promptlock_mimic.txt -> MALW_PromptLock_Indicators, volta_mimic.py -> MALW_LLM_API_And_Injection_Combo.
- Its benign fixtures stay silent: 5 of 5 with zero matches.
- The hand-evaluated class conditions were cross-checked against YARA's own verdicts on all 27 AI samples: 0 disagreements.

## 5. Limits

- Only the four file-level YARA rules were tested. The repo's Sigma rule needs process-creation telemetry and cannot be evaluated by scanning files.
- The Android samples were scanned twice: as raw `.apk` bytes and with every decompressed entry searched separately. The second is generous to the detector (any string anywhere in the package counts) and it also returns 0/6.
- One snapshot of the rules, one corpus, no tuning. This measures the published rules as they are, which is the point: they are indicator rules built from vendor reports, and the real samples do not carry the indicators.
- A detector that fires on nothing has a 0% false-positive rate for the wrong reason. On this corpus llm-malware-hunter is silent, not specific: 0% FPR and 0/6 TPR on PromptSpy is no discrimination at all.

## 6. Reproduce

```
python3 lmh_eval.py        # scans, writes results_lmh.json
python3 diag_classes.py    # class coverage, cross-checked against YARA
python3 gen_table.py       # renders this table
```
