# detector_eval — the indicator-rule evaluation

The harness, the rule snapshots and every result file behind Section 6 of the
paper, "Report-derived indicator rules on the same corpus": the hand-written
indicator rule set measured on the frozen corpus, the per-class analysis that
explains why it is silent, the v2 rules that add the missing classes, and the
held-out evaluation.

**No malware sample is in this repository.** The corpus manifests and their
SHA-256 hashes are in `../data/`; the frozen held-out list is
`holdout/HOLDOUT_FREEZE.json`. Every number in the paper is regenerated from the
result files here, and every result file records the hash of the rules and of the
harness that produced it.

## Headline numbers

v1 rules as published (snapshot dated 2026-11-30):

| set | result |
| --- | --- |
| PromptSpy, 6 packages | 0/6 in all three scan modes (raw, per entry, package) |
| PromptLock, 7 samples | 0/7 |
| ordinary malware, 151 | 0/151 |
| clean Windows PE, 189 | 0/189 |
| whole corpus, 27 | 2/27 (7.4%) |

v2 rules, which add the classes the v1 conditions lack:

| set | result |
| --- | --- |
| PromptSpy | 5/6 package-level (1/6 entry-level) |
| PromptLock | 7/7 |
| whole corpus | 14/27 |
| controls | 0/151 and 0/189 unchanged |

Held out (36 samples frozen before the first download):

| run | result |
| --- | --- |
| as received | 0/36 for both rule sets |
| one level of nested archive unpacked | 1/36, matched by a v1 rule; no v2 addition fires |
| arm A tier profile on the same 36 | T1 on 21, T2 on 1, T3 on 2 |

The held-out figure measures specificity, not detection: the feed holds no
unseen samples of the population these rules target. The limits are stated in the
paper and repeated here: four of the 36 held-out samples are RAR archives this
environment cannot extract, nested archives were unpacked one level only, and v2
was written with the corpus in view, so the before-and-after is a matched pair on
identical inputs rather than a generalisation claim.

## Files

| file | what it does |
| --- | --- |
| `lmh_eval.py` | scans a sample set with a rule file (`--rules`, `--out`); raw, per-entry and package modes |
| `diag_classes.py` | per-rule class coverage: which of the indicator classes a rule's condition names are present in a file; cross-checked against YARA's own verdicts, 0 mismatches |
| `gen_table.py` | renders `TABLE.md` from `results_lmh.json` |
| `gen_v2.py` | renders `TABLE_v2.md` from `results_lmh_v2.json` |
| `gen_section.py` | renders `SECTION_report_derived_rules.md`, the section text with every number pulled from the runs |
| `freeze_holdout.py` | writes the frozen held-out list: 36 hashes, frozen 2026-12-09T03:58:46Z, list SHA-256 `57284d19efd636b9425547ef108600b6d771ef59dcd3457f3986f147b6ad4db5` |
| `download_holdout.py` | pulls the frozen list and verifies every SHA-256 (7z, because MalwareBazaar zips nest RAR) |
| `holdout_eval.py` | scores the held-out set as received and with one level of nested archive unpacked |
| `holdout_probe.py` | arm A tier profile on the same 36 |
| `gen_holdout.py` | renders `HOLDOUT_TABLE.md` |
| `build_paper.py` | assembles the paper document from the v1.3.0 draft and the JSON runs |
| `rules/ai_runtime_malware_v1.yar` | the rules as published, SHA-256 `1166cf11e418e1b76185b33a5feefe6b6e73a5901e8af80d000a730f198eac80` |
| `rules/ai_runtime_malware_v2.yar` | v2, SHA-256 `2f66a9cad921ebaae1ce86626d2878e1b3143e2f608b03313ac23559c35652e5` |
| `rules/PROVENANCE.txt` | detector repository, commit `e756bdda`, clone time, v1 rule hashes |
| `results_lmh.json` | v1 run: PromptSpy in three modes, 151 control, 189 clean PE, the 27-sample corpus |
| `results_lmh_v2.json` | v2 run on the same inputs |
| `results_holdout.json` | held-out run, both rule sets, with the freeze and harness hashes |
| `results_holdout_probe.json` | arm A tier profile on the held-out 36 |
| `class_coverage.json` | the per-class matrix behind Table 5 |
| `holdout/HOLDOUT_FREEZE.json` | the frozen list itself |

## Reproducing

The corpus is not in this repository. Point the harness at a local corpus
directory that matches the manifests in `../data/`, then:

```
python3 lmh_eval.py --rules rules/ai_runtime_malware_v1.yar --out results_lmh.json
python3 diag_classes.py
python3 gen_table.py && python3 gen_section.py
```

Python 3.11 with `yara-python`; the archive steps also need `7z`.
