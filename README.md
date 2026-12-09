# decodetrace

A decode-and-recover detector for **AI-integrated malware**, and the pre-registered measurement that shows the published string rules for it are inverted.

Preprint: *String-anchored detection of AI-integrated malware is inverted* (DOI 10.5281/zenodo.24871374). Companion project: [llm-malware-hunter](https://github.com/fouadbehtaher/llm-malware-hunter), which holds hand-written rules for named families.

## The result in one table

Operating point fixed at <=1% false positives on 189 legitimate Windows binaries, same 27 real AI-integrated samples for both arms:

| | arm A: published CAIRN rules | arm B: this instrument |
| --- | --- | --- |
| Detected | 10 / 27 | 13 / 27 |
| TPR | 37.0% (95% CI 19.4-57.6) | 48.1% (95% CI 28.7-68.1) |
| Detected by B only | | 3 |
| Detected by A only | 0 | |
| Exact McNemar p | | 0.25 |

Arm A detects 59.3% of the same samples only when its false-positive rate on legitimate Windows binaries is 81.0%. At a 1% budget, two of the 38 rules are unusable and the 36 that survive detect 37.0%.

**Arm B does not beat arm A at that operating point.** It detects three more samples and none fewer, but the pre-registered decision rule needs twice arm A's rate and a McNemar p below 0.05; 13 against 20 and p = 0.25 both fail, so the primary endpoint is reported as a negative. What the paper does establish is the specificity finding above.

Arm B separates AI-integrated samples from 151 ordinary malware samples at AUC 0.906. Its false-positive rates at the same threshold: 0.0% on ordinary malware, 0.0% on 400 clean source files, 0.2% on 623 clean Linux binaries.

Where it fails, stated plainly: 2/9 APKs, 7/14 EXEs, 4/4 ELFs; PromptLock 7/7, CLOSEDQUORUM 4/6, PromptSpy 0/6. A compressed container inside an APK stays invisible to content-only recovery.

## How it works

For each file the instrument harvests views a string scanner never sees: the raw bytes, base64 runs of length 40 or more (standard and URL-safe), UTF-16LE text recovered by removing null bytes, the byte-reversed head, the null-interleaved head, and the head XORed with each of the 256 single-byte keys. Over every view it counts evidence of an *inference contract* rather than a literal: local inference runtimes, provider endpoints and paths, role vocabulary, inference API schema keys, and role-scoped prompt framing as distinct from bare substrings. Ten counts across five categories feed a logistic regression. Thresholds are set on clean Windows PE only; evaluation is family-held-out.

## Quick start

```bash
pip install -r requirements.txt        # scipy, numpy, pyyaml, yara-python
export CAIRN_RULES=/path/to/cairn_rules_stock.yar   # the published set, fetched from upstream
python3 instrument/armb_features.py pe      # features for the malware manifests
python3 instrument/armb_features.py clean   # features for the clean corpora
python3 instrument/armb_eval.py             # the pre-registered evaluation
```

The evaluation prints the paired primary endpoint first, then the secondary AUC, then the two controls (label shuffle, decode-on-noise). On the frozen artifacts in `results/` it reproduces the published numbers, and `tests/test_operating_point.py` fails if arm A's operating point is built from the rules that happened to fire instead of from the 38-rule set in `instrument/cairn_rule_names.txt`.

## Layout

| Path | Contents |
| --- | --- |
| `instrument/armb_features.py` | view harvesting and the inference-contract grammar |
| `instrument/armb_eval.py` | the pre-registered evaluation and decision rule |
| `instrument/scan_arm_a.py` | arm A: the published rules, raw bytes, per-group hit rates |
| `instrument/scan_clean_pe.py` | the clean-Windows-PE arm |
| `instrument/pull.py`, `instrument/build_control.py` | hash-verifying sample puller and control-set builder |
| `instrument/build_report.py` | regenerates the preprint's tables and figure from the result JSON |
| `PRE-REGISTRATION.md` | hypotheses, decision rule, feature set, model and controls, hashed before arm B ran |
| `data/` | frozen manifests, `FROZEN.txt` (their hashes), pull log |
| `results/` | every measured artifact the preprint cites |
| `detector_eval/` | the hand-written indicator rules measured on the same corpus, the per-class analysis behind the miss, the v2 rules and the held-out evaluation (paper Section 6) |
| `detector_eval/rules/` | the rule snapshots: v1 as published, and v2 with the missing classes added |

## Data

No malware is redistributed here, and none ever will be. `data/` carries only the frozen manifests: sample SHA-256 hashes, family labels and file types, plus the SHA-256 of each manifest file. Anyone with a MalwareBazaar account can re-pull the same bytes with `instrument/pull.py`, which verifies every extracted file against its requested hash and records a mismatch instead of hiding it.

Samples were analysed statically. Nothing was executed, unpacked in memory, or uploaded.

## Licence

MIT for the code. The preprint text is CC BY 4.0. The published CAIRN rule set scored as arm A is third-party work (Cisco Talos, MIT) and is not redistributed here; fetch it from upstream and point `CAIRN_RULES` at it.

## AI-assistance disclosure

The code, the analysis and the manuscript were produced with AI assistance under the author's direction and review. All numbers come from the artifacts in `results/`, not from prose.
