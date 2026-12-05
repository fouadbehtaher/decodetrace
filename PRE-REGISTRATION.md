# Pre-registration: arms B and C of the AI-integration separability experiment

Written and frozen on 5 December 2026, 19:43 Cairo, before any arm-B run.
Frozen corpora (SHA-256 of each manifest is recorded in `corpus/FROZEN.txt`):

- AI-integrated malware: 27 files (14 exe, 9 apk, 4 elf). Families: PromptLock 7,
  PromptSpy 6, CLOSEDQUORUM 6, 8 from the `llm`/`ai`/`ollama` tags.
- Ordinary malware control: 151 files (120 exe, 30 elf, 1 apk), common families,
  no AI tag.
- Clean Windows PE: 189 legitimate files (Sysinternals, 7-Zip, Python embeddable).
- Clean Linux: 2,954 system binaries, 1,500 source files.

## Question

Is "AI-integrated" separable from ordinary software at file level, once literal
strings are normalised away, and does a decode-and-recover instrument beat the
published string rules at a matched false-positive rate?

## Hypotheses

- H1 (primary). At a fixed operating point of 1% FPR on clean Windows PE, the
  decode-and-recover instrument (arm B) detects more AI-integrated samples than
  the published rule set (arm A) on the same files.
- H0. No difference: arm B's TPR at that operating point is at or below arm A's.
- H2 (secondary). Arm B separates AI-integrated from ordinary malware better
  than arm A does, measured as AUC on the 27 versus 151 labelled files.
- H3 (specificity floor). Arm B's false-positive rate on clean PE is below 5%,
  against arm A's measured 81.0%.

## Decision rule, fixed in advance

Primary success requires all three:
1. arm B TPR on the 27 AI samples at <=1% FPR on clean PE is at least twice arm
   A's TPR at the same operating point, and
2. an exact McNemar test on the paired per-sample outcomes gives p < 0.05, and
3. the label-shuffle control returns TPR within 0.15 of the base rate.

H3 is reported separately and does not gate H1. If the primary rule fails, the
result is reported as a negative: static AI-integration detection does not
separate this class beyond what strings already give, and the paper says so.

Because n = 27, every rate carries an exact (Clopper-Pearson) interval, and the
primary endpoint is the paired comparison on the same files, not the marginal
rate.

## Arm B, fully specified

Feature extraction, per file, in this order:
1. Blob harvest: raw bytes; base64 runs (length >= 40, standard and URL-safe);
   UTF-16LE text runs; single-byte XOR over all 256 keys; byte-reversed buffers;
   null-interleaved buffers (every other byte).
2. Contract grammar applied to every harvested view: local inference runtime
   names; provider endpoint hosts and paths; role vocabulary (system, user,
   assistant, tool_call, function_call, tool_result); JSON schema keys used by
   inference APIs (model, messages, temperature, max_tokens, stream); prompt
   framing phrases that are role-scoped rather than bare substrings.
3. Generic control features: section entropy, import-table size, string count
   and mean length, file size, packed-ness heuristics. These exist so a
   generic-ML arm can be compared against the grammar arm; they are not the
   instrument.

Model: logistic regression on the grammar features, plus a gradient-boosted
comparator on all features. Threshold set on a validation split only; the split
is by family, never by sample.

## Controls, all reported

1. Family-held-out: no sample is scored by a threshold fitted on its own family.
2. Equal-effort: the identical decode pipeline is run on the ordinary-malware
   control and on clean PE, so any uplift present in both arms is effort, not
   signal.
3. Decode-on-noise: the pipeline on random bytes; the resulting spurious
   grammar-hit rate sets the floor our FPR claim must beat.
4. Label shuffle: the full pipeline on shuffled labels must land at chance.
5. Thresholds, features and the decision rule are fixed in this file before the
   held-out run; any later change is reported as a deviation with its reason.

## What is out of scope

No execution, no dynamic analysis, no upload, no third-party contact. APKs are
scored on the raw container only, as before; any extracted-content result is
reported separately and not folded into the headline.
