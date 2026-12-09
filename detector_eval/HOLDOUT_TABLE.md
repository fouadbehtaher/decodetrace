# Held-out evaluation: fresh samples, frozen before the first scan

Freeze file `holdout/HOLDOUT_FREEZE.json`, created 2026-12-09T03:58:46.552987+00:00. Sample list sha256 `57284d19efd636b9425547ef108600b6d771ef59dcd3457f3986f147b6ad4db5` (36 hashes). Rules frozen at v1 `1166cf11e418e1b76185b33a5feefe6b6e73a5901e8af80d000a730f198eac80` and v2 `2f66a9cad921ebaae1ce86626d2878e1b3143e2f608b03313ac23559c35652e5`; harness `lmh_eval.py` sha256 `016e7db8d92ccb42c32ec11329a57eba978303bb1906ab11d0e5a13881b9298d`. No rule, threshold or list was changed after the freeze.

## Selection

Metadata-only MalwareBazaar queries. The corpus's own query families were run first and returned **zero** unseen samples: every MalwareBazaar sample under the signatures PromptLock, PromptSpy and CLOSEDQUORUM and the tags ai, llm and ollama is already in the frozen corpus. The frozen expansion (AI-brand tags ai-agent, chatgpt, deepseek, mcp, gpt; the generic tag `agent` excluded because it is the AgentTesla family name) returned 36 unseen samples, all of which were taken. No content was inspected and no detector output was consulted to build the list.

## What was pulled

- 36 samples, every SHA-256 verified against the requested hash (36 of 36 matched, none mismatched).
- file types: .apk 1, .elf 2, .exe 8, .gz 2, .msi 7, .py 8, .rar 4, .zip 4
- MalwareBazaar signature: Emotet 2, PythonStealer 9, tagged 25
- tags they were found under: Beretta 4, Clipper 4, Emotet 2, GPT 16, Garble 2, MCP 6, MIOU 4, NadMesh 2, Python 8, PythonStealer 8, PythonStealerDownloader 1, StealerDownloader 1, UPX 2, ai-agent 1, android 1, apk 1, chatgpt 1, claude-hooks 1, deepseek 12, elf 2, exe 8, exfiltration 1, github 9, go 2, gz 2, malware 2, msi 7, n4d 2, npm 1, pw-888 3, pw-999 1, py 8, rar 4, script 8, signed 3, stealer 4, supply-chain 1, worm 2, zip 4

## Held-out figures

| Rule set | held-out (n=36) | ordinary malware (n=151) | clean PE (n=189) |
| --- | --- | --- | --- |
| v1, 4 rules | 0/36 | 0/151 | 0/189 |
| v2, 7 rules | 0/36 | 0/151 | 0/189 |

As received, both rule sets are silent on the held-out set. Unpacking one level of every nested archive and scanning each member changes v2 by one: the sample `7f2b10f283` (npm package, tags ai-agent / claude-hooks / supply-chain) is matched by `MALW_PromptLock_Indicators`, a v1 rule, so v2 is 1 of 36 on members and none of that is a v2 addition.

## Why the held-out ratio is not comparable to 14 of 27

The set is not a population of AI-at-runtime malware. The paper's own arm A tier profile on it says so: T1 on 21 sample(s), T2 on 1 sample(s), T3 on 2 sample(s). Tier 1 is the tier the paper shows fires on 81.0% of clean PE files, so T1-only hits carry no signal. One sample reaches T2 and two reach T3.

What the 36 samples actually are: 2023-era fake "ChatGPT" installers (msi/exe/rar), PythonStealer variants tagged deepseek, MCP-tagged stealers and clippers, two Garble/UPX Go binaries, one Android APK, and one npm supply-chain package. That is malware using AI brands as bait, not malware calling a model at runtime. Exactly one sample shows the runtime combination the rules require.

So the honest pair of statements is: on unseen samples of the population the rules target, the held-out measurement cannot be made today because the source holds no unseen samples of that population; on 36 unseen samples of adjacent populations the rules raise no false positive and v2's new rules correctly stay silent, since none of those samples carries the runtime combination they require.

## Limits

- 4 of the 36 samples are RAR archives whose members this environment cannot extract (the bundled 7z reports "Unsupported Method"), so their contents were scanned as received only, not unpacked.
- Nested archives were unpacked one level, not recursively.
- The held-out population is AI-brand-tagged, not AI-family-labelled; the signatures present are Emotet (2) and PythonStealer (9), the rest carry no signature.

## Per-sample

| sample | signature | tags | v1 | v2 | arm A tiers |
| --- | --- | --- | --- | --- | --- |
| 0175049505 | - | GPT, pw-999, rar | - | - | T1 |
| 0bfa57b1af | - | GPT, msi | - | - | - |
| 113258b322 | - | GPT, pw-888, rar | - | - | T1 |
| 2fb6bac367 | - | GPT, pw-888, rar | - | - | T1 |
| 2fc949e23c | - | exe, GPT, signed | - | - | T1 |
| 454e9baffc | - | chatgpt, gz | - | - | T1, T3 |
| 4676bcd66a | - | elf, Garble, go, MCP, n4d, NadMesh, UPX, worm | - | - | T1 |
| 4dfb2a5c08 | - | GPT, zip | - | - | T1 |
| 5396c6c415 | - | GPT, msi, signed | - | - | T1 |
| 5749e40b4b | - | GPT, msi | - | - | T1 |
| 5b1280ee7a | - | GPT, msi | - | - | T1 |
| 5ce53eeac3 | Emotet | Beretta, Clipper, Emotet, exe, MCP, MIOU, stealer | - | - | - |
| 5e86690eda | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| 707e891485 | Emotet | Beretta, Clipper, Emotet, exe, MCP, MIOU, stealer | - | - | T1 |
| 74a3e7e6b4 | - | GPT, pw-888, rar | - | - | - |
| 7977f46c0e | - | deepseek, exe, malware | - | - | T1 |
| 7f2b10f283 | - | ai-agent, claude-hooks, exfiltration, gz, npm, supply-chain | - | - | T1, T2 |
| 8e615f192d | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| 9289ee0784 | - | android, apk, deepseek, malware, signed | - | - | T1, T3 |
| 934f87fdc0 | - | deepseek, exe | - | - | - |
| 9721cc04c4 | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| 9d09a10bfa | PythonStealer | deepseek, exe, github, PythonStealerDownloader, StealerDownloader | - | - | - |
| a20cbb7c7d | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| a573fbc50d | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| b50d3dc8f2 | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| b6abbfece4 | - | Beretta, Clipper, exe, MCP, MIOU, stealer | - | - | - |
| c10d0a0ad2 | - | GPT, zip | - | - | T1 |
| c11752e116 | - | GPT, zip | - | - | T1 |
| eeff7b9601 | - | Beretta, Clipper, exe, MCP, MIOU, stealer | - | - | - |
| ef87beff7c | - | GPT, msi | - | - | T1 |
| f104ef04c4 | - | GPT, zip | - | - | T1 |
| f1bc851839 | - | GPT, msi | - | - | T1 |
| f3dd99524d | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| f6aa66875e | - | GPT, msi | - | - | T1 |
| f6d47d2234 | PythonStealer | deepseek, github, py, Python, PythonStealer, script | - | - | - |
| fc4109f5dd | - | elf, Garble, go, MCP, n4d, NadMesh, UPX, worm | - | - | T1 |
