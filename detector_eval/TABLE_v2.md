# v2 against the frozen corpus: before and after

Same corpus, same harness, same scan modes. v1 = `ai_runtime_malware.yar` (4 rules, sha256 `1166cf11e418e1b7...`). v2 = `ai_runtime_malware_v2.yar` (7 rules: the 4 v1 rules unchanged, sha256 `2f66a9cad921ebaa...`).

| Set | scan mode | v1 | v2 |
| --- | --- | --- | --- |
| PromptSpy (n=6) | raw .apk bytes | 0/6 | 0/6 |
| PromptSpy (n=6) | each decompressed entry | 0/6 | 1/6 |
| PromptSpy (n=6) | whole package | 0/6 | 5/6 |
| ordinary malware (n=151) | raw | 0/151 | 0/151 |
| clean PE (n=189) | raw | 0/189 | 0/189 |

| Family | n | v1 | v2 |
| --- | --- | --- | --- |
| PromptLock | 7 | 0 | 7 |
| CLOSEDQUORUM | 6 | 2 | 2 |
| PromptSpy | 6 | 0 | 5 |
| tagged | 6 | 0 | 0 |
| NetSupport | 1 | 0 | 0 |
| zgRAT | 1 | 0 | 0 |
| **total** | **27** | **2** | **14** |

Per sample, v2 (package-level for the Android rules):

| PromptSpy sample | v2 rules that fired |
| --- | --- |
| 11f5c91d24c9 | MALW_VNCSpy_Android_Remote_Access |
| 468eed1131e4 | MALW_VNCSpy_Android_Remote_Access |
| 4ee3b09dd9a7 | none |
| b420b96e0d76 | MALW_VNCSpy_Android_Remote_Access |
| d076268a34eb | MALW_VNCSpy_Android_Remote_Access |
| db7a1c352c7d | MALW_PromptSpy_Android_GenAI_UI_Agent, MALW_VNCSpy_Android_Remote_Access |

The miss is 4ee3b09dd9a7, the sample ESET identifies as Android/Phishing.Agent.M, the companion trojan signed with the same certificate, not the VNC payload.

v2 additions, all derived from the two vendor reports:

- `MALW_PromptSpy_Android_GenAI_UI_Agent`: Gemini endpoint or the hardcoded prompt string from the ESET report, combined with Accessibility Service or MediaProjection. Fires on 1 of 6 (the AI-capable payload) and on the 2 CLOSEDQUORUM samples that carry the Gemini endpoint only at entry level.
- `MALW_VNCSpy_Android_Remote_Access`: embedded VNC server plus Accessibility Service plus MediaProjection. Fires on 5 of 6.
- `MALW_PromptLock_Ollama_Lua`: Ollama plus gpt-oss plus Lua execution (`Lua 5.` or `os.execute`). Fires on 7 of 7, nothing else in the corpus.

Package-level scanning is required for the Android rules and is not a convenience: `classes.dex` carries the Accessibility/MediaProjection surface and `lib/*/libdroidvnc-ng.so` carries the VNC server, so no per-file rule can see both. That is why v2 goes 1/6 at entry level and 5/6 at package level.

In-sample caveat: v2 was written after this corpus was measured, so the before/after is a matched-pair demonstration on identical inputs, not a generalisation claim. A held-out set of fresh samples is the next step before any such claim.
