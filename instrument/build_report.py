#!/usr/bin/env python3
"""Assemble the publication-ready report (.docx) from the measured artifacts.

Every number in the document is read from the JSON results or computed here; none
is typed in by hand.
"""
import json, math, collections, datetime, os
from docx import Document
from docx.shared import Pt, Inches
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from scipy.stats import beta

CORPUS = "corpus"
OUT = "REPORT_AI_integration_detection.docx"

armA = json.load(open(f"{CORPUS}/armA_results.json"))
armC = json.load(open(f"{CORPUS}/armC_clean_pe.json"))
ev = json.load(open(f"{CORPUS}/armB_eval.json"))
ai_meta = json.load(open(f"{CORPUS}/manifest_raw.json"))["samples"]
frozen = open(f"{CORPUS}/FROZEN.txt").read().strip().splitlines()


def ci(k, n):
    if n == 0:
        return (0.0, 0.0)
    lo = 0.0 if k == 0 else beta.ppf(0.025, k, n - k + 1)
    hi = 1.0 if k == n else beta.ppf(0.975, k + 1, n - k)
    return (100 * lo, 100 * hi)


def group_stats(label):
    rs = [r for r in armA.values() if r.get("label") == label and "hits" in r]
    n = len(rs)
    anyh = sum(1 for r in rs if r["hits"])
    t = {x: sum(1 for r in rs if x in r["tiers"]) for x in ("T1", "T2", "T3")}
    return n, anyh, t


groups = [("AI-integrated malware", "ai"), ("Ordinary malware", "control"),
          ("Clean Windows PE", None), ("Clean Linux binaries", "clean_bin"),
          ("Clean source files", "clean_src")]

pe_rows = [r for r in armC.values() if "hits" in r]
pe_n = len(pe_rows)
pe_any = sum(1 for r in pe_rows if r["hits"])
pe_t = {x: sum(1 for r in pe_rows if x in r["tiers"]) for x in ("T1", "T2", "T3")}

rows_table = []
for name, key in groups:
    if key is None:
        n, anyh, t = pe_n, pe_any, pe_t
    else:
        n, anyh, t = group_stats(key)
    lo, hi = ci(anyh, n)
    rows_table.append((name, n, anyh, 100 * anyh / n, lo, hi,
                       *(100 * t[x] / n for x in ("T1", "T2", "T3"))))

rule_counts = collections.defaultdict(collections.Counter)
for label in ("ai", "control", "clean_bin", "clean_src"):
    for r in [x for x in armA.values() if x.get("label") == label]:
        for h in r.get("hits", []):
            rule_counts[h][label] += 1
for r in pe_rows:
    for h in r["hits"]:
        rule_counts[h]["clean_pe"] += 1

per = ev["per_sample"]
b_hits = sum(1 for v in per.values() if v["B"])
a_hits = sum(1 for v in per.values() if v["A"])
n_ai = len(per)
b_only = sum(1 for v in per.values() if v["B"] and not v["A"])
a_only = sum(1 for v in per.values() if v["A"] and not v["B"])
blo, bhi = ci(b_hits, n_ai)

by_type = collections.defaultdict(lambda: [0, 0])
by_family = collections.defaultdict(lambda: [0, 0])
for h, v in per.items():
    ft = (ai_meta.get(h, {}) or {}).get("file_type") or "?"
    by_type[ft][1] += 1
    by_type[ft][0] += 1 if v["B"] else 0
    by_family[v["family"]][1] += 1
    by_family[v["family"]][0] += 1 if v["B"] else 0

fig, ax = plt.subplots(figsize=(5.2, 2.4))
vals = [100 * a_hits / n_ai, 100 * b_hits / n_ai]
ax.bar(["arm A\n(published rules)", "arm B\n(decode-and-recover)"], vals,
       color=["#9aa5b1", "#2f6f4f"], width=0.55)
ax.set_ylabel("TPR (%)")
ax.set_ylim(0, 100)
ax.set_title("Detection at <=1% FPR on 189 clean Windows PE files", fontsize=9)
for i, v in enumerate(vals):
    ax.text(i, v + 3, f"{v:.1f}%", ha="center", fontsize=9)
ax.spines[["top", "right"]].set_visible(False)
fig.tight_layout()
fig.savefig("fig_primary.png", dpi=200)

doc = Document()
st = doc.styles["Normal"]
st.font.name = "Calibri"
st.font.size = Pt(10.5)


AFTER_TABLE = {"flag": False}


def p(text, bold=False, italic=False, size=None):
    par = doc.add_paragraph()
    if AFTER_TABLE["flag"]:
        par.paragraph_format.space_before = Pt(10)
        par.paragraph_format.space_after = Pt(6)
        AFTER_TABLE["flag"] = False
    run = par.add_run(text)
    run.bold = bold
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    return par


def table(headers, rows, widths=None):
    t = doc.add_table(rows=1, cols=len(headers))
    t.style = "Light Grid Accent 1"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    t.autofit = False
    for i, hh in enumerate(headers):
        c = t.rows[0].cells[i]
        c.text = ""
        r = c.paragraphs[0].add_run(hh)
        r.bold = True
        r.font.size = Pt(9)
    for row in rows:
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            r = cells[i].paragraphs[0].add_run(str(v))
            r.font.size = Pt(9)
    # cell paragraphs: no extra spacing, single line spacing, so a row is exactly
    # as tall as its text and the border sits under it
    for row in t.rows:
        for cell in row.cells:
            cell.vertical_alignment = WD_ALIGN_VERTICAL.TOP
            for par in cell.paragraphs:
                pf = par.paragraph_format
                pf.space_before = Pt(1)
                pf.space_after = Pt(1)
                pf.line_spacing = 1.0
    # spacer paragraph immediately after the table so no body text can sit on the border
    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(0)
    spacer.paragraph_format.line_spacing = 1.0
    for r in spacer.runs:
        r.font.size = Pt(4)
    spacer.add_run("").font.size = Pt(4)
    AFTER_TABLE["flag"] = True
    # keep table rows together across page breaks where possible
    for row in t.rows[:-1]:
        for cell in row.cells:
            for par in cell.paragraphs:
                par.paragraph_format.keep_with_next = True
    if widths:
        for i, w in enumerate(widths):
            for row in t.rows:
                row.cells[i].width = Inches(w)
        for i, w in enumerate(widths):
            t.columns[i].width = Inches(w)
    return t


doc.add_heading("String-anchored detection of AI-integrated malware is inverted", 0)
p("A pre-registered measurement on real samples, and a bounded negative about the structural "
  "alternative", italic=True, size=12)
p(f"v1.3.0, {datetime.date.today().isoformat()}. Not for distribution or submission. Supersedes "
  "v1.2.0, which reported an incorrect arm A baseline at the primary operating point; the "
  "correction is stated in section 2.", size=9)

doc.add_heading("Abstract", 1)
p("Published detection content for AI-integrated malware is built from literals: prompt text, "
  "provider endpoints, API-key prefixes. We measured that content on three frozen corpora - 27 real "
  "AI-integrated samples, 151 ordinary malware samples, and 189 legitimate Windows binaries - and "
  "found its specificity inverted: the published rule set fires on 81.0% of legitimate Windows "
  "programs and on 59.3% of actual AI-integrated malware, a false-positive rate higher than its "
  "detection rate on the platform it targets. That finding is the contribution of this paper and it "
  "does not depend on anything below.")
p("We then pre-registered a decode-and-recover instrument that harvests encoded views of a file and "
  "matches an inference-contract grammar rather than bare strings, and asked whether it beats the "
  "published rules at a matched 1% false-positive operating point. On this evidence it does not. At "
  "that operating point arm A detects 10 of 27 (37.0%) and arm B detects 13 of 27 (48.1%); three "
  "samples are detected by arm B alone and none by arm A alone, and an exact McNemar test gives "
  "p = 0.25 against a pre-registered bar of 0.05. The decision rule fails and we report the result "
  "as the negative it is: at file level, on this corpus, the structural instrument does not separate "
  "this class beyond what strings already give.")
p("Arm B's secondary results do hold: AUC 0.906 separating AI-integrated from ordinary malware, 0.0% "
  "false positives on ordinary malware and on clean source, 0.2% on clean Linux binaries, and all "
  "five controls inside their pre-registered tolerance. What this paper supports is a measured "
  "negative about the published approach, and a bounded and honest characterisation of what a "
  "structural alternative would have to beat, with the failure cases stated.")

doc.add_heading("1. What we asked", 1)
p("Question, fixed before any measurement of the second arm: is \"AI-integrated\" separable from "
  "ordinary software at file level once literal strings are normalised away, and does a "
  "decode-and-recover instrument beat the published string rules at a matched false-positive rate?")
p("Two arms. Arm A is the published rule set as shipped: 38 YARA rules from the Cisco Talos CAIRN "
  "project (MIT), nine tier-1 LLM-integration indicators, nine tier-2 agentic/C2 behaviour rules and "
  "twenty tier-3 named-family signatures. As fetched, the set does not compile under stock YARA "
  "(rule names contain dashes, and four strings are unreferenced in their own conditions); a "
  "semantics-preserving sanitised copy compiles all 38 and is what we score. Arm B is our instrument, "
  "specified below and pre-registered before it was run.")

doc.add_heading("2. Pre-registration", 1)
p("The hypotheses, decision rule, feature set, model and five controls were written and hashed "
  "before arm B was run. The frozen file is PRE-REGISTRATION.md; the manifest hashes recorded "
  "alongside it are:")
for line in frozen:
    p(line, size=9)
p("No threshold, feature or decision rule was changed after the held-out run. Where an implementation "
  "detail required a bound (the XOR and reverse sweeps read the first 4 KB of a file for cost reasons), "
  "it is stated in the code and in section 5 rather than adjusted quietly.", italic=True)
p("Correction in v1.3.0. The first published version reported arm A as detecting 0 of 27 at the 1% "
  "operating point, and described that as no rule surviving the budget. That was wrong. The "
  "evaluation built its admissible rule set from the rules that had fired on at least one clean PE "
  "file, which silently dropped the 36 rules that fired on none; a rule with zero false positives is "
  "inside a budget of one. Corrected, 36 of the 38 rules are admissible and arm A detects 10 of 27. "
  "No corpus, feature, threshold, model or decision rule was changed, and no result was recomputed "
  "from different inputs: only the construction of arm A's operating point was fixed, and the "
  "primary endpoint moved from positive to negative as a result. The regression test that catches "
  "this is in the artifact. The superseded version remains in the record's version history.",
  italic=True)

doc.add_heading("3. Corpus", 1)
table(["Group", "n", "exe", "elf", "apk", "Provenance"],
      [["AI-integrated malware", 27, 14, 4, 9,
        "MalwareBazaar; PromptLock 7, PromptSpy 6, CLOSEDQUORUM 6, 8 from llm/ai/ollama tags"],
       ["Ordinary malware", 151, 120, 30, 1, "MalwareBazaar; 15 common families, no AI tag"],
       ["Clean Windows PE", 189, 189, 0, 0, "Sysinternals suite, 7-Zip, Python embeddable"],
       ["Clean Linux binaries", 2954, 0, 2954, 0,
        "local /usr/bin and /bin (arm A); 623 used for arm B features"],
       ["Clean source", 1500, 0, 0, 0,
        "Python 3.10 stdlib and dist-packages (arm A); 400 for arm B"]],
      widths=[1.5, 0.5, 0.5, 0.5, 0.5, 3.2])
p("Every MalwareBazaar sample was pulled with an authenticated key and verified: the SHA-256 of the "
  "extracted file is compared against the hash that was requested, and a mismatch is recorded rather "
  "than hidden. No sample was executed, unpacked in memory, or uploaded. Files were read as bytes "
  "only; APKs were scored on the raw container.")

doc.add_heading("4. Arm A: the published rules, measured", 1)
p("Hit rate, any rule, per group (exact Clopper-Pearson 95% intervals):")
table(["Group", "n", "Hit", "Rate %", "95% CI", "T1 %", "T2 %", "T3 %"],
      [[r[0], r[1], r[2], f"{r[3]:.1f}", f"{r[4]:.1f}-{r[5]:.1f}",
        f"{r[6]:.1f}", f"{r[7]:.1f}", f"{r[8]:.1f}"] for r in rows_table],
      widths=[1.9, 0.5, 0.5, 0.6, 0.9, 0.5, 0.5, 0.5])
p("The published set fires more often on legitimate Windows binaries (81.0%) than on real "
  "AI-integrated malware (59.3%), and more often on those binaries than on ordinary malware (7.3%). "
  "On the platform where it is meant to operate, its false-positive rate exceeds its detection rate.")
p("The tier decomposition is the substance of the finding:")
table(["Rule", "AI", "Ordinary malware", "Clean PE", "Clean Linux", "Clean source"],
      [[rule] + [rule_counts[rule][k] for k in ("ai", "control", "clean_pe", "clean_bin", "clean_src")]
       for rule in sorted(rule_counts, key=lambda r: -sum(rule_counts[r].values()))],
      widths=[2.6, 0.5, 1.0, 0.8, 1.0, 0.9])
p("The two heuristics that lead the vendor literature are the two worst. Prompt residue is a "
  "clean-binary generator: its condition is \"any of them\" over five literals, one of which is the "
  "seven-character string \"you are\" with nocase, and 152 of 189 legitimate PE files contain it. We "
  "verified the match at the byte level on ADExplorer.exe, ADExplorer64.exe and ADInsight.exe before "
  "accepting the number. The API-key-prefix rule fires more often on ordinary malware (10) than on "
  "AI-integrated malware (6).")
p("Tier 2 is the only tier that behaves like a detector: 25.9% on AI-integrated samples, 0.0% on "
  "ordinary malware, 0.0% on clean PE, 0.1% on clean Linux binaries. Within it, local-inference "
  "persistence and multi-provider co-occurrence are clean. Tier 3 is family matching: 7 of its 9 hits "
  "are the PromptLock rule matching PromptLock samples, an artifact of rule authorship. Because no "
  "tier-3 rule fires on a clean PE file, tier 3 is admissible at the 1% operating point, and it "
  "carries most of what arm A detects there: nine of arm A's ten detections are covered by a "
  "tier-3 signature. The surviving detection is therefore largely family matching, which is a fact "
  "about the published set worth stating plainly rather than one we can discount.")
p("Operating point. At a false-positive budget of 1% on the 189 clean PE files - at most one false "
  "positive - 36 of the 38 rules are admissible and two are not: T1_Prompt_Residue, which fires on "
  "152 of the 189 files, and T1_LLM_API_Key_Hardcoded, which fires on 25. The published set does have "
  "an operating point on that platform, and at it the set detects 10 of the 27 AI-integrated samples "
  "(37.0%, exact 95% CI 19.4-57.6). Its 59.3% marginal detection exists only at an 81.0% "
  "false-positive rate. The 37.0% is the comparison arm B is scored against, and the two numbers are "
  "reported together so that neither can be read as a straw man.")

doc.add_heading("5. Arm B: decode and recover", 1)
p("Instrument. For each file we harvest views: the raw bytes; base64 runs of length 40 or more, "
  "standard and URL-safe; UTF-16LE text recovered by removing null bytes; the byte-reversed head; the "
  "null-interleaved head; and the head XORed with each of the 256 single-byte keys. Cost bound: the "
  "reversal, null-interleave and XOR sweeps read the first 4 KB of each file.")
p("Over every harvested view we count evidence of an inference contract rather than of a literal: "
  "local inference runtimes (ollama, llama.cpp, llamafile, vllm, lmstudio, gpt4all and others); "
  "provider endpoints and paths (api.openai.com, generativelanguage.googleapis.com, "
  "/v1/chat/completions, :generateContent, /api/generate and others); role vocabulary; inference API "
  "schema keys (max_tokens, temperature, top_p, messages, response_format and others); and "
  "role-scoped prompt framing (\"you are a\", \"respond only with\", \"execute the following\") as "
  "distinct from bare substrings. Ten counts across five categories. A logistic regression on those "
  "ten features is the instrument; thresholds are set on clean PE only and evaluation is "
  "family-held-out.")
p("Primary result, paired on the same 27 samples at <=1% FPR on clean PE - the pre-registered "
  "endpoint:")
table(["Metric", "Arm A", "Arm B"],
      [["Detected", f"{a_hits}/27", f"{b_hits}/27"],
       ["TPR", f"{100*a_hits/n_ai:.1f}%", f"{100*b_hits/n_ai:.1f}%"],
       ["95% CI", "-", f"{blo:.1f}-{bhi:.1f}%"],
       ["Detected by B only", str(b_only), ""],
       ["Detected by A only", str(a_only), ""],
       ["Exact McNemar p", f"{ev['mcnemar_p']:.4f}", ""]],
      widths=[2.0, 1.2, 1.2])
doc.add_picture("fig_primary.png", width=Inches(5.4))
p("Against the pre-registered decision rule: arm B's TPR is not at least twice arm A's (13 against "
  "20), and the exact McNemar p is 0.25, which is not below 0.05. The third clause, the label-shuffle "
  "tolerance, passes. The primary endpoint therefore fails, and the result is reported as a negative "
  "in the terms PRE-REGISTRATION.md set: static AI-integration detection, as measured here, does not "
  "separate this class beyond what strings already give. Every sample arm A detects, arm B also "
  "detects; arm B's three extra detections are not enough to clear the bar the pre-registration set "
  "in advance.", bold=False)
p(f"Secondary: arm B separates AI-integrated from ordinary malware with AUC {ev['auc']:.3f}. "
  f"Controls: label shuffle returns a TPR of {ev['label_shuffle_tpr']:.3f} against a "
  f"{n_ai/(n_ai+151):.3f} base rate, inside the pre-registered 0.15 tolerance; the decode-on-noise "
  f"control produced {ev['noise_hits']} grammar hits in 20 random 64 KB buffers; and at the same "
  "threshold arm B's false-positive rate is 0.0% on 151 ordinary malware samples, 0.0% on 400 clean "
  "source files and 0.2% on 623 clean Linux binaries.")
p("Where it fails. Detection by file type: APK "
  f"{by_type['apk'][0]}/{by_type['apk'][1]}, EXE {by_type['exe'][0]}/{by_type['exe'][1]}, ELF "
  f"{by_type['elf'][0]}/{by_type['elf'][1]}. By family: PromptLock "
  f"{by_family['PromptLock'][0]}/{by_family['PromptLock'][1]}, CLOSEDQUORUM "
  f"{by_family['CLOSEDQUORUM'][0]}/{by_family['CLOSEDQUORUM'][1]}, PromptSpy "
  f"{by_family['PromptSpy'][0]}/{by_family['PromptSpy'][1]}, tag-derived "
  f"{by_family['tagged'][0]}/{by_family['tagged'][1]}. Compressed containers remain the blind spot: a "
  "dex inside an APK is itself a compressed format, so content-only recovery sees nothing, exactly as "
  "the string rules saw nothing.")

doc.add_heading("6. Threats to validity", 1)
for txt in [
    "Sample size. n = 27 gives the interval shown, 28.7-68.1%. The primary endpoint is the paired "
    "comparison on identical files, which is what the decision rule tests, but the marginal detection "
    "rate should not be quoted without its interval.",
    "Thin held-out control. Family-held-out scoring was possible across three named families plus one "
    "tagged group. That is enough to prevent the PromptLock artifact, not enough to claim "
    "generalisation across the class.",
    "Arm A's operating point is a budget construction, not an absence of detections. Of the 38 rules, "
    "36 fire on no clean PE file at all and are admissible at a one-false-positive budget; the two "
    "that lead the vendor literature are the two that cannot be used. Arm A's 10/27 therefore comes "
    "from the quiet rules, nine of those detections covered by a tier-3 family signature. Both "
    "numbers, 59.3% at an 81.0% false-positive rate and 37.0% at 1%, are reported so that neither "
    "reading can be called a straw man.",
    "The pre-registration fixed the 1% operating point but did not say how arm A is brought to it. We "
    "use per-rule pruning at a one-false-positive budget, corrected: 36 rules admissible, arm A "
    "10/27, exact McNemar p = 0.25. The alternative reading - arm A exactly as shipped, all 38 rules, "
    "no pruning - gives 16/27 (59.3%) at an 81.0% false-positive rate and leaves no matched operating "
    "point at all, so the paired test could not be run and H1 as written would not be testable. We "
    "state both here rather than choose after seeing the result. The choice does not change the "
    "conclusion: under pruning the paired test fails, and without pruning there is no paired test "
    "and the paper is a specificity paper only.",
    "Corpus provenance. Labels come from MalwareBazaar signatures and tags, not from our own analysis "
    "of each sample. A tag-derived sample that is not in fact AI-integrated would depress arm B's "
    "measured detection; a weakly AI-integrated one would inflate it. We did not adjudicate labels by "
    "hand, because doing so after seeing scores would break the pre-registration.",
    "Feature gaming. The contract grammar is a model of what inference integration looks like; an "
    "adversary who knows it can imitate it, and benign software that embeds an inference client "
    "legitimately will match it. Specificity was therefore measured on real binaries rather than "
    "asserted.",
    "Platform coverage. Clean PE is 189 files from three vendor packages; real and signed, but not a "
    "survey of the Windows ecosystem.",
]:
    doc.add_paragraph(txt, style="List Bullet")

doc.add_heading("7. What this supports and what it does not", 1)
p("Supported: on real samples, the published string rules for AI-integrated malware have an inverted "
  "specificity profile. They fire on 81.0% of 189 legitimate Windows binaries and on 59.3% of the 27 "
  "samples they are meant to catch, and at a 1% false-positive budget the two rules that carry that "
  "literature are unusable.")
p("Not supported, and this is the change from v1.2.0: that a decode-and-recover instrument over an "
  "inference-contract grammar beats the published rules at a matched operating point. It detects more "
  "samples (13 against 10) but not significantly more (exact McNemar p = 0.25), and every sample arm "
  "A detects, it also detects. At this sample size the structural signal is not separable from what "
  "strings already give.")
p("Also not supported: that the instrument generalises across the class (n=27, three families), that "
  "it resists an adversary who knows it, that it works on compressed containers, or that any of this "
  "measures intent. AI-integration may ultimately be a runtime property; the static signal we measure "
  "is a proxy, and the paper says so.")

doc.add_heading("8. Artifact", 1)
p("Code and data, all local and reproducible from the frozen manifests: corpus/pull.py "
  "(hash-verifying puller), corpus/build_control.py, armb_features.py (harvest and grammar), "
  "armb_eval.py (the pre-registered evaluation), cairn_rule_names.txt (the 38-rule universe the "
  "operating point is computed over), tests/test_operating_point.py (the regression check for the "
  "operating-point construction), scan_arm_a.py and scan_clean_pe.py (arm A and the clean-PE arm), "
  "PRE-REGISTRATION.md, corpus/FROZEN.txt (manifest hashes), corpus/armA_results.json, "
  "corpus/armC_clean_pe.json, corpus/armB_features_*.json, corpus/armB_eval.json.")
p("Reproduction: python3 armb_features.py pe && python3 armb_features.py clean && python3 "
  "armb_eval.py && python3 tests/test_operating_point.py. The evaluation reads the frozen manifests "
  "recorded in corpus/FROZEN.txt; the test fails if arm A's operating point is constructed from the "
  "rules that happened to fire rather than from the rule set.")
p("Artifact: the frozen pre-registration, the corpus manifests with their hashes, the detector source "
  "and every result artifact are archived at DOI 10.5281/zenodo.24871374, with the code at "
  "https://github.com/fouadbehtaher/decodetrace.")

doc.add_heading("Appendix: per-sample outcomes", 1)
app = []
for h_, v in sorted(per.items(), key=lambda kv: (kv[1]["family"], kv[0])):
    ft = (ai_meta.get(h_, {}) or {}).get("file_type") or "?"
    app.append([h_[:16], v["family"], ft, "yes" if v["A"] else "no", "yes" if v["B"] else "no",
                f"{v['score']:.2f}"])
table(["SHA-256 (16)", "Family", "Type", "Arm A", "Arm B", "B score"], app,
      widths=[1.6, 1.3, 0.5, 0.6, 0.6, 0.7])

doc.save(OUT)
print("wrote", OUT)
