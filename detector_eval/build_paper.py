#!/usr/bin/env python3
"""Assemble v1.4.0 of the paper.

Source: the v1.3.0 draft. Adds Section 2 (related work) and Section 6 (the
hand-written indicator rules measured on the same corpus), renumbers the old
sections 5-8 to 7-10, numbers Tables 1-7 and Figure 1 in document order,
adds the reference list and the in-text citations, a clickable contents /
list of tables / list of figures with real page numbers, and page numbers.

Two passes: pass 1 measures the page each heading, table and figure lands on;
pass 2 writes those numbers into the lists.

Usage: python3 build_paper.py
"""
import json
import os
import re
import subprocess

import docx
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt
from docx.text.paragraph import Paragraph

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
SRC = os.path.join(BASE, "REPORT_AI_integration_detection_v1.3.0_draft.docx")
OUTDIR = os.path.join(BASE, "paper_v140")
DOCX = os.path.join(OUTDIR, "REPORT_AI_integration_detection_v1.4.0.docx")
PDF = DOCX[:-5] + ".pdf"

RENUMBER = {
    "2. Pre-registration": "3. Pre-registration",
    "3. Corpus": "4. Corpus",
    "4. Arm A: the published rules, measured": "5. Arm A: the published rules, measured",
    "5. Arm B: decode and recover": "7. Arm B: decode and recover",
    "6. Threats to validity": "8. Threats to validity",
    "7. What this supports and what it does not": "9. What this supports and what it does not",
    "8. Artifact": "10. Artifact",
}
RELATED = "2. Related work"
NEW_SECTION = "6. Report-derived indicator rules on the same corpus"

# ---------------------------------------------------------------- content ---

RELATED_WORK = [
    "Two literatures meet here, and neither answers this paper's question. The "
    "first reports AI-integrated malware as it appears in the wild. ESET "
    "documented PromptLock, which calls a local Ollama model to write Lua scripts "
    "at execution time [3], and PromptSpy, the first Android family to prompt a "
    "model at runtime, using Gemini to keep itself pinned in the recent-apps list "
    "[2]. CERT-UA attributed LAMEHUG to UAC-0001, with a Hugging Face inference "
    "call generating reconnaissance commands [4]; Google's Threat Intelligence "
    "Group tracked PROMPTFLUX regenerating its own code just in time [5]. A survey "
    "collects the integration patterns these families share [6], and Ransomware "
    "3.0 builds a research prototype in the same space [7]. This literature is "
    "descriptive: it establishes that the class exists and how each family works, "
    "not how to detect one.",
    "The second literature builds detection content and measures it. Signature "
    "and rule frameworks remain the default for file-level verdicts, and the "
    "AI-specific content is recent. CAIRN composes a structured text "
    "representation from VirusTotal metadata and matches a tiered YARA ontology "
    "against that text, explicitly as a corpus-hunting tool behind acquisition "
    "filters rather than a deployable verdict engine [1]. That distinction matters "
    "for this paper: the rules were designed to match scan text, not raw binary "
    "content, and Section 6 reports what happens when the same rules are pointed "
    "at files.",
    "LLM-assisted analysis runs the other way: instead of detecting software that "
    "calls a model, it uses a model to detect or explain software. Khan reviews "
    "that design space and its countermeasures [8]; Kunwar et al. systematise "
    "transformer-based malware analysis [9]; Fujii and Yamagishi test whether an "
    "LLM supports static analysis in practice [10]. These systems use a model as "
    "the analyst. Our question is what a detector can see in a sample that uses a "
    "model as a component, and the two are not the same problem: an LLM-assisted "
    "analyst inherits the same evidential problem measured here, because the file "
    "still has to contain something for the model to reason over.",
    "Closest to our negative result is recent work on AI-generated malware. "
    "Roedig et al. show that AI-generated shell-script permutations evade static "
    "analysis while their runtime behaviour stays largely invariant, and argue for "
    "behaviour-centric detection [11]. Our corpus is the complementary case: "
    "samples that call a model at runtime, where the static signal is a proxy for "
    "a runtime property. Both results point the same way, that the durable "
    "evidence for this class is behavioural.",
    "The runtime model call is also an attack surface in its own right. A prompt "
    "is data from an untrusted source that steers a model's actions, which is the "
    "prompt-injection problem in agent systems [12]. For malware the untrusted "
    "content is the model's instruction set, which is a reason to expect this "
    "class to grow rather than shrink.",
    "Where this work is weaker than the literature it sits between: the corpus is "
    "27 samples from three named families plus a tag-derived group, labelled from "
    "feed metadata rather than from our own dynamic analysis; the clean set is one "
    "platform, 189 Windows binaries from three vendor packages; behavioural "
    "detection, which the AI-generated-malware result suggests is the more robust "
    "direction [11], is not evaluated; and no adversarial claim is made, since an "
    "adversary who reads this paper knows which grammar to avoid. Section 8 states "
    "these as threats to validity.",
]

ABSTRACT_ADD = (
    "The same corpus lets us measure the detection content the community "
    "publishes for this class. The hand-written indicator rule set published with "
    "this artifact detects none of the six PromptSpy packages and none of the "
    "seven PromptLock samples, while raising no false positive on 151 ordinary "
    "malware samples or on 189 clean PE files: on this corpus it is silent, not "
    "specific, and the reason is measurable at the level of individual string "
    "classes. Adding the classes its conditions lack, taken from the same vendor "
    "reports, raises detection to 5 of 6 PromptSpy packages and 7 of 7 PromptLock "
    "samples at 0% false positives, and to 14 of 27 corpus-wide. The corpus is "
    "also the entire public inventory of these families on the feed it was drawn "
    "from, so this paper states that generalisation limit up front; on 36 "
    "held-out samples from adjacent populations the rules raise no false positive "
    "and the additions correctly stay silent."
)

POPULATION = (
    "A population ceiling belongs here rather than at the end. The corpus is not "
    "a sample of a larger population; on this feed it is the population. "
    "MalwareBazaar holds 7 PromptLock samples, 6 PromptSpy, 6 CLOSEDQUORUM, 6 "
    "under the tag ai, 1 under llm and 1 under ollama, and every one of them is in "
    "the corpus [13]. Every rate in this paper is therefore measured on the entire "
    "known public inventory of its families: the numbers describe those families "
    "completely and say nothing about a future sample that departs from them. "
    "Section 6 returns to what that means for a held-out measurement."
)

NEW_INTRO = (
    "A third detector enters the comparison: the hand-written indicator set "
    "published with this artifact, four YARA rules over 38 string literals, dated "
    "2026-11-30 and snapshotted at commit e756bdda of the project repository on "
    "2026-12-05 [14]. It belongs to the same class of content the vendor "
    "literature publishes and was built by the same method: take the indicator "
    "classes from a vendor report, require a combination so no single common "
    "string fires alone, and validate against benign fixtures. It is the cleanest "
    "test of whether that method transfers from reports to samples, because the "
    "rules are dated five days before this corpus was frozen."
)
NEW_BODY = (
    "Two numbers carry the result. On PromptSpy the set detects nothing, in each "
    "of three scan modes: the raw APK bytes, every decompressed entry separately, "
    "and the whole package. It also raises no false positive on 151 ordinary "
    "malware samples or on 189 clean PE files. On this corpus the rules are "
    "silent, not specific. A detector that fires on nothing has a 0% "
    "false-positive rate for the wrong reason, and reporting the two figures "
    "without that sentence would overstate the result."
)
CLASS_INTRO = (
    "Table 5 gives the reason. Per rule, how many files in each set contain at "
    "least one string of each class its condition names, with the case "
    "sensitivity the rule declares."
)
CLASS_BODY_1 = (
    "For PromptSpy the endpoint class and the Windows process-injection class are "
    "absent from all six packages: the family is Android, and the rules are "
    "desktop-binary shaped. The prompt class is present in six of six. The miss is "
    "therefore not a shortage of evidence; it is that the evidence is of a kind "
    "the rule set cannot see."
)
CLASS_BODY_2 = (
    "For PromptLock the picture is sharper. The endpoint class is present in all "
    "seven samples and the prompt class in all seven. The script-engine class - "
    "PowerShell, -enc, IEX, Invoke-Expression, luaopen_ - is present in none. One "
    "missing class is the whole difference between 0 of 7 and 7 of 7, and the rule "
    "that misses is the one named for the family. Arm A's tier-3 family rule "
    "reaches 7 of 7 on the same seven files."
)
CORPUS_WIDE = (
    "Corpus-wide the set detects 2 of 27 (7.4%), both CLOSEDQUORUM samples, "
    "against arm A's 10 of 27 and arm B's 13 of 27 on identical inputs at the same "
    "false-positive budget."
)
STRUCTURAL = (
    "A structural constraint, not a rule defect. The Android samples carry their "
    "evidence in different files inside one package. classes.dex holds the "
    "Accessibility Service and MediaProjection surface; "
    "lib/arm64-v8a/libdroidvnc-ng.so, and the other three ABIs, hold the VNC "
    "server. A per-file rule can never satisfy a condition that names both, which "
    "is why the same rules score 1 of 6 when each entry is scanned separately and "
    "5 of 6 when the package is scanned as one buffer. This is a property of the "
    "container rather than of this rule set: any condition that combines "
    "indicators living in different members of a package has to be evaluated at "
    "package level, and a file-level scanner will report it as blind. It is the "
    "same structural reason compressed containers are arm B's blind spot, seen "
    "from the other side."
)
SUPPORTS_NEW = (
    "What this section supports. Published detection content for this class is "
    "written from reports, and reports describe the stock build. The classes the "
    "reports emphasize are the ones that appear in the sample, and the classes "
    "they omit are the ones the sample needs to be caught by. The failure is not "
    "one of tuning; it is a failure of coverage, visible at the level of the "
    "individual string class."
)
LIMITS_NEW = (
    "What it does not support. Four rules are not the vendor literature. Only the "
    "file-level YARA rules were tested; the project's Sigma rule needs "
    "process-creation telemetry and cannot be scored by scanning files. The "
    "Android samples were also scanned with every decompressed entry searched "
    "separately, which is generous to the detector and still returns 0 of 6. One "
    "snapshot of the rules, one corpus, no tuning: this measures the rules as "
    "published, not the best they could be. The held-out set adds two limits that "
    "are stated rather than fixed: four of its 36 samples are RAR archives whose "
    "members this environment cannot extract, so those were scanned as received "
    "rather than unpacked, and nested archives were unpacked one level only. "
    "Recursing would have changed the instrument after the freeze."
)
V2 = (
    "v2. Adding the missing classes from the same two vendor reports - the Gemini "
    "endpoint and hardcoded prompt for PromptSpy, the Ollama and Lua combination "
    "for PromptLock, package-level evaluation for Android - takes the same harness "
    "to 5 of 6 PromptSpy packages and 7 of 7 PromptLock samples, with 0 of 151 and "
    "0 of 189 false positives, and 14 of 27 corpus-wide against 2 of 27. The "
    "number is understood rather than tuned: the single PromptSpy miss, "
    "4ee3b09dd9a7, is the sample ESET identifies by that hash as "
    "Android/Phishing.Agent.M, the companion trojan signed with the same "
    "certificate, not the VNC payload. One caveat travels with that number: v2 was "
    "written with this corpus in view, so the before-and-after is a matched pair "
    "on identical inputs, not a generalisation claim."
)
HELDOUT = (
    "Held out. The list and the rules were frozen before the first download: 36 "
    "samples unseen by either rule set, drawn from AI-brand tags on the same feed, "
    "every SHA-256 verified against the hash requested, and no rule, threshold or "
    "list changed afterwards. As received, neither rule set detects any of the 36; "
    "with one level of nested archive unpacked and every member scanned, v2 "
    "detects 1 of 36, and that one is matched by a v1 rule, so none of the "
    "additions fires. False positives on the two control sets are unchanged at 0 "
    "of 151 and 0 of 189. The 1 of 36 is not a detection rate and should not be "
    "read as one: on the same 36 samples arm A's tier profile is T1 on 21, T2 on 1 "
    "and T3 on 2, and tier 1 is the tier that fires on 81.0% of clean PE files. "
    "Exactly one of the 36 carries the runtime combination these rules require. "
    "What makes the ratio something other than a detection rate is the population "
    "stated in Section 4: the feed holds no unseen samples of the population these "
    "rules target, so the measurement cannot be made on that population today, and "
    "on 36 unseen samples of adjacent populations the rules raise no false "
    "positive while v2's additions correctly stay silent."
)

SUPPORTS_ADD = (
    "Supported, and new in this version: that the detection content published for "
    "this class fails on real samples for a reason that can be named. The "
    "hand-written indicator set detects 0 of 6 PromptSpy packages and 0 of 7 "
    "PromptLock samples at a 0% false-positive rate, and the class-level analysis "
    "in Section 6 shows which indicator classes are absent and why. Also "
    "supported: that adding the missing classes from the same reports recovers "
    "detection on the same inputs, 5 of 6 and 7 of 7 at 0% false positives, and "
    "that Android rules have to be evaluated at package level because the evidence "
    "is split across files inside the package."
)
NOT_SUPPORTS_ADD = (
    "Not supported, and this is new in this version: that the 14-of-27 in-sample "
    "figure generalises. The held-out set of 36 unseen samples contains one sample "
    "carrying the runtime combination, so it measures specificity rather than "
    "detection, and the feed holds no unseen samples of the target population at "
    "all. The population ceiling stated in Section 4 is the honest bound on every "
    "rate in this paper."
)
ARTIFACT_ADD = (
    "The rule set evaluated in Section 6 is published, including the v2 rules "
    "added in this version, at https://github.com/fouadbehtaher/llm-malware-hunter "
    "[14], with its tests. The evaluation harness for that section - lmh_eval.py, "
    "diag_classes.py, freeze_holdout.py, download_holdout.py, holdout_eval.py and "
    "the table generators - together with the rule snapshots, the frozen held-out "
    "list and every result file, is in detector_eval/ of the artifact repository "
    "at https://github.com/fouadbehtaher/decodetrace (commit ab52446), which also "
    "carries the rest of the artifact archived at DOI 10.5281/zenodo.24871374. No "
    "malware sample is in the repository; the corpus manifests and their hashes "
    "are."
)

REFERENCES = [
    "Cisco Talos. Cognitive Artifact Intelligence Research Network (CAIRN). "
    "GitHub repository, 2026. https://github.com/Cisco-Talos/CAIRN",
    "L. Stefanko. PromptSpy ushers in the era of Android threats using GenAI. "
    "ESET Research, 19 February 2026. https://www.eset.com/blog/en/research/"
    "promptspy-ushers-in-era-android-threats-using-genai/",
    "A. Cherepanov and P. Strýček. First known AI-powered ransomware uncovered by "
    "ESET Research (PromptLock). WeLiveSecurity, 26 August 2025. "
    "https://www.welivesecurity.com/en/ransomware/"
    "first-known-ai-powered-ransomware-uncovered-eset-research/",
    "CERT-UA. Cyberattacks by UAC-0001 against the security and defence sector "
    "using LAMEHUG, which uses a large language model (CERT-UA#16039). 17 July "
    "2025. https://cert.gov.ua/article/6284730",
    "Google Threat Intelligence Group. GTIG AI Threat Tracker: Advances in Threat "
    "Actor Usage of AI Tools. Google Cloud Blog, 5 November 2025. "
    "https://cloud.google.com/blog/topics/threat-intelligence/"
    "threat-actor-usage-of-ai-tools",
    "F. Taher. When Malware Asks the Model: A Survey of AI-Integrated Malware and "
    "Defensive Guidance, with a Case Study of the VOLTA-AUTODOXER Infostealer. "
    "Zenodo, 28 November 2026. DOI 10.5281/zenodo.24614855.",
    "M. R. Raz, M. Udeshi, P. V. S. Charan, P. Krishnamurthy, F. Khorrami, and "
    "R. Karri. Ransomware 3.0: Self-Composing and LLM-Orchestrated. "
    "arXiv:2508.20444, 2025.",
    "M. A.-Z. Khan. Exploring LLMs for Malware Detection: Review, Framework "
    "Design, and Countermeasure Approaches. arXiv:2409.07587, 2024.",
    "P. Kunwar, K. Aryal, M. Gupta, M. Abdelsalam, and E. Bertino. SoK: Leveraging "
    "Transformers for Malware Analysis. arXiv:2405.17190, 2024.",
    "S. Fujii and R. Yamagishi. Feasibility Study for Supporting Static Malware "
    "Analysis Using LLM. arXiv:2411.14905, 2024.",
    "U. Roedig, S. Ó. Murphy, I. Ryan, and C. Sreenan. Detecting Vibe-Coded "
    "Malware. In CF '26 Companion: Proceedings of the 23rd ACM International "
    "Conference on Computing Frontiers: Workshops and Special Sessions, 2026. "
    "DOI 10.1145/3801488.3807898.",
    "S. Gulyamov, S. Gulyamov, and A. Rodionov. Prompt Injection Attacks in Large "
    "Language Models and AI Agent Systems: A Comprehensive Review of "
    "Vulnerabilities, Attack Vectors, and Defense Mechanisms. Information, "
    "17(1):54, 2026.",
    "abuse.ch. MalwareBazaar malware sample feed. https://bazaar.abuse.ch/ "
    "(accessed 9 December 2026).",
    "F. Taher. llm-malware-hunter: YARA rules and tooling for AI-integrated "
    "malware. GitHub repository, 2026. "
    "https://github.com/fouadbehtaher/llm-malware-hunter",
]

# key -> (full caption, short title used in the list of tables)
CAPTIONS = {
    "tbl1": ("Table 1. Corpus composition by group, with provenance. Every sample "
             "was hash-verified against the feed.",
             "Corpus composition by group"),
    "tbl2": ("Table 2. Arm A hit rate by group, any rule, with exact "
             "Clopper-Pearson 95% intervals.",
             "Arm A hit rate by group"),
    "tbl3": ("Table 3. Arm A at rule level: detections per rule across the four "
             "groups.",
             "Arm A at rule level"),
    "tbl4": ("Table 4. The hand-written indicator rules against the three sets the "
             "operating point is defined on.",
             "Indicator rules on the three sets"),
    "tbl5": ("Table 5. Why the indicator rules are silent: per-rule class coverage "
             "for PromptSpy and PromptLock.",
             "Per-rule class coverage for PromptSpy and PromptLock"),
    "tbl6": ("Table 6. Arm A and arm B on the same 27 samples at a matched "
             "operating point.",
             "Arm A and arm B at a matched operating point"),
    "tbl7": ("Table 7. Per-sample outcomes for the 27 AI-integrated samples.",
             "Per-sample outcomes"),
}
FIG_CAPTION = ("Figure 1. Arm B's score distribution against the pre-registered "
               "threshold, AI-integrated samples against ordinary malware.")
FIG_SHORT = "Arm B score distribution against the threshold"

# ---------------------------------------------------------------- helpers ---


def body_par(ref, text, style="Normal"):
    return ref.insert_paragraph_before(text, style)


def caption_par(ref, text):
    p = ref.insert_paragraph_before("", "Normal")
    run = p.add_run(text)
    run.italic = True
    run.font.size = Pt(9)
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.keep_with_next = True
    return p


def bookmark(par, name, bid):
    start = OxmlElement("w:bookmarkStart")
    start.set(qn("w:id"), str(bid))
    start.set(qn("w:name"), name)
    end = OxmlElement("w:bookmarkEnd")
    end.set(qn("w:id"), str(bid))
    par._p.insert(0, start)
    par._p.append(end)


def internal_link(par, anchor, text, page, width=58):
    link = OxmlElement("w:hyperlink")
    link.set(qn("w:anchor"), anchor)
    run = OxmlElement("w:r")
    rpr = OxmlElement("w:rPr")
    color = OxmlElement("w:color")
    color.set(qn("w:val"), "1F4E79")
    rpr.append(color)
    run.append(rpr)
    t = OxmlElement("w:t")
    t.text = text
    run.append(t)
    link.append(run)
    par._p.append(link)
    tail = OxmlElement("w:r")
    t2 = OxmlElement("w:t")
    t2.set(qn("xml:space"), "preserve")
    t2.text = " " + "." * max(4, width - len(text)) + " " + str(page)
    tail.append(t2)
    par._p.append(tail)


def make_table(doc, ref, rows, widths):
    table = doc.add_table(rows=len(rows), cols=len(rows[0]))
    table.style = "Light Grid Accent 1"
    table.autofit = False
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            cell = table.cell(i, j)
            cell.text = str(val)
            cell.width = Inches(widths[j])
            for p in cell.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(8)
    for j, w in enumerate(widths):
        table.columns[j].width = Inches(w)
    ref._p.addprevious(table._tbl)
    return table


def page_number_footer(section):
    footer = section.footer
    p = footer.paragraphs[0] if footer.paragraphs else footer.add_paragraph()
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    fld = OxmlElement("w:fldSimple")
    fld.set(qn("w:instr"), "PAGE")
    p._p.append(fld)


def load_tables():
    d = json.load(open(os.path.join(HERE, "results_lmh.json")))
    cc = json.load(open(os.path.join(HERE, "class_coverage.json")))
    pr, ps, ctrl, pe = (d["paper_reference"], d["promptspy_summary"],
                        d["control"], d["clean_pe"])
    t4 = [["Detector", "PromptSpy (n=6)", "ordinary malware (n=151)",
           "clean PE (n=189)"],
          ["hand-written indicator rules, 4 rules",
           f"{ps['package_flagged']}/6", f"{ctrl['flagged']}/151",
           f"{pe['flagged']}/189"],
          ["arm A, 36 admissible of 38 rules",
           f"{pr['armA']['promptspy']}/6", f"{pr['armA']['control']}/151",
           f"{pr['armA']['clean_pe']}/189"],
          ["arm B at its 1% operating point",
           f"{pr['armB']['promptspy']}/6", f"{pr['armB']['control']}/151",
           "1% by construction"]]
    t5 = [["Set", "Rule", "Class coverage (hits / n)", "Fires"]]
    for label, title in (("promptspy", "PromptSpy (n=6)"),
                         ("promptlock", "PromptLock (n=7)")):
        for rule, rec in cc[label].items():
            cov = ", ".join(f"{k} {v}/{rec['n']}" for k, v in rec["class_hits"].items())
            t5.append([title, rule, cov, f"{rec['fire']}/{rec['n']}"])
    return t4, t5


# ---------------------------------------------------------------- build -----


def build(page_map=None):
    pm = page_map or {}
    doc = docx.Document(SRC)
    orig_tables = list(doc.tables)
    bid = [100]
    heads = {}

    def new_bm(par, anchor, title=None):
        bookmark(par, anchor, bid[0])
        bid[0] += 1
        heads[title or anchor] = anchor
        return par

    # 1. version line
    doc.paragraphs[2].text = (
        "v1.4.0, 2026-12-09. Not for distribution or submission. Adds Section 6, "
        "the hand-written indicator rules measured on the same corpus, with the "
        "held-out evaluation and the v2 rule set. Supersedes v1.3.0, which "
        "corrected an incorrect arm A baseline at the primary operating point; "
        "that correction is stated in Section 3.")

    # 2. renumber headings, bookmark them (and the Abstract)
    for p in doc.paragraphs:
        if p.style.name != "Heading 1":
            continue
        txt = p.text.strip()
        if txt == "Abstract":
            new_bm(p, "sec_abstract", "Abstract")
        elif txt == "1. What we asked":
            new_bm(p, "sec_1_what_we_asked", "1. What we asked")
        elif txt in RENUMBER:
            new = RENUMBER[txt]
            p.runs[0].text = new
            for extra in p.runs[1:]:
                extra.text = ""
            new_bm(p, "sec_" + re.sub(r"[^0-9a-z]+", "_", new.lower())[:24], new)

    # 3. Related work before "3. Pre-registration"
    pre = next(p for p in doc.paragraphs
               if p.style.name == "Heading 1" and p.text.startswith("3. Pre-registration"))
    new_bm(body_par(pre, RELATED, "Heading 1"), "sec_related_work", RELATED)
    for text in RELATED_WORK:
        body_par(pre, text)

    # 4. abstract addition after the third abstract paragraph
    for p in doc.paragraphs:
        if p.text.startswith("Arm B's secondary results do hold"):
            nxt = p._p.getnext()
            np_ = doc.add_paragraph(ABSTRACT_ADD, "Normal")
            nxt.addprevious(np_._p)
            break

    # 5. population ceiling into Section 4 (Corpus)
    for p in doc.paragraphs:
        if p.text.startswith("Every MalwareBazaar"):
            nxt = p._p.getnext()
            np_ = doc.add_paragraph(POPULATION, "Normal")
            nxt.addprevious(np_._p)
            break

    # 6. citations into the existing text
    def replace_span(needle, replacement):
        for p in doc.paragraphs:
            if needle in p.text:
                txt = p.text.replace(needle, replacement, 1)
                for r in list(p.runs):
                    r.text = ""
                p.runs[0].text = txt
                return True
        print("WARN not found:", needle[:50])
        return False

    replace_span("Cisco Talos CAIRN project (MIT),", "Cisco Talos CAIRN project [1],")
    replace_span("Every MalwareBazaar sample was pulled",
                 "Every MalwareBazaar [13] sample was pulled")
    replace_span("in the code and in section 5 rather than",
                 "in the code and in section 7 rather than")

    # 7. Section 6, inserted in order before the Arm B heading
    armb = next(p for p in doc.paragraphs
                if p.style.name == "Heading 1" and p.text.startswith("7. Arm B"))
    t4rows, t5rows = load_tables()
    new_bm(body_par(armb, NEW_SECTION, "Heading 1"), "sec_rules", NEW_SECTION)
    body_par(armb, NEW_INTRO)
    new_bm(caption_par(armb, CAPTIONS["tbl4"][0]), "tbl4")
    make_table(doc, armb, t4rows, [1.9, 1.3, 1.5, 1.3])
    body_par(armb, NEW_BODY)
    body_par(armb, CLASS_INTRO)
    new_bm(caption_par(armb, CAPTIONS["tbl5"][0]), "tbl5")
    make_table(doc, armb, t5rows, [1.1, 2.0, 2.2, 0.7])
    for text in (CLASS_BODY_1, CLASS_BODY_2, CORPUS_WIDE,
                 STRUCTURAL, SUPPORTS_NEW, LIMITS_NEW, V2, HELDOUT):
        body_par(armb, text)

    # 8. Section 9 additions
    for p in doc.paragraphs:
        if p.text.startswith("Also not supported: that the instrument generalises"):
            nxt = p._p.getnext()
            for text in (SUPPORTS_ADD, NOT_SUPPORTS_ADD):
                np_ = doc.add_paragraph(text, "Normal")
                nxt.addprevious(np_._p)
            break

    # 9. Section 10 artifact addition
    for p in doc.paragraphs:
        if p.text.startswith("Artifact: the frozen pre-registration"):
            np_ = doc.add_paragraph(ARTIFACT_ADD, "Normal")
            p._p.addnext(np_._p)
            break

    # 10. references before the appendix
    app = next(p for p in doc.paragraphs
               if p.style.name == "Heading 1" and p.text.startswith("Appendix"))
    new_bm(body_par(app, "References", "Heading 1"), "sec_refs", "References")
    for i, ref in enumerate(REFERENCES, 1):
        p = body_par(app, f"[{i}] {ref}")
        p.paragraph_format.left_indent = Pt(18)
        p.paragraph_format.first_line_indent = Pt(-18)
        for r in p.runs:
            r.font.size = Pt(9)

    # 11. captions for the four original tables, the appendix table and the figure
    def caption_above(tbl, key):
        cap = doc.add_paragraph("", "Normal")
        run = cap.add_run(CAPTIONS[key][0])
        run.italic = True
        run.font.size = Pt(9)
        cap.paragraph_format.space_before = Pt(6)
        cap.paragraph_format.space_after = Pt(3)
        cap.paragraph_format.keep_with_next = True
        tbl._tbl.addprevious(cap._p)
        new_bm(cap, key)

    new_bm(app, "sec_appendix", "Appendix: per-sample outcomes")

    for key, tbl in zip(("tbl1", "tbl2", "tbl3", "tbl6"), orig_tables[:4]):
        caption_above(tbl, key)
    caption_above(orig_tables[4], "tbl7")

    figp = next(p for p in doc.paragraphs if "graphic" in p._p.xml)
    cap = doc.add_paragraph("", "Normal")
    run = cap.add_run(FIG_CAPTION)
    run.italic = True
    run.font.size = Pt(9)
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    figp._p.addnext(cap._p)
    figp.paragraph_format.keep_with_next = True
    new_bm(cap, "fig1")
    prev = figp._p.getprevious()
    if prev is not None and prev.tag == qn("w:p"):
        par = Paragraph(prev, doc)
        if "Figure 1" not in par.text:
            par.add_run(" Figure 1 plots the same scores against the threshold.")

    # 12. front matter, built at the end then moved in order before the title
    title = doc.paragraphs[0]
    front = []

    def f_head(text):
        front.append(doc.add_paragraph(text, "Heading 1"))

    def f_line(anchor, label, page, width=58):
        p = doc.add_paragraph("", "Normal")
        internal_link(p, anchor, label, page, width)
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(3)
        p.paragraph_format.line_spacing = 1.0
        front.append(p)

    f_head("Contents")
    for name in ("1. What we asked", RELATED, "3. Pre-registration", "4. Corpus",
                 "5. Arm A: the published rules, measured", NEW_SECTION,
                 "7. Arm B: decode and recover", "8. Threats to validity",
                 "9. What this supports and what it does not", "10. Artifact",
                 "References", "Appendix: per-sample outcomes"):
        f_line(heads.get(name, ""), name, pm.get(name, 0))
    f_head("List of tables")
    for key in ("tbl1", "tbl2", "tbl3", "tbl4", "tbl5", "tbl6", "tbl7"):
        num = CAPTIONS[key][0].split(".", 1)[0]
        f_line(key, f"{num}. {CAPTIONS[key][1]}", pm.get(key, 0), width=72)
    f_head("List of figures")
    f_line("fig1", f"Figure 1. {FIG_SHORT}", pm.get("fig1", 0), width=72)
    version = next(p for p in doc.paragraphs
                   if p.text.startswith("v1.4.0, 2026-12-09"))
    for p in reversed(front):
        version._p.addnext(p._p)
    front[0].paragraph_format.page_break_before = True
    for p in doc.paragraphs:
        if p.style.name == "Heading 1" and p.text.strip() == "Abstract":
            p.paragraph_format.page_break_before = True
            break

    # 12b. author line under the subtitle
    for p in doc.paragraphs:
        if p.text.startswith("A pre-registered measurement on real samples"):
            ap = doc.add_paragraph("Fouad Taher", "Normal")
            for r in ap.runs:
                r.bold = True
            p._p.addnext(ap._p)
            break

    # 12c. breathing room after every table
    for el in doc.element.body.iterchildren():
        if el.tag == qn("w:tbl"):
            nxt = el.getnext()
            if nxt is not None and nxt.tag == qn("w:p"):
                Paragraph(nxt, doc).paragraph_format.space_before = Pt(8)

    # 13. footer + properties
    page_number_footer(doc.sections[0])
    cp = doc.core_properties
    cp.title = "String-anchored detection of AI-integrated malware is inverted"
    cp.author = "Fouad Taher"
    cp.subject = ("Pre-registered measurement of detection content for "
                  "AI-integrated malware")
    cp.comments = "v1.4.0 draft, not for distribution"
    cp.keywords = ("malware detection; YARA; LLM-integrated malware; "
                   "pre-registration; negative result")

    os.makedirs(OUTDIR, exist_ok=True)
    doc.save(DOCX)
    return DOCX


def render():
    subprocess.run(["soffice", "--headless", "--convert-to", "pdf",
                    "--outdir", OUTDIR, DOCX], check=True, capture_output=True)
    return PDF


def measure():
    out = subprocess.run(["pdftotext", "-layout", PDF, "-"],
                         capture_output=True, text=True).stdout
    pages = out.split("\f")
    keys = ["1. What we asked"] + list(RENUMBER.values()) + [RELATED, NEW_SECTION, "References",
                                      "Appendix: per-sample outcomes"]
    page_map = {}

    def find(pred):
        for i, pg in enumerate(pages):
            for line in pg.splitlines():
                if pred(line.strip()):
                    return i + 1
        return None

    for name in keys:
        pg = find(lambda line, n=name: line == n)
        if pg:
            page_map[name] = pg
    for key in CAPTIONS:
        num = CAPTIONS[key][0].split(".", 1)[0]
        pg = find(lambda line, t=num: line.startswith(t + ".") and "..." not in line)
        if pg:
            page_map[key] = pg
    pg = find(lambda line: line.startswith("Figure 1. Arm") and "..." not in line)
    if pg:
        page_map["fig1"] = pg
    return page_map


if __name__ == "__main__":
    build(None)
    render()
    pm = measure()
    print("measured:", json.dumps(pm, indent=1))
    json.dump(pm, open("/tmp/pm.json", "w"))
    build(pm)
    render()
    print("done:", DOCX)
