#!/usr/bin/env python3
"""Freeze the held-out sample list BEFORE any sample is downloaded or scanned.

Selection is metadata-only: MalwareBazaar signature and tag queries, identical to
the query families used to build the frozen corpus. Nothing here looks at file
content, at the detector, or at any scan result. Every sample already in the
corpus is excluded by hash. The output file records the queries, the API
responses' status, the selected hashes, the sha256 of that hash list, the rules
files' hashes and the harness hash, so the run can be shown to have been frozen
first.

Usage: python3 freeze_holdout.py [--per-query 15] [--cap 40]
"""
import argparse
import hashlib
import json
import os
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
CORPUS = os.path.join(BASE, "corpus")
OUT = os.path.join(BASE, "holdout")
API = "https://mb-api.abuse.ch/api/v1/"
KEYFILE = "/home/sandbox/.vault/abuse-ch-auth-key-malwarebazaar-df76b0/password"

# Frozen query set. The first block is the corpus's own query families; it
# returns zero unseen samples (the corpus holds every MalwareBazaar sample under
# those signatures and tags as of the freeze). The second block is the expansion
# adopted after that: AI-brand tags only. The generic tag "agent" is excluded on
# purpose, because it is dominated by the AgentTesla family name and is not an AI
# marker.
SIGNATURES = ["PromptLock", "PromptSpy", "CLOSEDQUORUM", "LAMEHUG", "PROMPTFLUX",
              "HONESTCUE", "QuietVault", "FRUITSHELL", "MANTLEMAZE"]
TAGS = ["ai", "llm", "ollama", "openai", "gemini", "claude",
        "promptspy", "promptlock", "ai-agent", "chatgpt", "deepseek", "mcp", "gpt"]


def key():
    return open(KEYFILE).read().strip()


def call(payload):
    data = urllib.parse.urlencode(payload).encode()
    req = urllib.request.Request(API, data=data, headers={"Auth-Key": key()})
    with urllib.request.urlopen(req, timeout=90) as r:
        return json.loads(r.read().decode())


def corpus_hashes():
    hashes = set()
    for name in os.listdir(os.path.join(CORPUS, "files")):
        hashes.add(name.split(".")[0])
    for fn in ("manifest_raw.json", "frozen_ai_manifest.json"):
        p = os.path.join(CORPUS, fn)
        if os.path.exists(p):
            d = json.load(open(p))
            hashes |= set(d["samples"] if isinstance(d, dict) else d)
    for fn in ("frozen_control_manifest.json", "frozen_control_subset.json"):
        p = os.path.join(CORPUS, fn)
        if os.path.exists(p):
            d = json.load(open(p))
            if isinstance(d, dict):
                hashes |= set(d.get("samples", d))
            else:
                hashes |= set(d)
    return hashes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--per-query", type=int, default=15)
    ap.add_argument("--cap", type=int, default=40)
    args = ap.parse_args()

    os.makedirs(OUT, exist_ok=True)
    known = corpus_hashes()
    print(f"corpus hashes excluded: {len(known)}")

    snapshots, selected = [], {}
    for kind, names in (("signature", SIGNATURES), ("tag", TAGS)):
        for name in names:
            payload = ({"query": "get_siginfo", "signature": name, "limit": "100"}
                       if kind == "signature" else
                       {"query": "get_taginfo", "tag": name, "limit": "100"})
            try:
                j = call(payload)
            except Exception as exc:
                snapshots.append({"kind": kind, "name": name,
                                  "error": f"{type(exc).__name__}: {exc}"})
                print(f"{kind}:{name} ERROR {exc}")
                time.sleep(2)
                continue
            rows = j.get("data") or []
            status = j.get("query_status")
            fresh = [r for r in rows
                     if r.get("sha256_hash") and r["sha256_hash"] not in known]
            fresh.sort(key=lambda r: r.get("first_seen") or "", reverse=True)
            kept = 0
            for r in fresh:
                if kept >= args.per_query or len(selected) >= args.cap:
                    break
                h = r["sha256_hash"]
                if h in selected:
                    continue
                selected[h] = {"sha256": h,
                               "signature": r.get("signature"),
                               "tags": r.get("tags"),
                               "file_type": r.get("file_type"),
                               "file_name": r.get("file_name"),
                               "first_seen": r.get("first_seen"),
                               "found_by": f"{kind}:{name}"}
                kept += 1
            snapshots.append({"kind": kind, "name": name, "status": status,
                              "returned": len(rows), "unseen": len(fresh),
                              "kept": kept})
            print(f"{kind}:{name} status={status} returned={len(rows)} "
                  f"unseen={len(fresh)} kept={kept} total={len(selected)}")
            time.sleep(1.2)

    hashes = sorted(selected)
    list_blob = "\n".join(hashes).encode()
    freeze = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "purpose": "held-out evaluation of the llm-malware-hunter rules; frozen "
                   "before any sample was downloaded or scanned",
        "selection_rule": (
            "Metadata-only MalwareBazaar queries, the same query families used to "
            "build the frozen corpus. For each query, take the most recent samples "
            f"by first_seen, at most {args.per_query} per query, deduplicated, "
            f"total cap {args.cap}, excluding every hash already in the corpus. "
            "No content inspection, no detector output, no scan result informed "
            "this list."),
        "corpus_hashes_excluded": len(known),
        "queries": snapshots,
        "selected_count": len(hashes),
        "selected_hashes_sha256": hashlib.sha256(list_blob).hexdigest(),
        "rules": {
            "v1": {"file": "ai_runtime_malware.yar",
                   "sha256": hashlib.sha256(open(os.path.join(
                       HERE, "rules", "ai_runtime_malware.yar"), "rb").read()).hexdigest()},
            "v2": {"file": "ai_runtime_malware_v2.yar",
                   "sha256": hashlib.sha256(open(os.path.join(
                       HERE, "rules", "ai_runtime_malware_v2.yar"), "rb").read()).hexdigest()},
        },
        "harness": {"file": "lmh_eval.py",
                    "sha256": hashlib.sha256(open(os.path.join(
                        HERE, "lmh_eval.py"), "rb").read()).hexdigest()},
        "selected": [selected[h] for h in hashes],
    }
    p = os.path.join(OUT, "HOLDOUT_FREEZE.json")
    json.dump(freeze, open(p, "w"), indent=1)
    print(f"\nfreeze written: {p}")
    print(f"selected {len(hashes)} samples; list sha256 {freeze['selected_hashes_sha256']}")
    by = {}
    for h in hashes:
        k = selected[h]["signature"] or "tagged"
        by[k] = by.get(k, 0) + 1
    print("by signature:", json.dumps(by))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
