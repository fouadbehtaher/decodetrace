#!/usr/bin/env python3
"""Arm A: the published CAIRN rule set, raw bytes, no decoding.

Scores three groups: AI-integrated malware, ordinary malware, and clean files.
Reports hit rates per tier so the specificity question can be answered.
"""
import json, os, sys, time
import yara

RULES = os.environ.get("CAIRN_RULES", "cairn_rules_stock.yar")  # published CAIRN set, stock build
FILES = "corpus/files"
LOG = "corpus/pull_log.json"


def tier(rule_name):
    return rule_name.split("_")[0] if rule_name.startswith(("T1_", "T2_", "T3_")) else "other"


def main():
    rules = yara.compile(filepath=RULES)
    log = json.load(open(LOG))
    ai_man = json.load(open("corpus/frozen_ai_manifest.json"))
    ctl_man = json.load(open("corpus/frozen_control_subset.json"))
    ai = set(ai_man); ctl = set(ctl_man)
    ai_meta = json.load(open("corpus/manifest_raw.json"))["samples"]
    ctl_meta = json.load(open("corpus/frozen_control_meta.json"))

    rows = {}
    def scan(path, label, meta):
        try:
            m = rules.match(path, timeout=60)
        except Exception as e:
            return {"label": label, "error": str(e)[:120]}
        names = sorted({x.rule for x in m})
        return {"label": label, "file_type": (meta or {}).get("file_type", ""),
                "family": (meta or {}).get("signature", ""),
                "hits": names, "tiers": sorted({tier(n) for n in names}),
                "size": os.path.getsize(path)}

    t0 = time.time()
    for h, rec in log.items():
        if not rec.get("verified"):
            continue
        p = rec["file"]
        label = "ai" if h in ai else ("control" if h in ctl else "other")
        meta = ai_meta.get(h) if label == "ai" else ctl_meta.get(h)
        rows[h] = scan(p, label, meta)

    # clean corpora
    clean = []
    for root in ("/usr/bin", "/bin"):
        if os.path.isdir(root):
            for n in sorted(os.listdir(root)):
                p = os.path.join(root, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    clean.append(p)
    stdlib = []
    for base in ("/usr/lib/python3.10", "/usr/lib/python3/dist-packages"):
        for root, _, fs in os.walk(base):
            for n in fs:
                if n.endswith(".py"):
                    stdlib.append(os.path.join(root, n))
    clean = sorted(set(clean))[:4000]
    stdlib = sorted(set(stdlib))[:1500]
    for p in clean:
        rows["clean:" + p] = scan(p, "clean_bin", {})
    for p in stdlib:
        rows["clean:" + p] = scan(p, "clean_src", {})

    json.dump(rows, open("corpus/armA_results.json", "w"), indent=1)

    def summarize(label):
        rs = [r for r in rows.values() if r["label"] == label and "hits" in r]
        n = len(rs)
        anyhit = sum(1 for r in rs if r["hits"])
        t1 = sum(1 for r in rs if "T1" in r["tiers"])
        t2 = sum(1 for r in rs if "T2" in r["tiers"])
        t3 = sum(1 for r in rs if "T3" in r["tiers"])
        return {"n": n, "any": anyhit, "any_pct": round(100*anyhit/max(n,1), 1),
                "T1": t1, "T1_pct": round(100*t1/max(n,1), 1),
                "T2": t2, "T2_pct": round(100*t2/max(n,1), 1),
                "T3": t3, "T3_pct": round(100*t3/max(n,1), 1)}

    print(f"scanned {len(rows)} files in {time.time()-t0:.0f}s\n")
    print(f"{'group':12s} {'n':>5s} {'any%':>6s} {'T1%':>6s} {'T2%':>6s} {'T3%':>6s}")
    summary = {}
    for label in ("ai", "control", "clean_bin", "clean_src"):
        s = summarize(label); summary[label] = s
        print(f"{label:12s} {s['n']:5d} {s['any_pct']:6.1f} {s['T1_pct']:6.1f} {s['T2_pct']:6.1f} {s['T3_pct']:6.1f}")
    # by file type for the malware groups
    print("\nby file type (any-tier hit %):")
    for label in ("ai", "control"):
        by = {}
        for r in rows.values():
            if r["label"] == label and "hits" in r:
                by.setdefault(r["file_type"], []).append(1 if r["hits"] else 0)
        for ft, v in sorted(by.items()):
            print(f"  {label:8s} {ft:5s} n={len(v):4d} hit={100*sum(v)/len(v):5.1f}%")
    json.dump(summary, open("corpus/armA_summary.json", "w"), indent=1)


if __name__ == "__main__":
    main()
