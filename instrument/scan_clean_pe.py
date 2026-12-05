#!/usr/bin/env python3
"""Arm C, platform-matched: published rules on legitimate Windows PE files."""
import json, os, time, collections
import yara

RULES = os.environ.get("CAIRN_RULES", "cairn_rules_stock.yar")  # published CAIRN set, stock build
ROOT = "clean_pe/tmp_x"
EXTS = (".exe", ".dll", ".sys", ".cpl", ".ocx", ".pyd")


def tier(n):
    return n.split("_")[0] if n.startswith(("T1_", "T2_", "T3_")) else "other"


def main():
    rules = yara.compile(filepath=RULES)
    paths = []
    for root, _, fs in os.walk(ROOT):
        for n in fs:
            if n.lower().endswith(EXTS):
                paths.append(os.path.join(root, n))
    paths.sort()
    t0 = time.time(); rows = {}
    for p in paths:
        try:
            m = rules.match(p, timeout=60)
        except Exception as e:
            rows[p] = {"error": str(e)[:100]}; continue
        names = sorted({x.rule for x in m})
        rows[p] = {"hits": names, "tiers": sorted({tier(n) for n in names}),
                   "size": os.path.getsize(p)}
    json.dump(rows, open("corpus/armC_clean_pe.json", "w"), indent=1)
    ok = [r for r in rows.values() if "hits" in r]
    n = len(ok)
    anyh = sum(1 for r in ok if r["hits"])
    print(f"scanned {n} PE files in {time.time()-t0:.0f}s; any hit {anyh} ({100*anyh/max(n,1):.1f}%)")
    for t in ("T1", "T2", "T3"):
        c = sum(1 for r in ok if t in r["tiers"])
        print(f"  {t}: {c} ({100*c/max(n,1):.1f}%)")
    cnt = collections.Counter()
    for r in ok:
        for h in r["hits"]:
            cnt[h] += 1
    for rule, c in cnt.most_common(12):
        print(f"  {rule:40s} {c}")


if __name__ == "__main__":
    main()
