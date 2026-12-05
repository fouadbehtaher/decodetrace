#!/usr/bin/env python3
"""Resumable, hash-verifying MalwareBazaar puller (scan-only corpus).

Usage: pull.py <manifest.json> <max_new> [--class ai|ordinary]
Skips anything already downloaded; verifies SHA-256 of every extracted member.
Nothing is executed.
"""
import hashlib, json, os, subprocess, sys, time, urllib.parse, urllib.request

API = "https://mb-api.abuse.ch/api/v1/"
# abuse.ch Auth-Key: supply it in the environment (MB_AUTH_KEY), or point
# MB_AUTH_KEY_FILE at a file holding it. Never commit the key itself.
KEYFILE = os.environ.get("MB_AUTH_KEY_FILE", "")


def auth_key():
    k = os.environ.get("MB_AUTH_KEY", "").strip()
    if k:
        return k
    if KEYFILE and os.path.exists(KEYFILE):
        return open(KEYFILE).read().strip()
    raise SystemExit("set MB_AUTH_KEY (or MB_AUTH_KEY_FILE) to your abuse.ch Auth-Key")
ZIPS = "corpus/zips"; FILES = "corpus/files"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    man_path, max_new = sys.argv[1], int(sys.argv[2])
    hashes = json.load(open(man_path))
    if isinstance(hashes, dict):
        hashes = list(hashes)
    key = auth_key()
    logp = "corpus/pull_log.json"
    log = json.load(open(logp)) if os.path.exists(logp) else {}
    new = 0
    for i, h in enumerate(sorted(hashes), 1):
        if log.get(h, {}).get("verified"):
            continue
        if new >= max_new:
            print(f"budget reached ({new} new); resume later"); break
        zp = os.path.join(ZIPS, h + ".zip")
        rec = log.get(h, {"sha256": h})
        if not (os.path.exists(zp) and os.path.getsize(zp) > 0):
            data = urllib.parse.urlencode({"query": "get_file", "sha256_hash": h}).encode()
            req = urllib.request.Request(API, data=data, headers={"Auth-Key": key})
            try:
                with urllib.request.urlopen(req, timeout=90) as r:
                    body = r.read()
            except Exception as e:
                rec["error"] = f"{type(e).__name__}: {e}"; log[h] = rec
                print(f"{h[:12]} ERR {rec['error']}"); json.dump(log, open(logp, "w"), indent=1)
                time.sleep(2); continue
            if body[:2] != b"PK":
                try: rec["error"] = json.loads(body.decode()).get("query_status", "?")
                except Exception: rec["error"] = f"nonzip {len(body)}B"
                log[h] = rec; print(f"{h[:12]} FAIL {rec['error']}")
                json.dump(log, open(logp, "w"), indent=1)
                if rec["error"] in ("rate_limit_exceeded", "no_results"):
                    print("stopping on", rec["error"]); break
                time.sleep(2); continue
            open(zp, "wb").write(body); new += 1; time.sleep(1.2)
        try:
            subprocess.run(["7z", "x", "-y", "-pinfected", "-o" + FILES, zp],
                           check=True, capture_output=True)
        except subprocess.CalledProcessError as e:
            rec["extract_error"] = e.stderr.decode()[:120]; log[h] = rec
            print(f"{h[:12]} EXTRACT FAIL"); json.dump(log, open(logp, "w"), indent=1); continue
        got = None
        for name in os.listdir(FILES):
            p = os.path.join(FILES, name)
            if sha256_file(p) == h:
                got = p; break
        if got:
            rec.update({"file": got, "verified": True}); log[h] = rec
            print(f"{h[:12]} ok {os.path.getsize(got)}B")
        else:
            rec.update({"verified": False}); log[h] = rec; print(f"{h[:12]} HASH MISMATCH")
        json.dump(log, open(logp, "w"), indent=1)
    v = sum(1 for r in log.values() if r.get("verified"))
    print(f"\nverified total {v}; cached zips {len(os.listdir(ZIPS))}")


if __name__ == "__main__":
    main()
