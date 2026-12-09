#!/usr/bin/env python3
"""Download the frozen held-out list from MalwareBazaar and verify every hash.

Reads holdout/HOLDOUT_FREEZE.json only; refuses to run if the freeze is missing.
Each download is a password-protected zip ("infected"); the extracted member's
SHA-256 is checked against the hash asked for and a mismatch is recorded, not
hidden. Nothing is executed.
"""
import hashlib
import json
import os
import subprocess
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
OUT = os.path.join(BASE, "holdout")
ZIPS = os.path.join(OUT, "zips")
FILES = os.path.join(OUT, "files")
API = "https://mb-api.abuse.ch/api/v1/"
KEYFILE = "/home/sandbox/.vault/abuse-ch-auth-key-malwarebazaar-df76b0/password"


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def main():
    freeze = json.load(open(os.path.join(OUT, "HOLDOUT_FREEZE.json")))
    key = open(KEYFILE).read().strip()
    os.makedirs(ZIPS, exist_ok=True)
    os.makedirs(FILES, exist_ok=True)
    logp = os.path.join(OUT, "pull_log_holdout.json")
    log = json.load(open(logp)) if os.path.exists(logp) else {}
    want = [s["sha256"] for s in freeze["selected"]]
    ok = bad = 0
    for i, h in enumerate(want, 1):
        rec = log.get(h, {"sha256": h})
        if rec.get("verified"):
            ok += 1
            continue
        zp = os.path.join(ZIPS, h + ".zip")
        if not (os.path.exists(zp) and os.path.getsize(zp) > 0):
            data = urllib.parse.urlencode({"query": "get_file", "sha256_hash": h}).encode()
            req = urllib.request.Request(API, data=data, headers={"Auth-Key": key})
            try:
                with urllib.request.urlopen(req, timeout=120) as r:
                    body = r.read()
            except Exception as exc:
                rec["error"] = f"{type(exc).__name__}: {exc}"
                log[h] = rec
                print(f"[{i}/{len(want)}] {h[:12]} ERR {rec['error']}")
                json.dump(log, open(logp, "w"), indent=1)
                time.sleep(3)
                continue
            if body[:2] != b"PK":
                try:
                    rec["error"] = json.loads(body.decode()).get("query_status", "?")
                except Exception:
                    rec["error"] = f"non-zip {len(body)}B"
                log[h] = rec
                print(f"[{i}/{len(want)}] {h[:12]} FAIL {rec['error']}")
                json.dump(log, open(logp, "w"), indent=1)
                if rec["error"] in ("rate_limit_exceeded",):
                    print("rate limited; stopping")
                    break
                time.sleep(3)
                continue
            open(zp, "wb").write(body)
            rec["zip"] = f"{len(body)}B"
            time.sleep(1.4)
        try:
            subprocess.run(["7z", "x", "-y", "-pinfected", "-o" + FILES, zp],
                           check=True, capture_output=True)
        except subprocess.CalledProcessError as exc:
            rec["extract_error"] = exc.stderr.decode()[:160]
            log[h] = rec
            print(f"[{i}/{len(want)}] {h[:12]} EXTRACT FAIL")
            json.dump(log, open(logp, "w"), indent=1)
            continue
        got = None
        for name in os.listdir(FILES):
            p = os.path.join(FILES, name)
            if os.path.isfile(p) and sha256_file(p) == h:
                got = name
                break
        if got:
            rec.update(verified=True, file=got, size=os.path.getsize(os.path.join(FILES, got)))
            ok += 1
            print(f"[{i}/{len(want)}] {h[:12]} OK {got}")
        else:
            rec["verify"] = "mismatch"
            bad += 1
            print(f"[{i}/{len(want)}] {h[:12]} HASH MISMATCH")
        log[h] = rec
        json.dump(log, open(logp, "w"), indent=1)
    print(f"\nverified {ok}/{len(want)}, mismatched {bad}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
