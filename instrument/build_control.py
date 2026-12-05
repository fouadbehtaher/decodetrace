#!/usr/bin/env python3
"""Build the ordinary-malware control manifest: common families, no AI tagging."""
import json, os, time, urllib.parse, urllib.request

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
SIGS = ["AgentTesla", "AsyncRAT", "Remcos", "njRAT", "Formbook", "RedLineStealer",
        "LummaStealer", "Vidar", "SnakeKeylogger", "QuasarRAT", "XWorm", "DCRat",
        "Mirai", "Gafgyt", "Tsunami"]


def call(payload, key):
    req = urllib.request.Request(API, data=urllib.parse.urlencode(payload).encode(),
                                 headers={"Auth-Key": key})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def main():
    key = auth_key()
    ai = set(json.load(open("corpus/frozen_ai_manifest.json")))
    out, meta = [], {}
    for s in SIGS:
        try:
            d = call({"query": "get_siginfo", "signature": s}, key)
        except Exception as e:
            print(f"{s:16s} ERR {e}"); time.sleep(2); continue
        data = d.get("data") or []
        added = 0
        for it in data:
            h = it.get("sha256_hash")
            if not h or h in ai or h in meta:
                continue
            if "ai" in [t.lower() for t in (it.get("tags") or [])]:
                continue
            out.append(h)
            meta[h] = {"file_type": it.get("file_type"), "signature": it.get("signature"),
                       "first_seen": it.get("first_seen"), "tags": it.get("tags")}
            added += 1
        print(f"{s:16s} {d.get('query_status'):14s} +{added} (total {len(out)})")
        time.sleep(1.2)
    json.dump(out, open("corpus/frozen_control_manifest.json", "w"), indent=1)
    json.dump(meta, open("corpus/frozen_control_meta.json", "w"), indent=1)
    types = {}
    for m in meta.values():
        types[m["file_type"]] = types.get(m["file_type"], 0) + 1
    print("\ncontrol hashes:", len(out), "by type:", types)


if __name__ == "__main__":
    main()
