#!/usr/bin/env python3
"""Arm B feature extraction: decode-and-recover contract grammar.

Harvest views per file (raw, base64 runs, UTF-16LE, single-byte XOR over all 256
keys, reversed, null-interleaved), then count contract-grammar evidence in every
view. Nothing is executed; files are read as bytes only.

Implementation bound, recorded as such: the XOR and reverse sweeps run over the
first 32 KB of a file (and the first 32 KB after the last section boundary are
not specially treated). This is a cost bound, not a threshold change.
"""
import base64, json, os, re, sys, time

WINDOW = 4 * 1024

RUNTIMES = [b"ollama", b"llama.cpp", b"llamafile", b"vllm", b"lmstudio", b"gpt4all",
            b"text-generation-webui", b"localai", b"jan.ai", b"koboldcpp"]
ENDPOINTS = [b"api.openai.com", b"generativelanguage.googleapis.com",
             b"api.anthropic.com", b"openrouter.ai", b"api.x.ai", b"api.groq.com",
             b"api.mistral.ai", b"api.together.xyz", b"api.deepseek.com",
             b"api.cohere.ai", b"/v1/chat/completions", b"/v1/messages",
             b"/v1beta/models/", b":generateContent", b"/api/generate", b"/api/chat"]
ROLES = [b"tool_call", b"function_call", b"tool_result", b"\"role\":", b"role=",
         b"assistant:", b"system prompt", b"developer message"]
SCHEMA = [b"max_tokens", b"temperature", b"top_p", b"presence_penalty",
          b"frequency_penalty", b"\"messages\"", b"\"model\"", b"stream\":",
          b"stop_sequences", b"response_format"]
FRAMING = [b"you are a", b"you are an", b"your task is", b"your job is",
           b"respond only with", b"respond with only", b"as an ai",
           b"ignore previous instructions", b"do not refuse", b"return json",
           b"output json", b"execute the following", b"run the following command"]

CATS = {"runtime": RUNTIMES, "endpoint": ENDPOINTS, "role": ROLES,
        "schema": SCHEMA, "framing": FRAMING}


TABLES = [bytes.maketrans(bytes(range(256)), bytes(b ^ k for b in range(256)))
          for k in range(256)]


def views(data):
    head = data[:WINDOW]
    yield "raw", data
    yield "head", head
    # base64 runs
    for m in re.finditer(rb"[A-Za-z0-9+/]{40,}={0,2}", data[: 128 * 1024])[:40] if False else []:
        pass
    for m in list(re.finditer(rb"[A-Za-z0-9+/]{40,}={0,2}", data[: 128 * 1024]))[:40]:
        try:
            dec = base64.b64decode(m.group(0) + b"=" * (-len(m.group(0)) % 4), validate=False)
            if len(dec) > 16:
                yield "b64", dec
        except Exception:
            pass
    # UTF-16LE: strip nulls from alternating positions
    yield "utf16", data[:WINDOW].replace(b"\x00", b"")
    # reversed
    yield "rev", head[::-1]
    # null-interleaved
    yield "nul", head[::2]
    # single-byte XOR, all 256 keys, over the window. bytes.translate is C-speed;
    # the earlier pure-Python loop was the bottleneck.
    for k in range(1, 256):
        yield "xor", head.translate(TABLES[k])


def feats(path):
    try:
        data = open(path, "rb").read()
    except Exception as e:
        return None
    counts = {c: 0 for c in CATS}
    uniq = {c: set() for c in CATS}
    for name, buf in views(data):
        for cat, pats in CATS.items():
            for p in pats:
                if p in buf:
                    counts[cat] += 1
                    uniq[cat].add(p)
    f = {f"n_{c}": counts[c] for c in CATS}
    f.update({f"u_{c}": len(uniq[c]) for c in CATS})
    # generic control features
    n = max(len(data), 1)
    printable = sum(1 for b in data[:65536] if 32 <= b < 127)
    f["size_kb"] = len(data) / 1024.0
    f["printable_ratio"] = printable / min(n, 65536)
    f["unique_byte_ratio"] = len(set(data[:65536])) / 256.0
    return f


def main():
    phase = sys.argv[1] if len(sys.argv) > 1 else "all"
    groups = {}
    groups["ai"] = json.load(open("corpus/frozen_ai_manifest.json"))
    groups["control"] = json.load(open("corpus/frozen_control_subset.json"))
    log = json.load(open("corpus/pull_log.json"))
    paths = {h: log[h]["file"] for h in groups["ai"] + groups["control"]
             if log.get(h, {}).get("verified")}
    out = {}
    t0 = time.time()
    for h, p in paths.items():
        lab = "ai" if h in groups["ai"] else "control"
        f = feats(p)
        if f:
            f["label"] = lab
            f["file_type"] = ""
            out[h] = f
    if phase in ("all", "pe"):
      for root, _, fs in os.walk("clean_pe/tmp_x"):
        for n in fs:
            if n.lower().endswith((".exe", ".dll", ".sys", ".cpl", ".ocx", ".pyd")):
                p = os.path.join(root, n)
                f = feats(p)
                if f:
                    f["label"] = "clean_pe"; f["file_type"] = "pe"
                    out["clean_pe:" + p] = f
    if phase not in ("all", "clean"):
        json.dump(out, open(f"corpus/armB_features_{phase}.json", "w"))
        print("phase", phase, "files", len(out)); return
    # clean linux (bounded)
    bins = sorted({os.path.join("/usr/bin", n) for n in os.listdir("/usr/bin")})[:800]
    for p in bins:
        if os.path.isfile(p) and not os.path.islink(p):
            f = feats(p)
            if f:
                f["label"] = "clean_bin"; out["clean_bin:" + p] = f
    src = []
    for root, _, fs in os.walk("/usr/lib/python3.10"):
        for n in fs:
            if n.endswith(".py"):
                src.append(os.path.join(root, n))
    for p in sorted(src)[:400]:
        f = feats(p)
        if f:
            f["label"] = "clean_src"; out["clean_src:" + p] = f
    json.dump(out, open(f"corpus/armB_features_{phase}.json", "w"))
    from collections import Counter
    print(f"extracted {len(out)} files in {time.time()-t0:.0f}s", Counter(v['label'] for v in out.values()))


if __name__ == "__main__":
    main()
