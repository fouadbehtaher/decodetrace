#!/usr/bin/env python3
"""Arm B evaluation, exactly per PRE-REGISTRATION.md."""
import json, math, os, random, re
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from scipy.stats import binomtest

GRAM = [f"{p}_{c}" for p in ("n", "u") for c in ("runtime", "endpoint", "role", "schema", "framing")]


def load():
    a = json.load(open("corpus/armB_features_pe.json"))
    b = json.load(open("corpus/armB_features_clean.json"))
    rows = dict(a)
    for k, v in b.items():
        rows.setdefault(k, v)
    return rows


def X(rows, cols):
    return np.array([[r.get(c, 0.0) for c in cols] for r in rows], dtype=float)


def fit(rows, cols, seed=0):
    y = np.array([1 if r["label"] == "ai" else 0 for r in rows])
    m = LogisticRegression(max_iter=2000, class_weight="balanced", random_state=seed)
    m.fit(X(rows, cols), y)
    return m


def thr_at_fpr(model, rows, cols, fpr=0.01):
    neg = [r for r in rows if r["label"] == "clean_pe"]
    s = np.sort(model.decision_function(X(neg, cols)))
    k = max(int(math.floor(fpr * len(s))), 1)
    return float(s[-k])


def rule_universe(names_file="cairn_rule_names.txt"):
    """The 38 published rule names: the recorded list, else the YARA source."""
    if os.path.exists(names_file):
        names = [l.strip() for l in open(names_file) if l.strip()]
    else:
        src = open(os.environ.get("CAIRN_RULES", "cairn_rules_stock.yar")).read()
        names = sorted(set(re.findall(r"^rule\s+([A-Za-z0-9_]+)", src, re.M)))
    if len(names) != 38:
        raise SystemExit(f"rule universe is {len(names)} names, expected 38")
    return names


def admissible(universe, pe_hits, cap):
    """Rules whose clean-PE false-positive count is inside the budget.

    A rule absent from pe_hits never fired on a clean PE file: zero hits, which
    is inside any budget of zero or more, so it is admissible.
    """
    return {r for r in universe if pe_hits.get(r, 0) <= cap}


def main():
    rows = load(); keys = list(rows)
    aimeta = json.load(open("corpus/manifest_raw.json"))["samples"]
    fam = {}
    for h in json.load(open("corpus/frozen_ai_manifest.json")):
        fam[h] = (aimeta.get(h, {}) or {}).get("signature") or "tagged"
    ai = [h for h in keys if rows[h]["label"] == "ai"]
    print("group sizes:", {l: sum(1 for r in rows.values() if r['label'] == l)
                           for l in ("ai", "control", "clean_pe", "clean_bin", "clean_src")})

    per = {}
    for f in sorted({fam.get(h, "tagged") for h in ai}):
        held = [h for h in ai if fam.get(h, "tagged") == f]
        train = [rows[h] for h in keys if not (rows[h]["label"] == "ai" and fam.get(h, "tagged") == f)]
        m = fit(train, GRAM); thr = thr_at_fpr(m, train, GRAM)
        for h in held:
            sc = float(m.decision_function(X([rows[h]], GRAM))[0])
            per[h] = {"family": f, "score": sc, "thr": thr, "B": bool(sc > thr)}

    pe = json.load(open("corpus/armC_clean_pe.json")); pe_hits = {}
    for r in pe.values():
        for h in r.get("hits", []):
            pe_hits[h] = pe_hits.get(h, 0) + 1
    n_pe = len(pe); cap = max(int(math.floor(0.01 * n_pe)), 1)
    # The operating point is a budget on the rule set, not on the rules that
    # happened to fire: a rule with zero clean-PE hits has zero false positives
    # and is therefore admissible. Iterating over pe_hits instead of over the
    # rule universe drops every silent rule, which is how v1.2.0 came to report
    # arm A as 0/27 at this operating point.
    universe = rule_universe()
    allowed = admissible(universe, pe_hits, cap)
    silent = [r for r in universe if pe_hits.get(r, 0) == 0]
    assert set(silent) <= allowed, "a rule with zero clean-PE hits must be admissible"
    over = {r: pe_hits[r] for r in universe if pe_hits.get(r, 0) > cap}
    print(f"clean PE n={n_pe}; budget {cap} false positive(s); "
          f"rules kept {len(allowed)}/{len(universe)}, "
          f"of which {len(silent)} silent on clean PE")
    print(f"  excluded for exceeding the budget: {over}")
    arma = json.load(open("corpus/armA_results.json"))
    for h in ai:
        hits = set(arma.get(h, {}).get("hits", []))
        per[h]["A"] = bool(hits & allowed); per[h]["A_rules"] = sorted(hits & allowed)

    b = sum(v["B"] for v in per.values()); a = sum(v["A"] for v in per.values()); n = len(per)
    b_only = sum(1 for v in per.values() if v["B"] and not v["A"])
    a_only = sum(1 for v in per.values() if v["A"] and not v["B"])
    both = sum(1 for v in per.values() if v["A"] and v["B"])
    p = binomtest(b_only, b_only + a_only, 0.5).pvalue if (b_only + a_only) else 1.0
    print(f"\nPRIMARY paired n={n} at <=1% FPR on clean PE")
    print(f"  arm A TPR {a}/{n} = {a/n:.3f}   arm B TPR {b}/{n} = {b/n:.3f}")
    print(f"  B only {b_only} | A only {a_only} | both {both} | McNemar p={p:.4f}")
    print(f"  rule1 B>=2A: {b >= 2*a if a else b>0}   rule2 p<0.05: {p<0.05}")

    sub = [rows[h] for h in keys if rows[h]["label"] in ("ai", "control")]
    y = [1 if r["label"] == "ai" else 0 for r in sub]
    m = fit(sub, GRAM)
    aucB = roc_auc_score(y, m.decision_function(X(sub, GRAM)))
    print(f"\nSECONDARY arm B AUC (AI vs ordinary malware) = {aucB:.3f}")

    rng = random.Random(7); sh = []
    for r in sub:
        r2 = dict(r); r2["label"] = "ai" if rng.random() < len(ai)/len(sub) else "control"; sh.append(r2)
    msh = fit(sh, GRAM)
    neg = [r for r in rows.values() if r["label"] == "clean_pe"]
    thr_sh = float(np.sort(msh.decision_function(X(neg, GRAM)))[-max(int(0.01*len(neg)),1)])
    airows = [r for r in sh if r["label"] == "ai"]
    tpr_sh = float(np.mean(msh.decision_function(X(airows, GRAM)) > thr_sh))
    print(f"CONTROL label shuffle TPR at same FPR = {tpr_sh:.3f} (base rate {len(airows)/len(sh):.3f})")

    import importlib.util
    spec = importlib.util.spec_from_file_location("af", "armb_features.py")
    af = importlib.util.module_from_spec(spec); spec.loader.exec_module(af)
    rng2 = random.Random(11); hits = 0
    for _ in range(20):
        open("/tmp/noise.bin", "wb").write(bytes(rng2.getrandbits(8) for _ in range(65536)))
        f = af.feats("/tmp/noise.bin")
        if any(f.get(f"u_{c}", 0) for c in ("runtime", "endpoint", "role", "schema", "framing")):
            hits += 1
    print(f"CONTROL decode-on-noise: {hits}/20 random buffers gave any grammar hit")

    json.dump({"per_sample": per, "armA_tpr": a/n, "armB_tpr": b/n, "mcnemar_p": p,
               "auc": aucB, "allowed_rules": sorted(allowed), "label_shuffle_tpr": tpr_sh,
               "noise_hits": hits}, open("corpus/armB_eval.json", "w"), indent=1)


if __name__ == "__main__":
    main()
