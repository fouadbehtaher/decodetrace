#!/usr/bin/env python3
"""What is actually inside the held-out samples: archive members scanned, plus
the paper's arm A rules and the v1/v2 rule sets on every member.

Content-blind: nothing here changes a rule. It answers whether the held-out set
contains AI-integration evidence at all, which decides whether its 0/36 can be
read as a detection miss.
"""
import json, os, subprocess, zipfile, tempfile, shutil
import yara
import lmh_eval as L

HERE=os.path.dirname(os.path.abspath(__file__)); BASE=os.path.dirname(HERE)
HOLDOUT=os.path.join(BASE,"holdout")
CAIRN=os.path.join(BASE,"cairn_rules_stock.yar")

def members(path, workdir):
    """Extract one level of any archive and return the member paths."""
    out=[]
    try:
        subprocess.run(["7z","x","-y","-pinfected","-o"+workdir,path],
                       check=True, capture_output=True)
        for root,_d,fs in os.walk(workdir):
            for f in fs:
                p=os.path.join(root,f)
                if os.path.abspath(p)!=os.path.abspath(path) and os.path.getsize(p)>0:
                    out.append(p)
    except Exception:
        pass
    return out

def main():
    freeze=json.load(open(os.path.join(HOLDOUT,"HOLDOUT_FREEZE.json")))
    log=json.load(open(os.path.join(HOLDOUT,"pull_log_holdout.json")))
    cairn=yara.compile(filepath=CAIRN)
    v2=yara.compile(filepath=os.path.join(HERE,"rules","ai_runtime_malware_v2.yar"))
    res={}
    for item in freeze["selected"]:
        h=item["sha256"]; rec=log.get(h,{})
        if not rec.get("verified"): continue
        path=os.path.join(HOLDOUT,"files",rec["file"])
        work=tempfile.mkdtemp(prefix="hx_")
        try:
            targets=[path]+members(path, work)
            rec_out={"file":rec["file"],"signature":item.get("signature"),
                     "tags":item.get("tags"),"n_targets":len(targets),"targets":[]}
            for t in targets:
                try:
                    ca=[m.rule for m in cairn.match(t, timeout=60)]
                except Exception as e:
                    ca=[f"ERR {e}"]
                try:
                    vv=sorted({m.rule for m in v2.match(t, timeout=60)})
                except Exception as e:
                    vv=[f"ERR {e}"]
                if ca or vv:
                    rec_out["targets"].append({"name":os.path.relpath(t,work) if t!=path else os.path.basename(t),
                                               "cairn":sorted(set(ca)),"v2":vv})
            res[h]=rec_out
        finally:
            shutil.rmtree(work, ignore_errors=True)
    json.dump(res, open(os.path.join(HERE,"results_holdout_probe.json"),"w"), indent=1)
    any_cairn=[h for h,v in res.items() if any(t["cairn"] for t in v["targets"])]
    any_v2=[h for h,v in res.items() if any(t["v2"] for t in v["targets"])]
    print(f"samples probed: {len(res)}")
    print(f"with any arm A (CAIRN) hit in any member: {len(any_cairn)}")
    print(f"with any v2 hit in any member: {len(any_v2)}")
    for h in any_cairn[:10]:
        v=res[h]
        print(" ", v["file"][:40], v["signature"], [(t["name"], t["cairn"]) for t in v["targets"] if t["cairn"]][:2])
    return 0

if __name__=="__main__":
    raise SystemExit(main())
