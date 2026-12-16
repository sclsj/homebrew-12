#!/usr/bin/env python3
"""Verify fresh QBE metadata after exact source build and modern repour; no retention."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
from pathlib import Path

s=importlib.util.spec_from_file_location("source",Path(__file__).with_name("reviewed-stable-source-replay.py"))
source=importlib.util.module_from_spec(s)
s.loader.exec_module(source)
VERSION="1.3"
TARGET="arm64_monterey"
STEM=f"qbe--{VERSION}.{TARGET}.bottle"
PREFIX="/opt/homebrew"
CELLAR=PREFIX+"/Cellar"
BREW="b8443ca5951c6e793802490f83ebfab3c45aa338"
SHA=re.compile(r"[a-f0-9]{64}")
REVIEW={"schema":1,"target":TARGET,"core_revision":source.CORE,"sources":[],"official_dependencies":{},
        "reviewed_system_build_tools":{},"roots":["qbe"],"formulas":{"qbe":{"path":source.QBE["recipe_path"],
        "sha256":source.QBE["recipe_sha256"],"version":VERSION,"dependencies":[],"host_tools":[]}}}


def need(ok, label):
    if not ok:
        raise ValueError(label)


def bounded_read(path, limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        before=os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and 0<before.st_size<=limit,"unbounded-input")
        data=f.read(before.st_size+1)
        after=os.fstat(f.fileno())
        need(len(data)==before.st_size and (before.st_size,before.st_mtime_ns,before.st_ino)==
             (after.st_size,after.st_mtime_ns,after.st_ino),"changing-input")
        return data


def parse(data):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate-json-key")
            out[k]=v
        return out
    ans=json.loads(data,object_pairs_hook=unique)
    need(isinstance(ans,dict),"invalid-json-shape")
    return ans


def read(path):
    return parse(bounded_read(path,2*1024**2))


def validate_plan(plan):
    expected={"schema":1,"status":"pilot-plan-only","target":TARGET,"core_revision":source.CORE,
              "roots":["qbe"],"host_tools":[],"reviewed_system_build_tools":{},
              "counts":{"build":1,"official":0,"staged":0},
              "jobs":[{"name":"qbe","version":VERSION,"action":"build","dependencies":[],"host_tools":[]}]}
    need(all(plan.get(k)==v for k,v in expected.items()),"not-exact-single-fresh-source-plan")


def label(metadata, archive_sha):
    need(SHA.fullmatch(archive_sha) and len(metadata)==1 and set(metadata) in ({"qbe"},{"homebrew/core/qbe"}),
         "wrong-original-metadata-scope")
    item,=metadata.values()
    f,bottle=item["formula"],item["bottle"]
    need(f["name"]=="qbe" and f["pkg_version"]==VERSION and f["tap_git_path"]==source.QBE["recipe_path"] and
         f["tap_git_revision"]==source.CORE and f["tap_git_remote"]=="https://github.com/sclsj/homebrew-core.git" and
         f["path"]=="Library/Taps/homebrew/homebrew-core/"+source.QBE["recipe_path"] and
         bottle["rebuild"]==0 and set(bottle["tags"])=={TARGET},"wrong-original-formula-or-tag")
    t=bottle["tags"][TARGET]
    need(t["sha256"]==archive_sha and t["local_filename"]==STEM+".tar.gz" and
         t["filename"] in {STEM+".tar.gz",f"qbe-{VERSION}.{TARGET}.bottle.tar.gz"} and
         all(d["prefix"]==PREFIX for d in (t,bottle) if "prefix" in d),"wrong-original-bottle-identity")
    positions=[d["cellar"] for d in (t,bottle) if "cellar" in d]
    need(len(positions)>0 and all(x==positions[0] for x in positions),"inconsistent-original-cellar")
    if positions[0]==CELLAR:
        return "fixed-standard"
    if positions[0] in {"any",":any","any_skip_relocation",":any_skip_relocation"}:
        return "relocatable-not-fixed"
    raise ValueError("unreviewed-original-cellar-label")


def outcome(folder,receipt):
    validate_plan(read(folder/"plan.json"))
    names={p.name for p in folder.iterdir() if p.name.endswith((".bottle.json",".bottle.tar.gz"))}
    need(names=={STEM+".json",STEM+".tar.gz"},"not-exact-one-original-bottle-pair")
    archive=bounded_read(folder/(STEM+".tar.gz"),32*1024**2)
    dig=hashlib.sha256(archive).hexdigest()
    meta=bounded_read(folder/(STEM+".json"),2*1024**2)
    state=label(parse(meta),dig)
    need(read(folder/"execution.json")=={"qbe":{"action":"build","version":VERSION,"sha256":dig,"dependencies":{}}},
         "unexpected-build-or-runtime-closure")
    for name in ("source","poured"):
        audit=read(folder/(f"qbe-{name}-audit.json"))
        need(audit["formula"]=="qbe" and audit["files"] and audit["errors"]==[],"normal-existing-keg-audit-not-proven")
    r=read(receipt)
    need(r["poured_from_bottle"] is True and r["runtime_dependencies"]==[] and r.get("loaded_from_api") is False and
         r["source"]["tap"]=="homebrew/core" and r["source"]["versions"]["stable"]==VERSION,"wrong-exact-normal-repour-receipt")
    return {"schema":1,"status":state,"prefix":PREFIX,"cellar":CELLAR if state=="fixed-standard" else None,
            "formula":"qbe","version":VERSION,"brew_sha":BREW,"target":TARGET,"core_revision":source.CORE,
            "source_sha256":source.QBE["archive_sha256"],"recipe_sha256":source.QBE["recipe_sha256"],"notice_sha256":source.QBE["notice"]["sha256"],
            "archive_sha256":dig,"metadata_sha256":hashlib.sha256(meta).hexdigest(),
            "legacy_selectors_verified":False,"ordinary_named_legacy_pour_verified":False,"retained":False,
            "publication_admitted":False,"monterey_abi_verified":False,"native_runtime_verified":False}


def source_chain(work, cache, recipe, source_lock, *, inventory_proof=False):
    selected, lock_sha = source.scope(source_lock, "qbe")
    source.verify_recipe(source.regular(recipe, 16_384), selected)
    identity = source.identity(selected, os.environ, {("Darwin", "arm64")}, build_proof=True, inventory_proof=inventory_proof)
    need(identity["run_id"] > 49867847478, "not-a-fresh-hosted-build")
    binding = source.provenance(selected, lock_sha, identity)
    target = str(source.cache_path(cache, selected))
    prior = read(work/"pre-build-source.json")
    later = read(work/"post-build-source.json")
    reproduced = source.pre_replay(cache, selected, target, binding)
    need(prior == later == reproduced, "inconsistent-exact-pre-post-build-source")
    evidence = work/"replay-proof.json"
    replay = source.post_replay(cache, selected, target, binding, prior,
                                source.regular(work/"fetch.log", 128_000))
    need(replay == read(evidence), "not-exact-same-run-offline-replay")
    return {"identity":identity, "pre_build_source_sha256":prior["source_sha256"],
            "post_build_source_sha256":later["source_sha256"],
            "same_run_offline_replay_sha256":hashlib.sha256(bounded_read(evidence, 16_384)).hexdigest()}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode",choices=["lock","plan","outcome"])
    ap.add_argument("--lock",type=Path,required=True)
    for name in ("plan","results","receipt","work","cache","recipe","source-lock"):
        ap.add_argument("--"+name,type=Path)
    ap.add_argument("--inventory-proof",action="store_true")
    a=ap.parse_args()
    try:
        need(read(a.lock)==REVIEW,"unexpected-source-review-lock")
        if a.mode=="plan":
            validate_plan(read(a.plan))
        elif a.mode=="outcome":
            proof=outcome(a.results,a.receipt)
            proof.update(source_chain(a.work,a.cache,a.recipe,a.source_lock,inventory_proof=a.inventory_proof))
            proof["fresh_modern_unchanged_batch_passed"]=True
            proof["cohort_lock_sha256"]=hashlib.sha256(bounded_read(a.lock,16_384)).hexdigest()
            print(json.dumps(proof,sort_keys=True))
    except (OSError,TypeError,AttributeError,KeyError,ValueError):
        ap.exit(1,"QBE fresh modern build proof refusal: review-or-original-evidence-invalid\n")


if __name__=="__main__":
    main()
