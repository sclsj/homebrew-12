#!/usr/bin/env python3
"""Classify fresh Cflow metadata after exact source build and repour; no retention."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
import stat
from pathlib import Path

s=importlib.util.spec_from_file_location("source",Path(__file__).with_name("verify-cflow-fixed-source.py"))
source=importlib.util.module_from_spec(s)
s.loader.exec_module(source)
VERSION="1.8"
TARGET="arm64_monterey"
STEM=f"cflow--{VERSION}.{TARGET}.bottle"
PREFIX="/opt/homebrew"
CELLAR=PREFIX+"/Cellar"
BREW="b8443ca5951c6e793802490f83ebfab3c45aa338"
SHA=re.compile(r"[a-f0-9]{64}")
REVIEW={"schema":1,"target":TARGET,"core_revision":source.CORE,"sources":[],"official_dependencies":{},
        "reviewed_system_build_tools":{},"roots":["cflow"],"formulas":{"cflow":{"path":source.RECIPE,
        "sha256":source.RECIPE_SHA,"version":VERSION,"dependencies":[],"host_tools":[]}}}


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
              "roots":["cflow"],"host_tools":[],"reviewed_system_build_tools":{},
              "counts":{"build":1,"official":0,"staged":0},
              "jobs":[{"name":"cflow","version":VERSION,"action":"build","dependencies":[],"host_tools":[]}]}
    need(all(plan.get(k)==v for k,v in expected.items()),"not-exact-single-fresh-source-plan")


def label(metadata, archive_sha):
    need(SHA.fullmatch(archive_sha) and len(metadata)==1 and set(metadata) in ({"cflow"},{"homebrew/core/cflow"}),
         "wrong-original-metadata-scope")
    item,=metadata.values()
    f,bottle=item["formula"],item["bottle"]
    need(f["name"]=="cflow" and f["pkg_version"]==VERSION and f["tap_git_path"]==source.RECIPE and
         f["tap_git_revision"]==source.CORE and f["tap_git_remote"] in {"https://github.com/Homebrew/homebrew-core.git",
                                 "https://github.com/Homebrew/homebrew-core"} and
         f["path"]=="Library/Taps/homebrew/homebrew-core/"+source.RECIPE and
         bottle["rebuild"]==0 and set(bottle["tags"])=={TARGET},"wrong-original-formula-or-tag")
    t=bottle["tags"][TARGET]
    need(t["sha256"]==archive_sha and t["local_filename"]==STEM+".tar.gz" and
         t["filename"] in {STEM+".tar.gz",f"cflow-{VERSION}.{TARGET}.bottle.tar.gz"} and
         all(d["prefix"]==PREFIX for d in (t,bottle) if "prefix" in d),"wrong-original-bottle-identity")
    # Pinned Brew 7.0.19 dev-cmd/bottle.rb generates bottle.cellar, not
    # bottle.prefix or tags[tag].prefix. A supplied prefix must still agree.
    # The exact fixed path proves its parent prefix, also measured by the shell.
    positions=[d["cellar"] for d in (t,bottle) if "cellar" in d]
    need("cellar" in bottle and all(x==bottle["cellar"] for x in positions),
         "inconsistent-original-cellar")
    if bottle["cellar"]==CELLAR:
        need(str(Path(bottle["cellar"]).parent)==PREFIX,"wrong-fixed-cellar-parent")
        return "fixed-standard"
    if positions[0] in {"any",":any","any_skip_relocation",":any_skip_relocation"}:
        return "relocatable-not-fixed"
    return "unexpected-cellar-not-admitted"


def linkage(audit):
    need(audit["formula"]=="cflow" and audit["errors"]==[] and len(audit["files"])==1,
         "normal-existing-keg-audit-not-proven")
    file,=audit["files"]
    need(file["path"]=="bin/cflow" and file["architectures"]==["arm64"] and
         file["rpaths"]==[] and file["relative_path_checks"]=={}, "unexpected-cflow-image-shape")
    head,*lines=file["linkage"].splitlines()
    need(head==f"{CELLAR}/cflow/{VERSION}/bin/cflow:" and bool(lines), "unexpected-otool-header")
    deps=set()
    for line in lines:
        match=re.fullmatch(r"\s*(/usr/lib/(?:libSystem\.B|libiconv\.2)\.dylib) \(compatibility version [0-9.]+, current version [0-9.]+\)",line)
        need(match is not None and match[1] not in deps,"unexpected-cflow-provider")
        deps.add(match[1])
    need("/usr/lib/libSystem.B.dylib" in deps, "required-apple-libsystem-missing")


def outcome(folder,receipt):
    validate_plan(read(folder/"plan.json"))
    names={p.name for p in folder.iterdir() if p.name.endswith((".bottle.json",".bottle.tar.gz"))}
    need(names=={STEM+".json",STEM+".tar.gz"},"not-exact-one-original-bottle-pair")
    archive=bounded_read(folder/(STEM+".tar.gz"),32*1024**2)
    dig=hashlib.sha256(archive).hexdigest()
    meta=bounded_read(folder/(STEM+".json"),2*1024**2)
    state=label(parse(meta),dig)
    need(read(folder/"execution.json")=={"cflow":{"action":"build","version":VERSION,"sha256":dig,"dependencies":{}}},
         "unexpected-build-or-runtime-closure")
    for name in ("source","poured"):
        audit=read(folder/(f"cflow-{name}-audit.json"))
        linkage(audit)
    r=read(receipt)
    need(r["poured_from_bottle"] is True and r["runtime_dependencies"]==[] and r.get("loaded_from_api") is False and
         r["source"]["tap"]=="homebrew/core" and r["source"]["versions"]["stable"]==VERSION,"wrong-exact-normal-repour-receipt")
    return {"schema":1,"status":state,"prefix":PREFIX,"cellar":CELLAR if state=="fixed-standard" else None,
            "formula":"cflow","version":VERSION,"brew_sha":BREW,"target":TARGET,"core_revision":source.CORE,
            "source_sha256":source.SOURCE_SHA,"recipe_sha256":source.RECIPE_SHA,"copying_sha256":source.LEGAL["COPYING"][1],"manual_license_sha256":source.LEGAL["doc/fdl.texi"][1],
            "archive_sha256":dig,"metadata_sha256":hashlib.sha256(meta).hexdigest(),
            "legacy_selectors_verified":False,"ordinary_named_legacy_pour_verified":False,"retained":False,
            "publication_admitted":False,"monterey_abi_verified":False,"native_runtime_verified":False}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode",choices=["lock","plan","outcome"])
    ap.add_argument("--lock",type=Path,required=True)
    for name in ("plan","results","receipt"):
        ap.add_argument("--"+name,type=Path)
    a=ap.parse_args()
    try:
        need(read(a.lock)==REVIEW,"unexpected-source-review-lock")
        if a.mode=="plan":
            validate_plan(read(a.plan))
        elif a.mode=="outcome":
            print(json.dumps(outcome(a.results,a.receipt),sort_keys=True))
    except (OSError,TypeError,AttributeError,KeyError,ValueError):
        ap.exit(1,"Cflow fixed-readiness refusal: review-or-original-evidence-invalid\n")


if __name__=="__main__":
    main()
