#!/usr/bin/env python3
"""Exact proof-only contract for two fresh roots and one unchanged staged libusb."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tarfile

CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
TARGET="arm64_monterey"
SHA=re.compile(r"[a-f0-9]{64}")
LIBUSB="d63de6117f69f07d9228fd5f4570b36cfa19bb1440c9305aaf8fea5be9ef9360"
PINS={"run_id":49869998456,"artifact_id":17033047788,"directory":"original",
      "artifact_sha256":"90fc27c1d1aeabef9c86832930013b963ea4c958eb4639ddd5c10ec4f0bbd8d4",
      "workflow_head":"2eb1ad90c04690238d58b8d321edb93ab192f84a",
      "release_manifest_sha256":"b9e7d9715da68d31bec55cbc47546aea9eb66d7bbc4094b350f885e02beefff8"}
ROOTS={"dfu-programmer":{"version":"1.1.0","path":"Formula/d/dfu-programmer.rb",
                        "recipe":"5ec2b92ea8bb4e9a1e4ecef7b15f7a428d607d3f6c81423f6157e2eab19b764c",
                        "url":"https://github.com/dfu-programmer/dfu-programmer/releases/download/v1.1.0/dfu-programmer-1.1.0.tar.gz",
                        "source":"844e469be559657bc52c9d9d03c30846acd11ffbb1ddd42438fa8af1d2b8587d",
                        "size":193521,"notice":"dfu-programmer-1.1.0/COPYING","notice_size":17997,
                        "notice_sha":"d8fb44c26fecbb2b8a368a6c0ed4f5478a401fab03744325407736a80383af76"},
       "exodriver":{"version":"2.7.0","path":"Formula/e/exodriver.rb",
                     "recipe":"667cd915255260e2db6c100e47d1a3c7defcd4775070db3aa75cdcb3a8e497af",
                     "url":"https://github.com/labjack/exodriver/archive/refs/tags/v2.7.0.tar.gz",
                     "source":"ef11760322b31f16802ec202406e780339f54bde774689b97e926778417d6c79",
                     "size":101878,"notice":"exodriver-2.7.0/README","notice_size":3122,
                     "notice_sha":"b2a7a19c942e0ed7975413e462436b3d70eaa8e4e61f6c0c2cdb6690b37b8c21"}}


def need(ok,code):
    if not ok:
        raise ValueError(code)


def h(raw):
    return hashlib.sha256(raw).hexdigest()


def bounded(path,limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=limit,"unexpected-local-proof-file")
        raw=f.read(a.st_size+1)
        b=os.fstat(f.fileno())
        need(len(raw)==a.st_size and (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_size,b.st_mtime_ns,b.st_ctime_ns),
             "local-proof-file-changed")
        return raw


def parse(raw):
    def unique(rows):
        d={}
        for k,v in rows:
            need(k not in d,"duplicate-json-proof-field")
            d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=unique)


def file_json(path):
    return parse(bounded(path,2*1024**2))


def stage(lock):
    need(lock["core_revision"]==CORE and lock["target"]==TARGET and lock["official_dependencies"]=={} and
         "reviewed_system_build_tools" not in lock and len(lock["sources"])==1,"not-the-unchanged-strict-stage-scope")
    src,=lock["sources"]
    need(all(src[k]==v for k,v in PINS.items()) and set(src["bottles"])=={"libusb"},"wrong-original-producer")
    row=src["bottles"]["libusb"]
    need(row["version"]=="1.0.30" and row["sha256"]==LIBUSB and row["dependencies"]=={} and
         SHA.fullmatch(row["metadata_sha256"]),"wrong-original-libusb-pin")
    return row


def recipe_pins(core):
    reviews=[("Formula/lib/libusb.rb","9cd0a424c7c3cde14c3f218d8ee48faf290e7a5447550d73358b8c0372bbfa53")]
    reviews.extend((r["path"],r["recipe"]) for r in ROOTS.values())
    for rel,sha in reviews:
        p=core/rel
        need(p.resolve()==core.resolve()/rel and h(bounded(p,16_384))==sha,"wrong-exact-source-recipe")


def plan(d):
    invariant={"schema":1,"status":"pilot-plan-only","target":TARGET,"core_revision":CORE,"host_tools":[],
               "reviewed_system_build_tools":{},"counts":{"build":2,"staged":1,"official":0}}
    need(all(d[k]==v for k,v in invariant.items()) and len(d["roots"])==2 and set(d["roots"])==set(ROOTS),
         "wrong-exact-same-revision-live-plan")
    jobs=d["jobs"]
    need(len(jobs)==3 and jobs[0]=={"name":"libusb","version":"1.0.30","action":"staged",
         "sha256":LIBUSB,"run_id":49869998456,"dependencies":[],"host_tools":[]},"libusb-not-exact-staged-first")
    need({j["name"] for j in jobs[1:]}==set(ROOTS),"not-exact-two-build-roots")
    for j in jobs[1:]:
        n=j["name"]
        need(j=={"name":n,"version":ROOTS[n]["version"],"action":"build","dependencies":["libusb"],"host_tools":[]},
             "unexpected-source-root-dependency-or-host-tool")


def cache_source(path,cache,name):
    row=ROOTS[name]
    parent=cache.resolve()/"downloads"
    p=path.resolve(strict=True)
    basename=row["url"].split("/")[-1]
    acceptable={"exodriver":{"v2.7.0.tar.gz","exodriver-2.7.0.tar.gz"},
                "dfu-programmer":{"dfu-programmer-1.1.0.tar.gz"}}[name]
    # The exact named Brew cache path supplies the selected member, whose
    # actual content is independently tied to the approved upstream recipe.
    need(parent.is_dir() and not parent.is_symlink() and p.parent==parent and
         re.fullmatch(r"[a-f0-9]{64}--[A-Za-z0-9._-]+",p.name) and p.name.split("--",1)[1] in acceptable|{basename},
         "not-the-named-formula-source-cache")
    raw=bounded(p,row["size"])
    need(len(raw)==row["size"] and h(raw)==row["source"],"wrong-exact-stable-source-body")
    # The complete compressed object is already exact and bounded.
    import io
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as z:
        rows=[m for m in z if m.name==row["notice"]]
        need(len(rows)==1 and rows[0].isfile() and rows[0].size==row["notice_size"],"wrong-exact-notice-member")
        with z.extractfile(rows[0]) as f:
            need(h(f.read(row["notice_size"]+1))==row["notice_sha"],"wrong-exact-license-notice")
    return {"formula":name,"source_sha256":row["source"],"notice_sha256":row["notice_sha"]}


def outcome(results,cellar):
    plan(file_json(results/"plan.json"))
    records=file_json(results/"execution.json")
    need(set(records)=={"libusb",*ROOTS} and records["libusb"]==
         {"action":"staged","version":"1.0.30","sha256":LIBUSB,"dependencies":{}},"wrong-executed-libusb-closure")
    required=set()
    output={}
    for n,r in ROOTS.items():
        row=records[n]; d=row["sha256"]
        need(SHA.fullmatch(d) and row=={"action":"build","version":r["version"],"sha256":d,"dependencies":{"libusb":LIBUSB}},
             "new-output-not-exact-closed-execution")
        stem=f"{n}--{r['version']}.{TARGET}.bottle"
        required.update({stem+".tar.gz",stem+".json"})
        need(h(bounded(results/(stem+".tar.gz"),32*1024**2))==d,"wrong-fresh-executed-archive")
        raw=bounded(results/(stem+".json"),512*1024)
        obj=parse(raw)
        need(set(obj) in ({n},{"homebrew/core/"+n}),"wrong-fresh-original-metadata-scope")
        item,=obj.values()
        formula,bottle=item["formula"],item["bottle"]
        need(formula["name"]==n and formula["pkg_version"]==r["version"] and formula["tap_git_revision"]==CORE and
             formula["tap_git_path"]==r["path"] and set(bottle["tags"])=={TARGET},"wrong-fresh-raw-formula-or-target")
        tag=bottle["tags"][TARGET]
        need(tag["sha256"]==d and tag["local_filename"]==stem+".tar.gz","wrong-fresh-raw-original-metadata")
        output[n]={"archive_sha256":d,"original_metadata_sha256":h(raw),"source_sha256":r["source"]}
    need({p.name for p in results.iterdir() if p.name.endswith((".bottle.tar.gz",".bottle.json"))}==required,
         "unexpected-additional-build-outputs")
    for n in ("libusb",*ROOTS):
        version="1.0.30" if n=="libusb" else ROOTS[n]["version"]
        for phase in (("poured",) if n=="libusb" else ("source","poured")):
            audit=file_json(results/f"{n}-{phase}-audit.json")
            need(audit["formula"]==n and audit["files"] and audit["errors"]==[],"missing-unchanged-executor-audit")
        receipt=file_json(cellar/n/version/"INSTALL_RECEIPT.json")
        deps=receipt["runtime_dependencies"]
        need(receipt["poured_from_bottle"] is True and receipt["source"]["tap"]=="homebrew/core" and
             receipt["source"]["versions"]["stable"]==version and isinstance(deps,list),"wrong-stock-executor-repour")
        need(((n=="libusb" and deps==[]) or (n!="libusb" and len(deps)==1 and
              deps[0]["full_name"] in {"libusb","homebrew/core/libusb"} and deps[0]["version"]=="1.0.30")),
             "wrong-actual-poured-dependency-closure")
    return {"schema":1,"status":"fresh-exact-libusb-two-root-modern-build-use-proof-only","core_revision":CORE,
            "staged_libusb_archive_sha256":LIBUSB,"fresh":output,"retained":False,"release_admitted":False,
            "legacy_named_pour_verified":False,"monterey_abi_verified":False,"native_runtime_verified":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("plan","source","outcome"))
    for n in ("lock","plan","core","source","cache","results"):
        p.add_argument("--"+n,type=Path)
    p.add_argument("--formula",choices=ROOTS)
    a=p.parse_args()
    try:
        if a.mode=="plan":
            stage(file_json(a.lock)); recipe_pins(a.core); plan(file_json(a.plan))
        elif a.mode=="source":
            print(json.dumps(cache_source(a.source,a.cache,a.formula),sort_keys=True))
        else:
            print(json.dumps(outcome(a.results,Path("/opt/homebrew/Cellar")),sort_keys=True))
    except (ValueError,TypeError,AttributeError,KeyError,OSError,tarfile.TarError,EOFError):
        p.exit(1,"libusb exact mixed build proof refused: unreviewed plan, source or result\n")


if __name__=="__main__":
    main()
