#!/usr/bin/env python3
"""Offline routing only for exact reviewed standard leaf and official bottle leads."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess


def load(name):
    s=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m


waves=load("plan-build-waves")
shortlist=load("shortlist-source-cohorts")
p=waves.p
MODE="exact-reviewed-leaf-rehearsal-routing-v1"
SIMPLE_NAME=re.compile(r"[a-z0-9][a-z0-9._-]{0,96}")
LOCK_KEYS={"schema","mode","target","core_revision","brew_sha","catalog_run_id","input_sha256","recipes"}
INPUTS=("inventory","catalog","evidence","quarantine","reservations")
OFFICIAL="https://ghcr.io/v2/homebrew/core"

# Independently reviewed exact Core recipes with an active, unconditional
# class-body compatibility_version declaration. Brew 4.4.17
# (55f399c10dc7e6cc07497bdfccdecc96329e3b57) cannot evaluate this DSL.
# This is a bounded fact table, not a grep-based Ruby parser. Unknown
# recipes keep their existing routes and still need the ordinary rehearsal.
LEGACY4417_DSL_CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
LEGACY4417_DSL_PINS={
    "ade":("Formula/a/ade.rb","14cc8fa0b09c402c4fb61e2190c60f993eddaf49be8a55c843298471d7dbc00c"),
    "googletest":("Formula/g/googletest.rb","703c197ab2a936fc7e0a50a0462fb23f3facbd9c8e8df5c1283acf0b2e2048f1"),
    "primesieve":("Formula/p/primesieve.rb","cd5fc005d1c3f319389036b112d88ce3dece57c3e1de7375d14814c6f0c1ccf9"),
}
LEGACY4417_DSL_ROUTE="unsupported-brew-4.4.17-dsl-compatibility-version"


def need(ok,code):
    if not ok:
        raise ValueError(code)


def read(path,cap=32*1024**2):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=cap,"invalid-bounded-input")
        data=f.read(a.st_size+1)
        b=os.fstat(f.fileno())
        need(len(data)==a.st_size and (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_size,b.st_mtime_ns,b.st_ctime_ns),
             "changing-input")
        return data


def notices(rows):
    need(isinstance(rows,list) and len(rows)<=12,"unbounded-notice-review")
    visited=set()
    for row in rows:
        need(set(row)=={"member","sha256"} and p.HEX.fullmatch(row["sha256"]),"invalid-notice-pin")
        name=row["member"]
        pp=PurePosixPath(name)
        need(str(pp)==name and not pp.is_absolute() and name not in visited and len(name)<=240 and
             all(term not in {".",".."} and re.fullmatch(r"[A-Za-z0-9_.+ -]{1,96}",term) for term in pp.parts) and
             bool(pp.parts),"invalid-notice-member")
        visited.add(name)
    return rows


def current_official(raw,formula,name):
    # Exact lexical selection from one stock bottle stanza and independent
    # measured metadata; no inference from historical name, version or OS.
    text=raw.decode("utf-8")
    blocks=re.findall(r"(?ms)^  bottle do\n(.*?)^  end[ \t]*$",text)
    need(len(blocks)<=1,"ambiguous-official-bottle-stanza")
    stable=formula.get("bottle",{}).get("stable",{})
    files=stable.get("files",{})
    tags=("arm64_monterey","all")
    declared={}
    for tag in tags:
        declared[tag]=[line for line in (blocks[0].splitlines() if blocks else [])
                       if re.search(r"\b"+tag+r"\s*:",line)]
        need(len(declared[tag])<=1 and bool(declared[tag])==(tag in files),
             "official-recipe-and-catalog-disagree")
    selected=[tag for tag in tags if declared[tag]]
    if not selected:
        return None
    need(len(selected)==1,"unsupported-all-platform-official-declaration")
    tag,=selected
    row=files[tag]
    block,=blocks
    match=re.fullmatch(r'    sha256 cellar: :(any|any_skip_relocation),[ \t]+'+tag+
                       r':[ \t]+"([a-f0-9]{64})"[ \t]*',declared[tag][0])
    need(match is not None and isinstance(row,dict),\
         "unsupported-all-platform-official-declaration" if tag=="all" else "official-monterey-tag-not-ordinary")
    label,digest=match.groups()
    url=f"{OFFICIAL}/{name}/blobs/sha256:{digest}"
    need(stable.get("root_url")==OFFICIAL and row.get("url")==url and row.get("sha256")==digest and
         row.get("cellar") in {label,":"+label},"official-registry-catalog-pin-disagrees")
    r=re.findall(r"(?m)^    rebuild[ \t]+([1-9][0-9]*)[ \t]*$",block)
    need(len(r)<=1 and stable.get("rebuild",0)==(int(r[0]) if r else 0),"official-rebuild-pin-disagrees")
    manifest=re.findall(r'(?m)^    manifest_sha256 "([a-f0-9]{64})"[ \t]*$',block)
    need(len(manifest)<=1 and stable.get("manifest_sha256")==(manifest[0] if manifest else None),
         "unverified-official-manifest-pin")
    return {"tag":tag,"archive_sha256":digest,"official_registry_blob_url":url,"cellar":label,
            "historical_rebuild":int(r[0]) if r else 0,"recipe_manifest_sha256":manifest[0] if manifest else None,
            "availability_or_byte_readback_verified":False,"official_bottle_reuse_admitted":False}


def load_git(core,rev,path):
    # No promisor lazy fetch, and older Git still cannot invoke any transport.
    # Suppress local trace overrides so a diagnostic cannot expose a remote.
    env={k:v for k,v in os.environ.items() if not k.startswith("GIT_TRACE")}
    env.update(GIT_NO_LAZY_FETCH="1",GIT_ALLOW_PROTOCOL="",GIT_PROTOCOL_FROM_USER="0")
    git=["git","--no-replace-objects","-C",str(core)]
    head=subprocess.check_output([*git,"rev-parse",rev+"^{commit}"],text=True,env=env,stderr=subprocess.DEVNULL).strip()
    need(head==rev,"missing-exact-git-core-commit")
    # cat-file reads the exact object without diff drivers or text conversion.
    raw=subprocess.check_output([*git,"cat-file","blob",rev+":"+path],env=env,stderr=subprocess.DEVNULL)
    need(0<len(raw)<=512*1024,"unbounded-core-recipe")
    return raw


def routing(lock, inputs, read_recipe):
    need(set(lock)==LOCK_KEYS and lock["schema"]==1 and lock["mode"]==MODE and lock["target"]==p.TARGET and
         isinstance(lock["recipes"],dict) and 0<len(lock["recipes"])<=256,"unexpected-reviewed-leaf-pool")
    need(set(inputs)==set(INPUTS)==set(lock["input_sha256"]),"all-routing-inputs-need-exact-hashes")
    for k, value in inputs.items():
        need(p.HEX.fullmatch(lock["input_sha256"][k]) and hashlib.sha256(value).hexdigest()==lock["input_sha256"][k],
             "stale-or-modified-routing-input")
    docs={k:p.parse(raw) for k,raw in inputs.items()}
    paths,graph=waves.measured(docs["inventory"],docs["catalog"],lock)
    excluded=shortlist.exclusions(docs["evidence"],docs["quarantine"],docs["reservations"])
    actual={name["name"]:name for name in docs["catalog"]["formulae"]}
    output={}
    for name,review in sorted(lock["recipes"].items()):
        need(SIMPLE_NAME.fullmatch(name) and name in paths and set(review)=={"path","recipe_sha256","version",
             "source_sha256","source_url","notices"} and review["path"]==paths[name] and
             p.HEX.fullmatch(review["recipe_sha256"]) and p.HEX.fullmatch(review["source_sha256"]) and
             p.VERSION.fullmatch(review["version"]),"wrong-exact-reviewed-recipe-row")
        sealed_notices=notices(review["notices"])
        category=next((key for key in ("quarantined","published","reserved") if name in excluded[key]),None)
        if category is not None:
            output[name]={"route":"suppressed-"+category}
            continue
        if name not in graph:
            output[name]={"route":"missing-measured-brew-row"}
            continue
        g=graph[name]
        # The catalog's Brew pin describes measurement, not the separate
        # standard Brew 4.4.17 rehearsal. Surface this proven earlier blocker
        # for the three exact pins even if they also have a host-only tool.
        exact_legacy_hold=(lock["core_revision"]==LEGACY4417_DSL_CORE and
                           LEGACY4417_DSL_PINS.get(name)==(review["path"],review["recipe_sha256"]))
        if not exact_legacy_hold and (g["target_dependencies"] or g["host_tools"] or g["manual_flags"]):
            output[name]={"route":"nonleaf-or-special-requirement-review"}
            continue
        raw=read_recipe(lock["core_revision"],review["path"])
        if not p.digest(raw)==g["recipe_sha256"]==review["recipe_sha256"] or g["version"]!=review["version"]:
            output[name]={"route":"stale-core-recipe-or-version"}
            continue
        if exact_legacy_hold:
            output[name]={"route":LEGACY4417_DSL_ROUTE}
            continue
        status,scan=shortlist.scan(raw)
        if status!="review-candidate" or scan["source_sha256"]!=review["source_sha256"] or scan["source_url"]!=review["source_url"]:
            output[name]={"route":"source-and-license-review-required"}
            continue
        stock_source=actual[name].get("urls",{}).get("stable",{})
        if stock_source.get("url")!=scan["source_url"] or stock_source.get("checksum")!=scan["source_sha256"]:
            output[name]={"route":"measured-stable-source-drift"}
            continue
        try:
            official=current_official(raw,actual[name],name)
        except (AttributeError,TypeError,ValueError,KeyError) as exc:
            route=("official-all-platform-bottle-review-required"
                   if str(exc)=="unsupported-all-platform-official-declaration"
                   else "official-bottle-declaration-needs-review")
            output[name]={"route":route}
            continue
        # These are scheduling routes, not availability or eligibility facts.
        if not sealed_notices:
            route="notice-review-still-required"
        elif official and official["tag"]=="all":
            route="official-all-platform-bottle-review-required"
        elif official and official["historical_rebuild"]:
            route="nonzero-official-rebuild-review-required"
        elif official:
            route="review-existing-official-monterey-bytes-first"
        else:
            route="fresh-reviewed-source-leaf-rehearsal"
        output[name]={"route":route,"version":review["version"],"recipe_sha256":review["recipe_sha256"],
                      "source_sha256":review["source_sha256"],"official_probe":official,
                      "reviewed_notice_pins_present":bool(sealed_notices),
                      "independent_source_and_notice_check_required":True,
                      "original_build_pour_test_and_publication_gates_required":True}
    groups={}
    for n,row in output.items():
        groups.setdefault(row["route"],[]).append(n)
    return {"schema":1,"status":"offline-routing-only","core_revision":lock["core_revision"],
            "per_formula":output,"routes":groups,"bottle_bytes_opened":False,"build_or_publication_authorized":False,
            "retention_or_cache_admitted":False,"monterey_abi_verified":False,"native_runtime_verified":False}


def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in ("lock","core",*INPUTS):
        a.add_argument("--"+k,type=Path,required=True)
    f=a.parse_args()
    try:
        lock=p.parse(read(f.lock,512*1024))
        inputs={k:read(getattr(f,k)) for k in INPUTS}
        result=routing(lock,inputs,lambda rev,path:load_git(f.core,rev,path))
        print(json.dumps(result,sort_keys=True,indent=2))
    except (AttributeError,KeyError,OSError,TypeError,ValueError,subprocess.CalledProcessError):
        a.exit(1,"Leaf rehearsal routing refused: invalid or stale reviewed input\n")


if __name__=="__main__":
    main()
