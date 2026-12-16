#!/usr/bin/env python3
"""Inspect one same-job freshly generated Lout fixed bottle without extraction or retention."""
import argparse
from collections import Counter
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import tarfile

s=importlib.util.spec_from_file_location("lout_readiness",Path(__file__).with_name("check-lout-fixed-readiness.py"))
readiness=importlib.util.module_from_spec(s); s.loader.exec_module(readiness)
source=readiness.source
BOTTLE_ROOT=("lout","3.43.5")
MAX_BOTTLE=32*1024**2
MAX_EXPANDED=64*1024**2
MAX_MEMBER=16*1024**2
MAX_ROWS=1800
BRANCH="refs/heads/dot/monterey-fixed-lout-inventory-proof"
WORKFLOW=f"sclsj/homebrew-12/.github/workflows/monterey-lout-fixed-inventory-proof.yml@{BRANCH}"
FAMILIES=("core-bin","brew-record","upstream-top","library","documentation","manual","unclassified")
TOKENS=re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,})|Authorization:[ \t]*Bearer[ \t]+[A-Za-z0-9._/+=-]{16,}",re.I)
PART=re.compile(r"[A-Za-z0-9._+@ -]{1,128}")

# Exact previous private inventory shape only, never an archive intake pin.
PRIOR_LAYOUT="2ecbcf70c7b34631c501a6673c3caeb3ccca5930ac48524f0282fe181753bda3"
SUBTYPES=("upstream-helper-arm64","named-helper-bad-header","flat-primary-man-exact",
          "flat-helper-man-exact","flat-named-man-different","other-unclassified")
MAN_PLAIN_LIMIT=128*1024
MAN_PATHS={"share/man/lout.1":"primary","share/man/prg2lout.1":"helper"}
ARM64_HEADER=b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"


def need(ok,label):
    if not ok:
        raise ValueError(label)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def exact_bytes(file,sha,max_size):
    body=readiness.bounded_read(file,max_size)
    need(digest(body)==sha,"same-job-fresh-bytes-differ")
    return body


def family(name):
    terms=name.split("/")
    if name=="bin/lout":
        return "core-bin"
    if name in {".brew/lout.rb","INSTALL_RECEIPT.json","sbom.spdx.json"}:
        return "brew-record"
    if len(terms)==1 and name in {"COPYING","README","READMEPDF","LICENSE","NEWS","ChangeLog","AUTHORS"}:
        return "upstream-top"
    if len(terms)>2 and terms[0]=="lib" and terms[1] in {"include","data","font","hyph","maps","locale"}:
        return "library"
    if terms[:3]==["share","doc","lout"] and len(terms)>3:
        return "documentation"
    if terms in (["share","man","man1","lout.1"],["share","man","man1","lout.1.gz"]):
        return "manual"
    return "unclassified"


def unpack_bytes(archive,cap):
    with gzip.GzipFile(fileobj=io.BytesIO(archive),mode="rb") as f:
        data=f.read(cap+1)
    need(0<len(data)<=cap,"inflation-limit")
    return data


def source_files(archive):
    # The independently pinned official source SHA has already been checked.
    plain=unpack_bytes(archive,source.RAW_TAR_LIMIT)
    pinned={}
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for row in z:
            if row.isfile():
                rel=row.name.removeprefix(source.TREE+"/")
                with z.extractfile(row) as f:
                    pin=digest(f.read(row.size+1))
                pinned[rel]=pin
    return pinned


def from_source(rel,cls,pin,upstream):
    if cls=="upstream-top":
        return upstream.get(rel)==pin
    if cls=="library":
        return upstream.get(rel.removeprefix("lib/"))==pin
    if cls=="documentation":
        path=rel.removeprefix("share/doc/lout/")
        return any(upstream.get("doc/"+a)==pin for a in (path,path.removeprefix("lout/")))
    return False


def reviewed_manuals(archive):
    # Reproduce just the exact pinned Makefile sed expansion and copy.
    # Values reflect the pinned recipe setting MANDIR=#{man}, not man1.
    paths={"<BINDIR>":"/opt/homebrew/Cellar/lout/3.43.5/bin",
           "<LIBDIR>":"/opt/homebrew/Cellar/lout/3.43.5/lib",
           "<LOUTDOCDIR>":"/opt/homebrew/Cellar/lout/3.43.5/share/doc/lout",
           "<MANDIR>":"/opt/homebrew/Cellar/lout/3.43.5/share/man"}
    known={}
    with tarfile.open(fileobj=io.BytesIO(unpack_bytes(archive,source.RAW_TAR_LIMIT)),mode="r:") as z:
        for key,file in (("primary","man/lout.1"),("helper","man/prg2lout.1")):
            m=z.getmember(source.TREE+"/"+file)
            need(m.isfile() and 0<m.size<=MAN_PLAIN_LIMIT,"unbounded-reviewed-upstream-manual")
            with z.extractfile(m) as f:
                b=f.read(m.size+1)
            need(len(b)==m.size,"incomplete-reviewed-upstream-manual")
            if key=="primary":
                for before,after in paths.items():
                    b=b.replace(before.encode(),after.encode())
            known[key]=digest(b)
    return known


def unknown_subtype(rel,body,manuals):
    # Only called *after* family() declares unclassified. This function
    # never changes inventory admission or canonical identity.
    if rel=="bin/prg2lout":
        return "upstream-helper-arm64" if body.startswith(ARM64_HEADER) else "named-helper-bad-header"
    plain=rel.removesuffix(".gz")
    if plain not in MAN_PATHS:
        return "other-unclassified"
    if rel!=plain:
        try:
            body=unpack_bytes(body,MAN_PLAIN_LIMIT)
        except (OSError,EOFError,ValueError):
            return "flat-named-man-different"
    if len(body)>MAN_PLAIN_LIMIT or digest(body)!=manuals.get(MAN_PATHS[plain]):
        return "flat-named-man-different"
    return "flat-"+MAN_PATHS[plain]+"-man-exact"


def archive_inventory(raw, upstream, manuals=None):
    manuals=manuals if manuals is not None else {}
    data=unpack_bytes(raw,MAX_EXPANDED)
    shape={}
    regular=set()
    categories=Counter({k:0 for k in FAMILIES})
    matched=0
    unknown=Counter({k:0 for k in SUBTYPES})
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as z:
        for entry in z:
            path=PurePosixPath(entry.name)
            n=entry.name
            need(len(shape)<MAX_ROWS and n not in shape and n==str(path) and not path.is_absolute() and
                 path.parts[:2]==BOTTLE_ROOT and all(p not in {"","..","."} and PART.fullmatch(p) for p in path.parts) and
                 not TOKENS.search(n.encode("ascii",errors="ignore")),
                 "unsafe-or-ambiguous-bottle-path")
            need((entry.isfile() or entry.isdir()) and not entry.linkname and not entry.issparse() and
                 entry.size<=MAX_MEMBER and not entry.mode&0o7000,"unreviewed-bottle-file-type")
            shape[n]=("f" if entry.isfile() else "d",entry.mode&0o777)
            if not entry.isfile():
                continue
            need(len(path.parts)>2,"non-file-keg-root")
            rel=PurePosixPath(*path.parts[2:]).as_posix()
            cls=family(rel)
            categories[cls]+=1
            with z.extractfile(entry) as stream:
                body=stream.read(entry.size+1)
            need(len(body)==entry.size and not TOKENS.search(body),"unexpected-bottle-content-or-credential-pattern")
            regular.add(rel)
            if cls=="unclassified":
                unknown[unknown_subtype(rel,body,manuals)]+=1
            if cls=="core-bin":
                need(body.startswith(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"),"unexpected-original-arm64-executable")
            elif cls=="brew-record" and rel=="INSTALL_RECEIPT.json":
                receipt=readiness.parse(body)
                need(receipt.get("runtime_dependencies")==[] and receipt.get("poured_from_bottle") is False,
                     "unexpected-embedded-original-receipt")
            if from_source(rel,cls,digest(body),upstream):
                matched+=1
            if rel=="lib/include/doc":
                need(upstream.get("include/doc")==digest(body),"official-lout-test-resource-bytes-differ")
            if rel=="COPYING":
                need(digest(body)==source.NOTICE_SHA,"embedded-license-bytes-differ")
        need(len(data)-z.offset>=1024 and not any(data[z.offset:]),"unexpected-bottle-tar-trailer")
    need({"bin/lout","lib/include/doc","INSTALL_RECEIPT.json"}<=regular,"expected-reviewed-binary-library-or-receipt-missing")
    for n,(kind,_) in shape.items():
        need(all(shape.get(str(parent),("d",0))[0]=="d" for parent in PurePosixPath(n).parents),
             "archive-has-file-as-directory")
    # Names are used for a canonical digest only and never emit in the record.
    paths_sha=digest(json.dumps(sorted((name,kind,mode) for name,(kind,mode) in shape.items()),
                                separators=(",",":")).encode())
    return {"state":"measured-family-review-required" if categories["unclassified"]==0 else "unclassified-family-review-required",
            "path_type_mode_sha256":paths_sha,"counts":dict(categories),
            "unknown_subtype_counts":dict(unknown),
            "prior_layout_relation":"same-observed-layout" if paths_sha==PRIOR_LAYOUT else "fresh-layout-different",
            "regular_files_matching_official_source_mapping":matched,
            "entry_count":len(shape),"selector_or_legacy_pour_verified":False,
            "archive_retention_admitted":False,"publication_admitted":False}


def same_run(args):
    env=os.environ
    branch,workflow,minimum=(BRANCH,WORKFLOW,49868723729)
    if getattr(args,"legacy",False):
        branch="refs/heads/dot/monterey-fixed-lout-legacy-proof"
        workflow=f"sclsj/homebrew-12/.github/workflows/monterey-lout-fixed-legacy-proof.yml@{branch}"
        minimum=49870444672
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         env.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and env.get("GITHUB_REF")==branch and
         env.get("GITHUB_WORKFLOW_REF")==workflow and env.get("GITHUB_WORKFLOW_SHA")==env.get("GITHUB_SHA") and
         bool(re.fullmatch(r"[a-f0-9]{40}",env.get("GITHUB_SHA",""))) and
         int(env["GITHUB_RUN_ID"])>minimum and int(env["GITHUB_RUN_ATTEMPT"])>0,
         "not-the-review-scoped-fresh-hosted-run")
    temp=Path(env["RUNNER_TEMP"]).resolve()
    work=temp/f"lout-fixed-readiness-{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}"
    need(args.work.resolve(strict=True)==work and args.work.is_dir() and not args.work.is_symlink(),
         "not-same-job-private-work")
    return {"run_id":int(env["GITHUB_RUN_ID"]),"attempt":int(env["GITHUB_RUN_ATTEMPT"]),"head":env["GITHUB_SHA"]}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work",type=Path,required=True)
    parser.add_argument("--source",type=Path,required=True)
    parser.add_argument("--legacy",action="store_true")
    args=parser.parse_args()
    try:
        run=same_run(args)
        work=args.work.resolve()
        path=args.source.resolve(strict=True)
        need(args.source==path and path.parent==work/"cache/downloads","source-not-same-run-url-cache")
        raw_source=source.source_archive(path)
        source.notice_in(raw_source)
        fresh=readiness.read(work/"readiness.json")
        need(fresh["status"]=="fixed-standard" and fresh["cellar"]==readiness.CELLAR and
             fresh["source_sha256"]==source.SOURCE_SHA and fresh["recipe_sha256"]==source.RECIPE_SHA and
             fresh["copying_sha256"]==source.NOTICE_SHA and fresh["retained"] is False and
             fresh["publication_admitted"] is False,"unreviewed-same-job-readiness-context")
        results=work/"results"
        archive=exact_bytes(results/(readiness.STEM+".tar.gz"),fresh["archive_sha256"],MAX_BOTTLE)
        meta=exact_bytes(results/(readiness.STEM+".json"),fresh["metadata_sha256"],2*1024**2)
        need(readiness.label(readiness.parse(meta),fresh["archive_sha256"])=="fixed-standard",
             "fresh-original-fixed-cellar-drift")
        out=archive_inventory(archive,source_files(raw_source),reviewed_manuals(raw_source))
        print(json.dumps({"schema":1,"scope":"fresh-fixed-lout-archive-inventory-only","run":run,
                          "archive_sha256":fresh["archive_sha256"],"metadata_sha256":fresh["metadata_sha256"],
                          "source_sha256":source.SOURCE_SHA,"recipe_sha256":source.RECIPE_SHA,
                          "copying_sha256":source.NOTICE_SHA,**out},sort_keys=True))
    except (OSError,EOFError,TypeError,KeyError,AttributeError,ValueError,tarfile.TarError):
        parser.exit(1,"Lout fixed inventory refused: same-job-input-or-safe-archive-shape-invalid\n")


if __name__=="__main__":
    main()
