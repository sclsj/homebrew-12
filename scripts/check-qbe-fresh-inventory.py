#!/usr/bin/env python3
"""Measure exact QBE tar members in the same ephemeral job; no eligibility."""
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

loader=importlib.util.spec_from_file_location("modern",Path(__file__).with_name("check-qbe-fresh-source-build-proof.py"))
modern=importlib.util.module_from_spec(loader); loader.loader.exec_module(modern)
r=modern.source
PIN=re.compile(r"[0-9a-f]{64}")
BRANCH="refs/heads/dot/qbe-fresh-receipt-schema-diagnostic"
WF=".github/workflows/monterey-qbe-fresh-receipt-schema-diagnostic.yml"
ROOT=("qbe","1.3")
ARM64=b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"
MAX_FILE=4*1024**2
MAX_RAW=8*1024**2
ROWS=("arm64","exact-recipe","exact-license","exact-readme","build-receipt","sbom-shaped","unknown")


def scope(work):
    env=os.environ
    need=r.need
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         env.get("GITHUB_REPOSITORY")==r.REPO and env.get("GITHUB_REF")==BRANCH and
         env.get("GITHUB_WORKFLOW_REF")==f"{r.REPO}/{WF}@{BRANCH}" and
         env.get("GITHUB_SHA")==env.get("GITHUB_WORKFLOW_SHA") and r.PIN.fullmatch(env.get("GITHUB_SHA","")),
         "not-exact-fresh-inventory-workflow")
    run,attempt=int(env["GITHUB_RUN_ID"]),int(env["GITHUB_RUN_ATTEMPT"])
    need(run>49876984625 and attempt>0,"not-fresh-new-qbe-inventory-job")
    expected=Path(env["RUNNER_TEMP"]).resolve()/f"qbe-hosted-source-replay-{run}-{attempt}"
    need(work.is_dir() and not work.is_symlink() and work.resolve(strict=True)==expected,"not-same-run-private-work")
    return {"run":run,"attempt":attempt,"head":env["GITHUB_SHA"]}


def docs(raw):
    r.check_archive(raw,r.QBE)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as z:
        return {n:r.sha(z.extractfile("qbe-1.3/"+n).read(64*1024)) for n in ("LICENSE","README")}


def measure(raw, notices, recipe):
    need=r.need
    seen={}
    dirs=set()
    counts=Counter({k:0 for k in ROWS})
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        plain=f.read(MAX_RAW+1)
    need(0<len(plain)<=MAX_RAW,"oversize-original-bottle")
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for entry in z:
            p=PurePosixPath(entry.name)
            # Some genuine Brew tar streams include the rack root directory.
            need(len(seen)<48 and str(p)==entry.name and entry.name not in seen and
                 (p.parts[:2]==ROOT or p.parts==ROOT[:1] and entry.isdir()) and
                 all(re.fullmatch(r"[a-zA-Z0-9._-]{1,72}",x) and x not in {".",".."} for x in p.parts),
                 "unsafe-or-unbounded-qbe-bottle-member-name")
            need((entry.isfile() or entry.isdir()) and not entry.issparse() and not entry.linkname and
                 not entry.mode&0o7000 and entry.size<=MAX_FILE and not entry.pax_headers,
                 "unreviewed-qbe-bottle-member-type")
            if entry.isdir():
                dirs.add(entry.name)
                seen[entry.name]=("d",entry.mode&0o777,None)
                continue
            need(len(p.parts)>2,"file-cannot-replace-the-keg")
            with z.extractfile(entry) as f:
                b=f.read(entry.size+1)
            need(len(b)==entry.size and not r.SECRET.search(b),"unexpected-qbe-bottle-member-content")
            rel=str(PurePosixPath(*p.parts[2:]))
            sha=r.sha(b)
            seen[entry.name]=("f",entry.mode&0o777,sha)
            kind="unknown"
            if rel=="bin/qbe" and b.startswith(ARM64) and entry.mode&0o111:
                kind="arm64"
            elif rel==".brew/qbe.rb" and sha==recipe:
                kind="exact-recipe"
            elif rel=="LICENSE" and sha==notices["LICENSE"]:
                kind="exact-license"
            elif rel=="README" and sha==notices["README"]:
                kind="exact-readme"
            elif rel in {"INSTALL_RECEIPT.json","sbom.spdx.json"} and len(b)<=256*1024:
                try:
                    j=modern.parse(b)
                except ValueError:
                    j={}
                if rel=="INSTALL_RECEIPT.json" and j.get("poured_from_bottle") is False and j.get("runtime_dependencies")==[]:
                    kind="build-receipt"
                elif rel=="sbom.spdx.json" and j.get("spdxVersion") in {"SPDX-2.2","SPDX-2.3"} and isinstance(j.get("packages"),list):
                    kind="sbom-shaped"
            counts[kind]+=1
        need(len(plain)-z.offset>=1024 and not any(plain[z.offset:]),"unexpected-original-qbe-tar-trailer")
    need(all(seen.get(str(parent),("d",))[0]=="d" for n in seen for parent in PurePosixPath(n).parents),
         "qbe-bottle-file-is-also-directory")
    approved_dirs={"qbe","qbe/1.3","qbe/1.3/bin","qbe/1.3/.brew"}
    dirs_other=len(dirs-approved_dirs)
    expected_files=all(counts[k]==1 for k in ("arm64","exact-recipe","exact-license","build-receipt"))
    state=("expected-minimal-shape-metadata-review-required" if expected_files and counts["unknown"]==0 and not dirs_other
           else "observed-shape-review-required")
    serialized=json.dumps(sorted((n,*t) for n,t in seen.items()),separators=(",",":")).encode()
    return {"scope":"qbe-same-job-inventory-only","state":state,"counts":dict(counts),
            "unknown_directory_count":dirs_other,"content_inventory_sha256":r.sha(serialized),
            "retention_admitted":False,"legacy_verified":False,"publication_admitted":False}


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--work",type=Path,required=True)
    a.add_argument("--cache",type=Path,required=True)
    p=a.parse_args()
    try:
        identity=scope(p.work)
        work=p.work.resolve()
        proof=modern.read(work/"fresh-proof.json")
        r.need(proof["identity"]["run_id"]==identity["run"] and proof["identity"]["run_attempt"]==identity["attempt"] and
               proof["identity"]["head_sha"]==identity["head"] and proof["fresh_modern_unchanged_batch_passed"] is True and
               proof["retained"] is False and proof["ordinary_named_legacy_pour_verified"] is False and
               proof["notice_sha256"]==r.QBE["notice"]["sha256"] and proof["recipe_sha256"]==r.QBE["recipe_sha256"] and
               proof["source_sha256"]==r.QBE["archive_sha256"],"not-exact-same-run-fresh-qbe-modern-proof")
        cache=(work/"cache").resolve(strict=True)
        r.need(p.cache==cache,"not-exact-same-run-source-cache")
        sourcepath,_=r.assert_cache(cache,r.QBE)
        archive=modern.bounded_read(work/"results"/(modern.STEM+".tar.gz"),MAX_FILE)
        meta=modern.bounded_read(work/"results"/(modern.STEM+".json"),1024*1024)
        ad,md=r.sha(archive),r.sha(meta)
        r.need(ad==proof["archive_sha256"] and md==proof["metadata_sha256"],"fresh-qbe-bottle-pair-differs")
        raw=modern.parse(meta)
        state=modern.label(raw,ad)
        tag=next(iter(raw.values()))["bottle"]["tags"][modern.TARGET]
        cellar=tag.get("cellar",next(iter(raw.values()))["bottle"].get("cellar"))
        enum={"any":"any",":any":"any","any_skip_relocation":"skip",":any_skip_relocation":"skip",
              modern.CELLAR:"fixed"}[cellar]
        r.need(state==proof["status"],"wrong-fresh-qbe-cellar-evidence")
        out=measure(archive,docs(r.regular(sourcepath,r.QBE["archive_bytes"])),r.QBE["recipe_sha256"])
        print(json.dumps({**out,"identity":identity,"archive_sha256":ad,"metadata_sha256":md,
                          "cellar":enum},sort_keys=True))
    except (OSError,EOFError,ValueError,TypeError,KeyError,tarfile.TarError) as e:
        label=str(e)
        a.exit(1,"QBE fresh inventory refusal: "+(label if re.fullmatch("[a-z-]{8,75}",label)
                                                 else "malformed-bounded-original-input")+"\n")


if __name__=="__main__":
    main()
