#!/usr/bin/env python3
"""Review one opt-in stable HTTPS source and genuinely replay only it in Brew."""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import os
import platform
import re
import stat
import sys
import tarfile
from pathlib import Path, PurePosixPath

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
QBE = {
    "schema":1,"policy":"single-reviewed-stable-https-source-only-offline-brew-replay-v1",
    "formula":"qbe","formula_class":"Qbe","version":"1.3","core_revision":CORE,"brew_revision":BREW,
    "recipe_path":"Formula/q/qbe.rb","recipe_sha256":"6a54c6fa39287645b7a183a73820cf9da59f6b5be1cc01012f66e1b8da94512c",
    "stable_https_url":"https://c9x.me/compile/release/qbe-1.3.tar.xz",
    "archive_basename":"qbe-1.3.tar.xz","archive_encoding":"xz","archive_bytes":281332,
    "archive_sha256":"d587905d620dc5e1d2bfa7c2cc642b9b837aa89a3188c6e37b53d756cf66e320",
    "archive_tree":"qbe-1.3","max_inflated_bytes":2*1024**2,"max_members":180,
    "notice":{"member":"qbe-1.3/LICENSE","size":1075,"sha256":"add7f24e6d31aab495e9741f0c10ece97fda25a33047c423bfcd7b1db330653a","license":"MIT"},
    "resources":[],"patches":[],"mirrors":[],
    "branch":"refs/heads/dot/qbe-exact-source-replay",
    "workflow":".github/workflows/monterey-qbe-exact-source-replay.yml",
}
SCOPES={"qbe":QBE}
BUILD_BRANCH="refs/heads/dot/qbe-fresh-reviewed-source-build-proof"
BUILD_WORKFLOW=".github/workflows/monterey-qbe-fresh-source-build-proof.yml"
REPO="sclsj/homebrew-12"
PIN=re.compile(r"[0-9a-f]{40}")
PROVENANCE="source-https-provenance.json"
SECRET=re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,})|Authorization:[ \t]*Bearer[ \t]+[A-Za-z0-9._/+=-]{16,}",re.I)
FORBIDDEN_RECIPE=re.compile(r"(?m)^\s*(?:resource|patch|mirror|bottle_root_url|depends_on|uses_from_macos)(?:\s|\()|^  stable\s+do\b")


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular(file,cap):
    fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=cap,"not-one-bounded-regular-input")
        raw=f.read(a.st_size+1)
        b=os.fstat(f.fileno())
        need((a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_size,b.st_mtime_ns,b.st_ctime_ns) and len(raw)==a.st_size,
             "input-changed-while-reading")
        return raw


def json_bytes(raw):
    def unique(pairs):
        doc={}
        for k,v in pairs:
            need(k not in doc,"duplicate-json-key")
            doc[k]=v
        return doc
    return json.loads(raw,object_pairs_hook=unique)


def scope(path,name):
    raw=regular(path,16_384)
    approved=SCOPES.get(name)
    need(approved is not None and json_bytes(raw)==approved,"unreviewed-or-modified-stable-source-scope")
    return approved,sha(raw)


def verify_recipe(raw, spec):
    need(sha(raw)==spec["recipe_sha256"] and not SECRET.search(raw),"exact-reviewed-recipe-changed")
    text=raw.decode("utf-8","strict")
    need(text.startswith("class "+spec["formula_class"]+" < Formula\n") and not FORBIDDEN_RECIPE.search(text),
         "unexpected-stable-recipe-scope-resource-or-patch")
    for key,value in (("url",spec["stable_https_url"]),("sha256",spec["archive_sha256"]),("license",spec["notice"]["license"])):
        need(re.findall(r'(?m)^  '+key+r' "([^"\r\n]+)"$',text)==[value],"different-original-stable-recipe-field")


def check_archive(raw,spec):
    need(len(raw)==spec["archive_bytes"] and sha(raw)==spec["archive_sha256"],"official-compressed-source-identity-differs")
    enc=spec["archive_encoding"]
    need(enc in {"gz","xz"},"unreviewed-source-archive-encoding")
    stream=io.BytesIO(raw)
    reader=gzip.GzipFile(fileobj=stream,mode="rb") if enc=="gz" else lzma.LZMAFile(stream,mode="rb")
    with reader as f:
        plain=f.read(spec["max_inflated_bytes"]+1)
    need(len(plain)<=spec["max_inflated_bytes"],"oversize-inflated-source")
    seen=set()
    target=spec["notice"]
    license_seen=False
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for member in z:
            name=member.name
            path=PurePosixPath(name)
            need(len(seen)<spec["max_members"] and name not in seen and name==str(path) and
                 path.parts[:1]==(spec["archive_tree"],) and ".." not in path.parts and
                 re.fullmatch(r"[A-Za-z0-9._+@/-]+",name),"wrong-source-member-path-or-count")
            seen.add(name)
            need((member.isfile() or member.isdir()) and not member.linkname and
                 not member.issparse() and not member.mode & 0o6000,"wrong-source-member-type")
            if member.isfile():
                with z.extractfile(member) as f:
                    data=f.read(member.size+1)
                need(len(data)==member.size and not SECRET.search(data),"unexpected-source-member-content")
                if name==target["member"]:
                    need(member.size==target["size"] and sha(data)==target["sha256"],"exact-upstream-license-differs")
                    license_seen=True
        need(len(plain)-z.offset>=1024 and not any(plain[z.offset:]),"unexpected-tar-trailer")
    need(license_seen,"missing-exact-upstream-license")


def identity(spec, env, host, *, build_proof=False, inventory_proof=False):
    need(not build_proof or spec == QBE,"unreviewed-fresh-build-scope")
    filename,branch=(BUILD_WORKFLOW,BUILD_BRANCH) if build_proof else (spec["workflow"],spec["branch"])
    need(not inventory_proof or build_proof,"inventory-requires-unchanged-modern-build")
    if inventory_proof:
        filename,branch=(".github/workflows/monterey-qbe-fresh-receipt-schema-diagnostic.yml","refs/heads/dot/qbe-fresh-receipt-schema-diagnostic")
    workflow=f"{REPO}/{filename}@{branch}"
    sha_=env.get("GITHUB_SHA","")
    run=env.get("GITHUB_RUN_ID","");attempt=env.get("GITHUB_RUN_ATTEMPT","")
    need((platform.system(),platform.machine()) in host and env.get("GITHUB_ACTIONS")=="true" and
         env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("GITHUB_REPOSITORY")==REPO and
         env.get("GITHUB_REF")==branch and env.get("GITHUB_WORKFLOW_REF")==workflow and
         PIN.fullmatch(sha_) and env.get("GITHUB_WORKFLOW_SHA")==sha_ and re.fullmatch(r"[1-9][0-9]{0,19}",run) and
         re.fullmatch(r"[1-9][0-9]{0,5}",attempt),"not-exact-hosted-source-only-workflow-attempt")
    return {"repository":REPO,"workflow":workflow,"head_sha":sha_,"run_id":int(run),"run_attempt":int(attempt)}


def provenance(spec, lock_sha, run):
    return {"schema":1,"scope":"same-run-one-public-upstream-stable-https-source-only",
            "identity":run,"lock_sha256":lock_sha,"formula":spec["formula"],"version":spec["version"],
            "source_url":spec["stable_https_url"],"recipe_sha256":spec["recipe_sha256"],
            "archive_basename":spec["archive_basename"],"archive_bytes":spec["archive_bytes"],
            "archive_sha256":spec["archive_sha256"],"notice":spec["notice"],
            "http_status":200,"redirects":0}


def verify_http_provenance(transcript, spec):
    expected=f'200 {spec["stable_https_url"]} 0 0'.encode()
    need(transcript in {expected,expected+b"\n"},"not-exact-tls-verified-original-url-http-200-no-redirects")


def transport_payload(directory,spec,expected):
    need(directory.is_dir() and not directory.is_symlink() and
         {p.name for p in directory.iterdir()}=={spec["archive_basename"],PROVENANCE},
         "transport-not-only-one-approved-source-and-bounded-provenance")
    need(json_bytes(regular(directory/PROVENANCE,8192))==expected,"transport-not-exact-same-run-reviewed-source")
    raw=regular(directory/spec["archive_basename"],spec["archive_bytes"])
    check_archive(raw,spec)
    return raw


def cache_path(cache,spec):
    need(cache.is_absolute() and cache.is_dir() and not cache.is_symlink() and cache.resolve()==cache,
         "cache-not-canonical-isolated-directory")
    url_key=sha(spec["stable_https_url"].encode("ascii"))
    return cache/"downloads"/(url_key+"--"+spec["archive_basename"])


def seed(cache,raw,spec):
    check_archive(raw,spec)
    target=cache_path(cache,spec)
    need(not any(cache.iterdir()),"cache-not-actually-empty")
    target.parent.mkdir(mode=0o700)
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(raw)
    return target


def assert_cache(cache,spec):
    target=cache_path(cache,spec)
    need(target.parent.is_dir() and not target.parent.is_symlink() and
         {p.name for p in target.parent.iterdir()}=={target.name},"cache-not-only-one-exact-url-keyed-source")
    raw=regular(target,spec["archive_bytes"])
    check_archive(raw,spec)
    return target,sha(raw)


def verbose_location(fetch_log,target):
    # Only the pinned Brew heading permits standard Tty formatter styling;
    # path line must be exact bytes and must be the one last fulfilled item.
    sgr=re.compile(rb"\x1b\[(?:(?:0|1|34|39)(?:;(?:0|1|34|39))*)?m")
    lines=re.split(rb"\r?\n",fetch_log)
    where=[i for i,line in enumerate(lines) if sgr.sub(b"",line)==b"==> Download locations"]
    need(len(where)==1,"missing-or-ambiguous-exact-brew-download-locations")
    tail=lines[where[0]+1:]
    while tail and not tail[-1]:
        tail.pop()
    need(tail==[os.fsencode(target)],"named-brew-did-not-fulfill-only-exact-source")


def pre_replay(cache,spec,reported,expected):
    target,digest=assert_cache(cache,spec)
    need(reported==str(target),"named-brew-selected-wrong-source-path")
    return {"status":"pre-fetch-exact-url-keyed-source-only", "binding":expected, "cache_basename":target.name,
            "source_sha256":digest}


def post_replay(cache,spec,reported,expected,before,fetch_log):
    target,digest=assert_cache(cache,spec)
    need(before=={"status":"pre-fetch-exact-url-keyed-source-only","binding":expected,"cache_basename":target.name,
                  "source_sha256":spec["archive_sha256"]} and reported==str(target),"wrong-pre-proof-or-reported-post-path")
    verbose_location(fetch_log,target)
    return {"schema":1,"status":"exact-stable-source-replayed-denied-network-only","binding":expected,
            "cache_basename":target.name,"pre_fetch_source_sha256":before["source_sha256"],"post_fetch_source_sha256":digest,
            "url_cache_key":sha(spec["stable_https_url"].encode("ascii")), "brew_revision":spec["brew_revision"],
            "build_or_test_performed":False,"bottle_or_layout_admitted":False,"publication_authorized":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=["source","seed","before","after"])
    parser.add_argument("--scope",required=True,choices=SCOPES)
    for n in ("lock","recipe"):
        parser.add_argument("--"+n,required=True,type=Path)
    for n in ("transport","http-proof","cache","pre-proof","fetch-log"):
        parser.add_argument("--"+n,type=Path)
    parser.add_argument("--brew-path")
    parser.add_argument("--build-proof",action="store_true")
    parser.add_argument("--inventory-proof",action="store_true")
    a=parser.parse_args()
    try:
        spec,lock_sha=scope(a.lock,a.scope)
        verify_recipe(regular(a.recipe,16_384),spec)
        host={("Linux","x86_64")} if a.mode=="source" else {("Darwin","arm64")}
        run=identity(spec,os.environ,host,build_proof=a.build_proof,inventory_proof=a.inventory_proof)
        expected=provenance(spec,lock_sha,run)
        if a.mode=="source":
            need(a.transport.is_dir() and not a.transport.is_symlink() and
                 {p.name for p in a.transport.iterdir()}=={spec["archive_basename"]},"unexpected-source-transport-files")
            check_archive(regular(a.transport/spec["archive_basename"],spec["archive_bytes"]),spec)
            verify_http_provenance(regular(a.http_proof,1024),spec)
            print(json.dumps(expected,sort_keys=True))
        elif a.mode=="seed":
            print(seed(a.cache,transport_payload(a.transport,spec,expected),spec))
        elif a.mode=="before":
            print(json.dumps(pre_replay(a.cache,spec,a.brew_path,expected),sort_keys=True))
        else:
            recovered=post_replay(a.cache,spec,a.brew_path,expected,
                                  json_bytes(regular(a.pre_proof,16_384)),regular(a.fetch_log,128_000))
            print(json.dumps(recovered,sort_keys=True))
    except ValueError as e:
        # JSON/Unicode decoding errors are not controlled enum strings.
        label=str(e)
        parser.exit(1,"reviewed stable source replay refused: "+
                    (label if re.fullmatch(r"[a-z-]{8,80}",label) else "malformed-bounded-input")+"\n")
    except (OSError,TypeError,AttributeError,KeyError,EOFError,tarfile.TarError,lzma.LZMAError):
        parser.exit(1,"reviewed stable source replay refused: unavailable-bounded-input-or-archive\n")


if __name__=="__main__":
    main()
