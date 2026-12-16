#!/usr/bin/env python3
"""Chibi fixed-Cellar exact public preview validation; never publishes or edits a tap."""
import argparse
import hmac
import importlib.util
import json
import os
import re
import subprocess
from pathlib import Path

s = importlib.util.spec_from_file_location("pkg",Path(__file__).with_name("package-fixed-chibi-scheme.py"))
pkg = importlib.util.module_from_spec(s)
s.loader.exec_module(pkg)
p, c, d, req = pkg.p, pkg.c, pkg.d, pkg.req
CORE_REMOTE = "https://github.com/sclsj/homebrew-core.git"
CORE_BRANCH = "dot/monterey-chibi-fixed-https-pending"
PARENT = "b2a80a6241d08e4e04e5de03721e51bb4c4fc65c"
PARENT_RECIPE_SHA = "50b2d824128155a04eab3afbc11739b3ee665d440bc1b14c68cf7db24732f66f"
PACKAGE = {"run":49857660929,"attempt":1,"head":"42f37ccba44221c98a452900f5cc695e89bb15fc",
           "artifact":17027865894,"sha256":"542f224a9831e00526db675a550ac79369b1925701d83c0ac3dd98164f1570e4"}
MANIFEST = "3928dcf0b3d94bdf27897faa68c76a442faad3140473c47c158d34025dbf5f53"
SUMS = "8a7c6fe9f6662df51eb024ac3acad855295fb8be105b308f9025eef2cd0c5813"
PINS = {"schema":1,"mode":"chibi-scheme-fixed-cellar-anonymous-public-preview-v1",
        "core_remote":CORE_REMOTE,"core_branch":CORE_BRANCH,"core_parent":PARENT,"core_parent_recipe_sha256":PARENT_RECIPE_SHA,"recipe_path":c.RECIPE,
        "allowed_formulae":[c.FORMULA],"target":d.TARGET,"brew":pkg.proof.BREW,
        "release_tag":pkg.RELEASE_TAG,"release_root_url":pkg.ROOT,"manifest_sha256":MANIFEST,"sums_sha256":SUMS,
        "original_bottle_sha256":pkg.proof.APPROVED["archive_sha256"],"fixed_cellar":pkg.CONSTRAINTS,"candidate":PACKAGE}
TO_PIN = {"state","core_sha","release_recipe_sha256"}
ASSETS = pkg.PUBLISHABLE_CANDIDATE_FILENAMES_ONLY
ORDINARY_BOTTLE_URL = pkg.ROOT + "/" + pkg.BOTTLE
RELEASE_IDENTITY = "https://api.github.com/repos/sclsj/homebrew-12/releases/tags/" + pkg.RELEASE_TAG


def read(path):
    return d.record(path)


def bytes_checked(path,sha,limit):
    pkg.proof.plain(path,sha,limit)
    return path.read_bytes()


def lock_check(lock, pending=False):
    req(set(lock) == set(PINS)|TO_PIN and all(lock[k] == val for k,val in PINS.items()), "Outside the reviewed exact Chibi preview scope")
    if pending and lock["state"] == "pending":
        req(lock["core_sha"] is None and lock["release_recipe_sha256"] is None,
            "Do not fill a partial or guessed preview lock")
        return "pending"
    req(lock["state"] == "ready" and p.REV.fullmatch(lock["core_sha"] or "") and
        p.HEX.fullmatch(lock["release_recipe_sha256"] or "") and
        lock["core_sha"] not in {"0"*40,PARENT} and lock["release_recipe_sha256"] != "0"*64,
        "Requires independently reviewed public head and exact public recipe SHA")
    return "ready"


WORKFLOW_BRANCH = "refs/heads/dot/monterey-fixed-chibi-scheme-public-preview"
WORKFLOW_PATH = ".github/workflows/monterey-fixed-chibi-scheme-public-preview.yml"


def public_receipt(lock, lock_raw, env):
    sha = env.get("GITHUB_SHA", "")
    run, attempt = env.get("GITHUB_RUN_ID",""), env.get("GITHUB_RUN_ATTEMPT","")
    workflow = f"{pkg.REPO}/{WORKFLOW_PATH}@{WORKFLOW_BRANCH}"
    req(env.get("GITHUB_ACTIONS") == "true" and env.get("RUNNER_ENVIRONMENT") == "github-hosted" and
        env.get("GITHUB_REPOSITORY") == pkg.REPO and env.get("GITHUB_REF") == WORKFLOW_BRANCH and
        env.get("GITHUB_WORKFLOW_REF") == workflow and p.REV.fullmatch(sha) and
        env.get("GITHUB_WORKFLOW_SHA") == sha and re.fullmatch(r"[1-9][0-9]{0,19}",run) and
        re.fullmatch(r"[1-9][0-9]{0,5}",attempt), "No exact same-workflow hosted run/attempt identity")
    req(p.parse(lock_raw) == lock, "Public verification lock bytes changed")
    body = {"scope":"chibi-fixed-same-run-anonymous-https-all-bodies-v1", "repository":pkg.REPO,
            "workflow":workflow,"workflow_sha":sha,"run":run,"attempt":attempt,
            "lock_sha256":p.digest(lock_raw),"manifest_sha256":MANIFEST,"sums_sha256":SUMS,
            "release_recipe_sha256":lock["release_recipe_sha256"],"core_head":lock["core_sha"],
            "core_parent":lock["core_parent"],"historical_parent_recipe_sha256":lock["core_parent_recipe_sha256"],
            "bottle_sha256":pkg.proof.APPROVED["archive_sha256"]}
    return p.digest(json.dumps(body,sort_keys=True,separators=(",",":")).encode())


def require_public_receipt(given, lock, lock_raw, env):
    req(isinstance(given,str) and p.HEX.fullmatch(given) and
        hmac.compare_digest(given,public_receipt(lock,lock_raw,env)),
        "Missing or stale same-run verified anonymous public release body receipt")


def locations(prefix,cellar):
    req((prefix,cellar)==(d.PREFIX,d.CELLAR), "Wrong standard fixed prefix or Cellar")
    avoid = {"HOMEBREW_RELOCATE_BUILD_PREFIX","HOMEBREW_NO_RELOCATE_BUILD_PREFIX","HOMEBREW_FORCE_BOTTLE",
             "HOMEBREW_BOTTLE_DOMAIN","HOMEBREW_ARTIFACT_DOMAIN","HOMEBREW_BUILD_FROM_SOURCE",
             "HOMEBREW_CURLRC","HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK","HOMEBREW_INSTALL_FROM_API",
             "DYLD_LIBRARY_PATH","DYLD_FRAMEWORK_PATH","DYLD_FALLBACK_LIBRARY_PATH","DYLD_FALLBACK_FRAMEWORK_PATH",
             "DYLD_INSERT_LIBRARIES","DYLD_VERSIONED_LIBRARY_PATH","DYLD_VERSIONED_FRAMEWORK_PATH",
             "DYLD_IMAGE_SUFFIX","DYLD_ROOT_PATH","HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy"}
    req(not avoid.intersection(os.environ.keys()),"No force/relocation/mirror/proxy/source/loader environment overrides")


def sums_checked(raw):
    require_lines=raw.decode("ascii").splitlines()
    sums={}
    for line in require_lines:
        match=re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9._-]{1,90})",line)
        req(match is not None and match[2] not in sums, "Unexpected or duplicate checksum entry")
        sums[match[2]]=match[1]
    req(set(sums)==ASSETS-{"SHA256SUMS"} and list(sums)==sorted(sums) and raw.endswith(b"\n"),
        "Wrong standard fixed Chibi checksum asset scope")
    return sums


def release_metadata(doc, sums, assets):
    req(doc["tag_name"]==pkg.RELEASE_TAG and doc["draft"] is False and doc["prerelease"] is True and
        doc["html_url"]==f"https://github.com/{pkg.REPO}/releases/tag/{pkg.RELEASE_TAG}", "Not the exact public CI-only prerelease")
    rows = {v["name"]:v for v in doc["assets"]}
    req(set(rows)==ASSETS and len(rows)==len(doc["assets"]), "Public release has unrelated or missing payloads")
    for name,r in rows.items():
        want=SUMS if name=="SHA256SUMS" else sums[name]
        req(r["state"]=="uploaded" and r["digest"]=="sha256:"+want and r["browser_download_url"]==pkg.ROOT+"/"+name and
            r["size"]==(assets/name).stat().st_size, "Public asset registry differs from independently fetched exact bytes")


def verify_release(lock, assets, registry):
    req(assets.is_dir() and not assets.is_symlink() and {x.name for x in assets.iterdir()}==ASSETS,
        "Missing anonymous public assets or unexpected file in preview intake")
    sums=sums_checked(bytes_checked(assets/"SHA256SUMS",SUMS,32_768))
    req(sums["manifest.json"]==MANIFEST and sums[pkg.BOTTLE]==pkg.proof.APPROVED["archive_sha256"],
        "Pinned manifest or original fixed bottle SHA disagrees with the release")
    for name,digest in sums.items():
        pkg.proof.plain(assets/name,digest,8 * 1024**2)
    release_metadata(read(registry),sums,assets)
    manifest=read(assets/"manifest.json")
    row=manifest["bottles"][c.FORMULA]
    req(manifest=={"schema":1,"status":"ci-only-candidate-layout","target":d.TARGET,"core_revision":c.CORE,
                   "run_id":pkg.RUNS["build"]["id"],"release_root_url":pkg.ROOT,"verification":pkg.verification(),
                   "external_dependencies":{},"bottles":{c.FORMULA:row}} and
        row=={"version":c.VERSION,"filename":pkg.BOTTLE,"sha256":pkg.proof.APPROVED["archive_sha256"],
             "dependencies":{},"source_recipe_sha256":c.RECIPE_SHA,
             "hosted_tested_recipe_sha256":sums[pkg.TESTED_RECIPE],"release_recipe_sha256":lock["release_recipe_sha256"],
             "bottle_constraints":pkg.CONSTRAINTS} and sums[pkg.RELEASE_RECIPE]==lock["release_recipe_sha256"],
        "Manifest release/root/bottle or fixed label drift")
    published=(assets/pkg.RELEASE_RECIPE).read_bytes()
    upstream=bytes_checked(assets/pkg.ORIGINAL_RECIPE,c.RECIPE_SHA,2_000_000)
    req(pkg.recipe_route(upstream,(assets/pkg.TESTED_RECIPE).read_bytes())==published,
        "Public recipe not byte-for-byte only the hosted-tested exact root substitution")
    c.source_notice(assets/pkg.SOURCE)
    pkg.proof.plain(assets/pkg.NOTICE,c.COPYING_SHA,100_000)
    source = read(assets/"source-manifest.json")
    req(source=={"schema":1,"target":d.TARGET,"bottles":{c.FORMULA:{
        "source_url":c.URL,"source_asset":pkg.SOURCE,"source_sha256":c.SOURCE_SHA,
        "build_recipe_asset":pkg.ORIGINAL_RECIPE,"build_recipe_sha256":c.RECIPE_SHA,
        "hosted_tested_recipe_asset":pkg.TESTED_RECIPE,"hosted_tested_recipe_sha256":sums[pkg.TESTED_RECIPE],
        "release_recipe_asset":pkg.RELEASE_RECIPE,"release_recipe_sha256":lock["release_recipe_sha256"],
        "license_notices":{pkg.NOTICE:c.COPYING_SHA}}}}, "Original source/license or tested recipe provenance differs")
    hosted = read(assets/pkg.PROOF_DIGESTS)
    req(hosted["anchors"] == pkg.RUNS and hosted["legacy_location_eligibility"] == pkg.CONTROLS and
        hosted["verification"] == pkg.verification() and hosted["bottle_constraints"] == pkg.CONSTRAINTS and
        hosted["bottle_sha256"] == pkg.proof.APPROVED["archive_sha256"] and
        hosted["original_brew_metadata_sha256"] == pkg.proof.APPROVED["metadata_sha256"],
        "Legacy proof scope, digest, or three separately refused wrong-location controls differ")
    return manifest, published


def verify_core(lock, work, final=None):
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects","-C",str(work),*args])
    head, parent=lock["core_sha"],lock["core_parent"]
    req(git("rev-list","--parents","-n","1","HEAD").decode().split()==[head,parent],
        "Core preview must be exact reviewed head with exact single parent")
    req(git("diff","--no-renames","--name-status","HEAD^","HEAD").decode().splitlines()==["M\t"+c.RECIPE] and
        not git("status","--porcelain=v1","--untracked-files=all"),
        "Core preview changed an unrelated file or dirty working tree")
    for tree in ("HEAD","HEAD^"):
        entry=git("ls-tree",tree,"--",c.RECIPE)
        req(re.fullmatch(rb"100644 blob [a-f0-9]{40}\t"+re.escape(c.RECIPE.encode())+rb"\n",entry),
            "Recipe is not an ordinary Git-file modification")
    disk=work/c.RECIPE
    req(disk.is_file() and not disk.is_symlink() and disk.resolve()==work.resolve()/c.RECIPE and
        p.digest(git("show","HEAD^:"+c.RECIPE))==lock["core_parent_recipe_sha256"],
        "Chibi recipe, original parent bytes, or exact final HTTPS root changed")
    actual=disk.read_bytes()
    req(git("show","HEAD:"+c.RECIPE)==actual and (final is None or final==actual) and
        p.digest(actual)==lock["release_recipe_sha256"],
        "Chibi recipe, original parent bytes, or exact final HTTPS root changed")


def metadata(doc):
    f,=doc["formulae"]
    b=f["bottle"]["stable"]
    row=b["files"][d.TARGET]
    req(not doc.get("casks") and f["name"]==c.FORMULA and f["versions"]["stable"]==c.VERSION and f["revision"]==0 and
        f.get("tap")=="homebrew/core" and not any(f.get(k,[]) for k in ("dependencies","recommended_dependencies",
        "optional_dependencies","build_dependencies","test_dependencies","uses_from_macos","requirements")) and
        b["root_url"]==pkg.ROOT and set(b["files"])=={d.TARGET} and
        row["url"]==ORDINARY_BOTTLE_URL and row["cellar"]==d.CELLAR and row["sha256"]==pkg.proof.APPROVED["archive_sha256"],
        "Ordinary legacy named metadata selected unexpected namespace, SHA, cellar, URL or dependencies")


def cached_exact(cache, fetch_log):
    downloads=cache/"downloads"
    blob=downloads/(p.digest(ORDINARY_BOTTLE_URL.encode())+"--"+pkg.BOTTLE)
    req(downloads.is_dir() and not downloads.is_symlink() and {x.name for x in downloads.iterdir()}=={blob.name},
        "Expected solely the URL-keyed original bottle and no source or other cache entries")
    pkg.proof.plain(blob,pkg.proof.APPROVED["archive_sha256"],8*1024**2)
    req(d.bounded(fetch_log,512_000) and ORDINARY_BOTTLE_URL.encode() in fetch_log.read_bytes(),
        "Missing exact URL in normal named Brew public HTTPS fetch")
    return blob


def receipt(keg, log):
    receipt_path=keg/"INSTALL_RECEIPT.json"
    rec=read(receipt_path)
    source=rec["source"]
    req(keg.is_dir() and not keg.is_symlink() and
        {x.name for x in keg.parent.iterdir() if x.is_dir()}=={c.VERSION} and
        rec["poured_from_bottle"] is True and rec["runtime_dependencies"]==[] and
        rec.get("installed_on_request") is True and rec.get("installed_as_dependency") is False and
        rec.get("loaded_from_api") is False and source["tap"]=="homebrew/core" and source["spec"]=="stable" and
        source["versions"]["stable"]==c.VERSION, "Ordinary standard brewed receipt did not record the exact dependency-free bottle")
    req(d.bounded(log,512_000) and b"Pouring "+pkg.BOTTLE.encode() in log.read_bytes() and
        not re.search(rb"(?im)^==> .*Building .*from source",log.read_bytes()),"Ordinary install log does not prove a named bottle pour")
    return p.hash_file(receipt_path)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=["preflight","public-bodies","recipes","metadata","fetched","poured","finish"])
    parser.add_argument("--lock",required=True,type=Path)
    for n in ("assets","release-api","core","metadata","cache","fetch-log","install-log","test-log","audit","runtime","dyld"):
        parser.add_argument("--"+n,type=Path)
    parser.add_argument("--public-receipt")
    parser.add_argument("--prefix")
    parser.add_argument("--cellar")
    a=parser.parse_args()
    try:
        req(d.bounded(a.lock,d.strict.JSON_LIMIT),"Expected the bounded reviewed lock")
        lock_raw=a.lock.read_bytes()
        lock=p.parse(lock_raw)
        if a.mode=="preflight":
            print(lock_check(lock,pending=True))
            return
        lock_check(lock)
        if a.mode=="public-bodies":
            verify_release(lock,a.assets,a.release_api)
            print(public_receipt(lock,lock_raw,os.environ))
            return
        require_public_receipt(a.public_receipt,lock,lock_raw,os.environ)
        locations(a.prefix,a.cellar)
        verify_core(lock,a.core)
        if a.mode in {"metadata","fetched","poured","finish"}:
            metadata(read(a.metadata))
        if a.mode in {"fetched","poured","finish"}:
            cached_exact(a.cache,a.fetch_log)
        if a.mode in {"poured","finish"}:
            receipt_sha=receipt(Path(d.CELLAR)/c.FORMULA/c.VERSION,a.install_log)
        if a.mode=="finish":
            scan=read(a.audit)
            req(scan["formula"]==c.FORMULA and scan["files"] and scan["errors"]==[] and
                d.bounded(a.test_log,512_000) and b"Testing chibi-scheme" in a.test_log.read_bytes() and
                d.bounded(a.runtime,30) and a.runtime.read_bytes().strip()==b"0123456789" and
                d.bounded(a.dyld,512_000) and re.search(rb"/opt/homebrew/(?:Cellar/chibi-scheme/0\.12|opt/chibi-scheme)/lib/libchibi-scheme\.0\.12\.0\.dylib(?:[\s]|$)",a.dyld.read_bytes()),
                "Missing unchanged hosted test and standard fixed keg/dylib evidence")
            print(json.dumps({"status":"hosted-public-https-fixed-chibi-preview-only","ci_verified":True,
                "monterey_abi_verified":False,"native_runtime_verified":False,"publication_performed":False,
                "bottle_sha256":pkg.proof.APPROVED["archive_sha256"],"receipt_sha256":receipt_sha,
                "release_manifest_sha256":MANIFEST,"public_bodies_same_run_sha256":a.public_receipt,
                "core_head":lock["core_sha"],"fixed_cellar":pkg.CONSTRAINTS},sort_keys=True))
    except (AttributeError,KeyError,OSError,TypeError,ValueError,subprocess.SubprocessError) as e:
        parser.exit(1,f"Chibi fixed HTTPS preview refused: {e}\n")


if __name__=="__main__":
    main()
