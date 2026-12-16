#!/usr/bin/env python3
"""Add scoped entr identity checks around the unchanged standard CI/export tools."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE_PATH = "Formula/e/entr.rb"
RECIPE_SHA = "5225302db41b665e4533f833b7a675e702c8abe00c5a6744d4695f0c2df2a8ea"
SOURCE_SHA = "0ef2ce7db728167844a91904944cd07c7ccc6fd3041b849cad861224d106a845"
ISC_NOTICE_SHA = "0c404a92df2531d97fed6d8be68cb44d99cf71d2a2d54910d92bf9fb9da3d8f0"
URL = "https://eradman.com/entrproject/code/entr-5.9.tar.gz"
CACHE_SHA = hashlib.sha256(URL.encode("ascii")).hexdigest()
STEM = "entr--5.9.arm64_monterey.bottle"
PUBLIC_NAME = "entr-5.9.arm64_monterey.bottle.tar.gz"
HEX = re.compile(r"[a-f0-9]{64}\Z")
FIXED = "/opt/homebrew/Cellar"
JSON_CAP, BLOB_CAP = 1_000_000, 10_000_000


def need(ok, code):
    if not ok:
        raise ValueError(code)


def file_digest(p, cap=BLOB_CAP):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    fd = os.open(p, flags)
    with os.fdopen(fd, "rb") as f:
        s = os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and 0 < s.st_size <= cap, "untrusted-or-oversized-local-input")
        raw = f.read(cap+1)
        t = os.fstat(f.fileno())
        need(len(raw) == s.st_size and (s.st_size,s.st_mtime_ns,s.st_ctime_ns) == (t.st_size,t.st_mtime_ns,t.st_ctime_ns),
             "local-input-changed")
    return hashlib.sha256(raw).hexdigest(), raw


def read(p):
    def unique(pairs):
        out = {}
        for k,v in pairs:
            need(k not in out, "duplicate-local-json-key")
            out[k] = v
        return out
    value = json.loads(file_digest(p, JSON_CAP)[1], object_pairs_hook=unique)
    need(isinstance(value, dict), "wrong-local-json-shape")
    return value


def source_proof(replay):
    expected = {
        "status":"entr-source-prefetch-offline-cache-replayed", "scope":"source-only", "recipe_sha256":RECIPE_SHA,
        "brew_revision":BREW, "core_revision":CORE, "source_https_url":URL, "source_sha256":SOURCE_SHA,
        "source_size":22991, "url_cache_key":CACHE_SHA, "cache_basename":CACHE_SHA+"--entr-5.9.tar.gz",
        "fulfilled_source_cache_path_verified":True,
        "notice":{"path":"entr-5.9/LICENSE", "license":"ISC", "sha256":ISC_NOTICE_SHA, "size":834},
        "archive_or_release_admitted":False, "package_built_or_tested":False,
    }
    need(replay == expected, "missing-exact-source-only-fulfilled-cache-proof")
    # Avoid bool/int equivalence for proof booleans.
    need(replay["fulfilled_source_cache_path_verified"] is True and
         replay["archive_or_release_admitted"] is False and replay["package_built_or_tested"] is False,
         "wrong-source-proof-classification")


def plan_scope(plan, lock):
    need(lock == {"schema":1,"target":"arm64_monterey","core_revision":CORE,"sources":[],"official_dependencies":{},
                  "reviewed_system_build_tools":{},"roots":["entr"],"formulas":{
                    "entr":{"path":RECIPE_PATH,"sha256":RECIPE_SHA,"version":"5.9","dependencies":[],"host_tools":[]}}},
         "wrong-entr-only-source-build-lock")
    need(plan.get("schema") == 1 and plan.get("target") == "arm64_monterey" and plan.get("status") == "pilot-plan-only"
         and plan.get("core_revision") == CORE and plan.get("counts") == {"build":1,"staged":0,"official":0}
         and plan.get("roots") == ["entr"] and plan.get("host_tools") == [] and len(plan.get("jobs", [])) == 1, "wrong-planner-scope")
    row = plan["jobs"][0]
    need(all(row.get(k) == v for k,v in {
        "name":"entr","version":"5.9","action":"build","dependencies":[],"host_tools":[],
    }.items()), "not-the-exact-source-build-plan")


def audited_entr(report):
    need(report.get("formula") == "entr" and report.get("errors") == [] and
         isinstance(report.get("files"), list) and len(report["files"]) == 1, "standard-mach-o-audit-not-exact-entr")
    row = report["files"][0]
    need(row.get("path") == "bin/entr" and row.get("architectures") == ["arm64"], "wrong-standard-mach-o-binary")
    platforms = re.findall(r"(?m)^\s*platform\s+(\S+)", row["build"])
    mins = re.findall(r"(?m)^\s*minos\s+([0-9.]+)", row["build"])
    need(platforms == ["MACOS"] and len(mins) == 1 and tuple((list(map(int,mins[0].split(".")))+[0,0])[:3])
         <= (12,0,0), "wrong-standard-mach-o-minimum")
    return {"binary_path":"bin/entr","architecture":"arm64","minimum_macos":mins[0]}


def bottle_meta(native, sha):
    need(set(native) in ({"entr"}, {"homebrew/core/entr"}), "not-exact-entr-bottle-metadata")
    package = next(iter(native.values()))
    fm, bottle = package["formula"], package["bottle"]
    need(fm.get("name") == "entr" and fm.get("pkg_version") == "5.9" and fm.get("tap_git_revision") == CORE
         and fm.get("tap_git_path") == RECIPE_PATH and fm.get("license") == "ISC", "wrong-entr-original-bottle-formula")
    need(bottle.get("rebuild") == 0 and set(bottle.get("tags",{})) == {"arm64_monterey"}, "wrong-fresh-bottle-tag")
    tag = bottle["tags"]["arm64_monterey"]
    need(tag.get("sha256") == sha and tag.get("local_filename") == STEM+".tar.gz"
         and tag.get("tab",{}).get("runtime_dependencies") == []
         and tag.get("path_exec_files") == ["bin/entr"], "wrong-bottle-digest-or-runtime-inventory")
    names = tag["all_files"]
    need(isinstance(names,list) and len(set(names)) == len(names) and {"bin/entr","LICENSE"} <= set(names),
         "wrong-bottle-file-list")
    styles = {":any":"any", "any":"any", ":any_skip_relocation":"any_skip_relocation",
              "any_skip_relocation":"any_skip_relocation",FIXED:FIXED}
    cellar = styles.get(tag.get("cellar",bottle.get("cellar")))
    if "cellar" in tag and "cellar" in bottle:
        need(cellar is not None and cellar == styles.get(bottle["cellar"]), "conflicting-bottle-cellar")
    need(cellar is not None, "unsupported-bottle-cellar")
    return cellar


def built(batch, lock, prefetch, after, receipt, recipe):
    source_proof(read(prefetch))
    source_proof(read(after))
    need(read(prefetch) == read(after), "source-cache-proof-changed-after-build")
    plan_scope(read(batch/"plan.json"), read(lock))
    need(file_digest(recipe, 16384)[0] == RECIPE_SHA, "post-build-recipe-sha-mismatch")
    graph = read(batch/"execution.json")
    need(set(graph) == {"entr"}, "wrong-standard-execution-scope")
    row = graph["entr"]
    need(set(row) == {"version","action","sha256","dependencies"} and row["action"] == "build"
         and row["version"] == "5.9" and row["dependencies"] == {} and HEX.fullmatch(row["sha256"]),
         "bad-standard-execution-record")
    archive_sha,archive = file_digest(batch/(STEM+".tar.gz"))
    meta = batch/(STEM+".json")
    need(row["sha256"] == archive_sha, "standard-original-bottle-sha-mismatch")
    cellar = bottle_meta(read(meta), archive_sha)
    original = audited_entr(read(batch/"entr-source-audit.json"))
    poured = audited_entr(read(batch/"entr-poured-audit.json"))
    need(original == poured, "source-and-poured-mach-o-scope-differ")
    rf = read(receipt)
    need(rf.get("poured_from_bottle") is True and rf.get("runtime_dependencies") == [],
         "bad-normal-pour-receipt-or-undeclared-dependency")
    return {"status":"hosted-standard-entr-build-and-repour-passed", "scope":"ci-only", "core_revision":CORE,
            "brew_revision":BREW,"formula":"entr","version":"5.9","recipe_sha256":RECIPE_SHA,
            "source_sha256":SOURCE_SHA,"source_license":"ISC","source_notice_sha256":ISC_NOTICE_SHA,
            "bottle_sha256":archive_sha,"bottle_size":len(archive),"brew_metadata_sha256":file_digest(meta,JSON_CAP)[0],
            "reported_cellar":cellar,"standard_mach_o":poured,
            "eligible_for_standard_local_export":cellar != FIXED,
            "whole_monterey_abi_verified":False,"monterey_native_runtime_verified":False,
            "legacy_named_install_verified":False,"publication_authorized":False}


def exported(result, layout, run_id):
    need(result["eligible_for_standard_local_export"] is True, "not-eligible-for-standard-local-export")
    assets = layout/"assets"
    need({p.name for p in assets.iterdir()} == {PUBLIC_NAME,"manifest.json","SHA256SUMS"},
         "unexpected-local-candidate-asset-set")
    manifest = read(assets/"manifest.json")
    root = f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{run_id}"
    need(manifest.get("schema") == 1 and manifest.get("status") == "ci-only-candidate-layout"
         and manifest.get("target") == "arm64_monterey" and manifest.get("core_revision") == CORE
         and manifest.get("run_id") == run_id and manifest.get("release_root_url") == root
         and set(manifest["bottles"]) == {"entr"}, "wrong-standard-local-candidate-manifest")
    entry = manifest["bottles"]["entr"]
    need(entry.get("filename") == PUBLIC_NAME and entry.get("version") == "5.9"
         and entry.get("sha256") == result["bottle_sha256"] and entry.get("dependencies") == {}
         and entry.get("source_recipe_sha256") == RECIPE_SHA, "wrong-standard-local-candidate-identity")
    need(file_digest(assets/PUBLIC_NAME)[0] == result["bottle_sha256"] and
         file_digest(layout/"core"/RECIPE_PATH,16384)[0] == entry.get("release_recipe_sha256"), "bad-standard-local-candidate-bytes")
    need(file_digest(assets/"SHA256SUMS",8192)[1] ==
         f"{result['bottle_sha256']}  {PUBLIC_NAME}\n".encode(), "bad-standard-local-candidate-checksums")
    return result | {"status":"ci-only-standard-local-candidate-verified-not-retained",
                     "standard_local_manifest_sha256":file_digest(assets/"manifest.json",JSON_CAP)[0]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action",required=True)
    for stage, args in (("plan",("plan","lock")),("built",("batch","lock","prefetch","after","receipt","recipe")),
                        ("exported",("result","layout"))):
        q = sub.add_parser(stage)
        for n in args:
            q.add_argument("--"+n,type=Path,required=True)
        if stage == "exported":
            q.add_argument("--run-id",type=int,required=True)
    a=p.parse_args()
    try:
        if a.action == "plan":
            plan_scope(read(a.plan),read(a.lock))
            print("exact-entr-only-source-plan")
        elif a.action == "built":
            print(json.dumps(built(a.batch,a.lock,a.prefetch,a.after,a.receipt,a.recipe),sort_keys=True))
        else:
            print(json.dumps(exported(read(a.result),a.layout,a.run_id),sort_keys=True))
    except ValueError as e:
        p.exit(1,f"entr scoped CI gate refused: {e}\n")
    except (OSError,KeyError,TypeError,AttributeError):
        p.exit(1,"entr scoped CI gate refused: local verifier input missing or malformed\n")


if __name__ == "__main__":
    main()
