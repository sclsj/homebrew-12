#!/usr/bin/env python3
"""Cold CheapGlk hosted proof controls. No release admission or native claim."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import stat
import subprocess

ROOT = Path(__file__).resolve().parents[1]
A = run_path(str(ROOT/"scripts/audit-cheapglk-static-bottle.py"))
SDK = run_path(str(ROOT/"scripts/probe-monterey-sdk.py"))
IMPORTS = run_path(str(ROOT/"scripts/check-monterey-imports.py"))
CORE = "4a83db5585d1f332777bd583b740b7a5bf549bf3"
TAG = "arm64_monterey"
ARCHIVE = "cheapglk--1.0.7.arm64_monterey.bottle.tar.gz"
META = ARCHIVE.replace(".tar.gz", ".json")
LIB = A["LIB"]
RECEIPT = A["RECEIPT"]
SYSTEM = "/usr/lib/libSystem.B.dylib"
VIEW = sorted({LIB, *A["SOURCE_FILES"]})
SANDBOX = "(version 1) (allow default) (deny network*)"


def need(ok, stage):
    if not ok:
        raise ValueError(stage)


def raw(path):
    return A["read_file"](path)[0]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def store(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, separators=(",",":")), encoding="utf-8")


def record(path):
    return A["json_dict"](raw(path))


def checked_recipe(path):
    recipe = raw(path)
    need(sha(recipe) == A["CORE_RECIPE"], "core-recipe-pin-refused")
    return recipe


def source_tar_shape(path, recipe):
    checked_recipe(recipe)
    blob = raw(path)
    need(sha(blob) == A["SOURCE"], "publisher-source-pin-refused")
    return {"source_sha256":sha(blob),"recipe_sha256":A["CORE_RECIPE"]}


def snapshot_source(keg):
    need(keg == keg.resolve(strict=True) and keg.is_dir() and keg.name == "1.0.7" and
         keg.parent.name == "cheapglk", "unexpected-source-keg")
    expected = A["REQUIRED"] | A["OPTIONAL"]
    dirs = {"include","lib",".brew"}
    files = {}
    archive_report = None
    for current, subdirs, names in os.walk(keg, followlinks=False):
        for name in subdirs:
            path = Path(current)/name
            need(path.relative_to(keg).as_posix() in dirs and stat.S_ISDIR(path.lstat().st_mode),
                 "unexpected-source-keg-directory")
        for name in names:
            path = Path(current)/name
            rel = path.relative_to(keg).as_posix()
            need(rel in expected, "unexpected-source-keg-member")
            data, mode = A["read_file"](path)
            A["lexical_kind"](rel, data, mode)
            files[rel] = sha(data)
            if rel == LIB:
                archive_report = A["object_fingerprint"](data)
            if rel == RECEIPT:
                tab = A["json_dict"](data)
                need(tab.get("poured_from_bottle") is False and tab.get("built_as_bottle") is True and
                     tab.get("runtime_dependencies") == [] and
                     tab.get("source",{}).get("versions",{}).get("stable") == "1.0.7",
                     "not-original-exact-source-build")
    need(A["REQUIRED"] <= files.keys() and archive_report is not None, "incomplete-source-keg")
    return {"payload":{p:files[p] for p in VIEW},"archive":archive_report}


def verify_bottle(bottle, metadata, source):
    need(bottle.name == ARCHIVE and metadata.name == META, "not-exact-monterey-bottle-filename")
    compressed = raw(bottle)
    digest = sha(compressed)
    meta_blob = raw(metadata)
    doc = A["json_dict"](meta_blob)
    need(len(doc)==1 and set(doc)<={"cheapglk","homebrew/core/cheapglk"}, "unexpected-bottle-metadata-key")
    item = next(iter(doc.values()))
    f, b = item["formula"], item["bottle"]
    need(f["name"]=="cheapglk" and f["pkg_version"]=="1.0.7" and f["tap_git_revision"]==CORE and
         f["tap_git_path"]=="Formula/c/cheapglk.rb" and f["license"]=="MIT" and
         type(b["rebuild"]) is int and b["rebuild"]==0 and set(b["tags"])=={TAG},
         "bottle-provenance-mismatch")
    tag = b["tags"][TAG]
    need(tag["sha256"]==digest and tag["local_filename"]==ARCHIVE and
         tag["path_exec_files"]==[] and tag["tab"]["runtime_dependencies"]==[],
         "bottle-metadata-hash-executable-or-closure-mismatch")
    files, arc = A["inspect_bottle"](compressed,digest)
    need(len(tag["all_files"]) == len(files) and set(tag["all_files"]) == set(files),
         "bottle-metadata-inventory-disagrees")
    need(source["archive"]==arc and source["payload"]=={p:files[p] for p in VIEW},
         "bottle-changed-source-payload-or-archive")
    return {"bottle_sha256":digest,"bottle_metadata_sha256":sha(meta_blob),"files":files,"archive":arc}


def verify_pour(keg, bottle, metadata, witness):
    need(sha(raw(bottle)) == witness["bottle_sha256"] and sha(raw(metadata)) == witness["bottle_metadata_sha256"],
         "bottle-or-sidecar-bytes-changed")
    return A["inspect_pour"](keg,witness["files"],witness["archive"])


def try_tool(work, command, stage, allow_failure=False):
    result = subprocess.run([str(x) for x in command], cwd=work, text=True,
                            env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C",
                                 "HOME":str(work),"TMPDIR":str(work)},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=45, check=False)
    if not allow_failure:
        need(result.returncode == 0, stage)
    need(len(result.stdout)+len(result.stderr) <= 1024**2, "consumer-tool-output-limit")
    return result


def formula_fixture(recipe):
    needle = b'(testpath/"test.c").write <<~C\n'
    need(recipe.count(needle)==1, "formula-test-fixture-not-canonical")
    block=recipe.split(needle,1)[1].split(b"\n    C\n",1)
    marker=b"void glk_main()"
    need(len(block)==2 and b'pipe_output("./test", "echo test", 0)' in block[1] and
         block[0].count(marker)==1 and b"glk_exit();" in block[0], "formula-test-fixture-not-canonical")
    return block[0]+b"\n"


def map_identity(text, archive):
    file_section = re.search(r"(?m)^# Object files:[ \t]*\r?\n(.*?)^# Sections:",text,re.S | re.M)
    symbols = re.search(r"(?m)^# Symbols:[ \t]*\r?\n(.*?)(?=^# Dead Stripped Symbols:|\Z)",text,re.S | re.M)
    need(file_section is not None and symbols is not None, "consumer-link-map-layout-unverified")
    files={}
    for m in re.finditer(r"(?m)^[ \t]*\[[ \t]*([0-9]+)\][ \t]+([^\r\n]+)",file_section[1]):
        i=int(m[1])
        need(i not in files, "duplicate-link-map-object-index")
        files[i] = m[2].strip()
    for symbol, member in (("_main","main.o"),("_glk_exit","cgmisc.o")):
        rows=list(re.finditer(r"(?m)^[ \t]*0x[0-9a-fA-F]+[ \t]+0x[0-9a-fA-F]+[ \t]+\[[ \t]*([0-9]+)\][ \t]+"
                            + re.escape(symbol) + r"[ \t]*$", symbols[1]))
        need(len(rows)==1 and files.get(int(rows[0][1]))==f"{archive}({member})",
             "consumer-link-map-member-unverified")


def final_metadata(blob):
    ((platform, minos, sdk), libs) = SDK["output_metadata"](blob)
    need((platform,minos)==(1,0x000c0000) and libs==[SYSTEM],"consumer-linked-platform-or-library-unverified")
    loads, imports, encodings, incomplete=IMPORTS["parse"](blob)
    need(loads==libs and len(encodings)==1 and len(imports)>0 and any(row[0]==1 for row in imports),
         "consumer-import-inventory-unverified")
    rows = {"load_commands":loads,"import_records":imports,"encodings":encodings,
            "limitations":incomplete}
    return {"sdk_packed":sdk, "import_rows":len(imports),
            "final_import_inventory_sha256":sha(json.dumps(rows,sort_keys=True).encode()),
            "monterey_export_resolution_performed":False}


def consumer(work, keg, recipe, witness):
    archive=keg/LIB
    need(sha(raw(archive))==witness["archive"]["sha256"], "consumer-archive-changed")
    compiler = try_tool(work, ["/usr/bin/xcrun","--sdk","macosx","--find","clang"],
                        "apple-clang-unavailable").stdout.strip()
    sdk = try_tool(work, ["/usr/bin/xcrun","--sdk","macosx","--show-sdk-path"],
                  "installed-sdk-unavailable").stdout.strip()
    need(Path(compiler).is_absolute() and Path(sdk).is_absolute(), "unexpected-toolchain-location")
    version = try_tool(work,[compiler,"--version"],"apple-clang-unavailable").stdout
    need(version.startswith("Apple clang version "), "not-apple-clang")
    sp=["/usr/bin/sandbox-exec","-p",SANDBOX]
    try_tool(work,[*sp,"/usr/bin/true"],"no-network-sandbox-unavailable")
    cc=[*sp,compiler,"-target","arm64-apple-macos12.0","-isysroot",sdk]
    flags=["-std=c11","-Werror=unguarded-availability","-Werror=implicit-function-declaration",
           "-fno-lto","-I"+str(keg/"include")]
    source=formula_fixture(checked_recipe(recipe))
    positive_source=work/"consumer.c"
    positive_o=work/"consumer.o"
    positive_source.write_bytes(source)
    try_tool(work,[*cc,*flags,"-c",positive_source,"-o",positive_o],"positive-fixture-compile-failed")
    link_map=work/"consumer.map"
    positive=work/"consumer"
    try_tool(work,[*cc,positive_o,archive,"-Wl,-map,"+str(link_map),"-o",positive],"positive-consumer-link-failed")
    map_bytes=raw(link_map)
    map_identity(map_bytes.decode("utf-8"), archive)
    binary=raw(positive)
    link_evidence=final_metadata(binary)
    # The fixture only exits, matching the real formula test. Give it the same stdin.
    r=subprocess.run([*sp,str(positive)],cwd=work,input="echo test",text=True,capture_output=True,timeout=30,
                     env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C", "HOME":str(work),"TMPDIR":str(work)})
    need(r.returncode==0 and len(r.stdout)<=65536 and
         re.search(r"(?<![\d.])1\.0\.7(?!\d|\.\d)",r.stdout), "ordinary-consumer-version-or-exit-mismatch")
    negsrc=work/"consumer-mismatch.c"
    negobj=work/"consumer-mismatch.o"
    negout=work/"consumer-mismatch"
    negsrc.write_bytes(source.replace(b"void glk_main()",b"void glk_main_missing()"))
    try_tool(work,[*cc,*flags,"-c",negsrc,"-o",negobj],"deliberate-mismatch-compile-failed")
    failure=try_tool(work,[*cc,negobj,archive,"-o",negout],"deliberate-mismatch-link",allow_failure=True)
    need(failure.returncode>0 and not negout.exists() and "Undefined symbols" in failure.stderr and
         re.search(r"(?<![A-Za-z0-9_])_glk_main(?![A-Za-z0-9_])",failure.stderr),
         "deliberate-mismatch-not-specific")
    need(sha(raw(archive))==witness["archive"]["sha256"], "consumer-archive-changed")
    return {**link_evidence,"consumer_sha256":sha(binary),"consumer_link_map_sha256":sha(map_bytes),
            "compiler_version_sha256":sha(version.encode()),"exact_map_members_witnessed":True,
            "hosted_consumer_passed":True,"same_archive_missing_callback_refused":True}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode",choices=("source","source-keg","bottle","poured","consumer","final"))
    p.add_argument("paths",nargs="+",type=Path)
    a=p.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        print("hosted-action-required")
        return 2
    try:
        if a.mode=="source":
            s, recipe, out=a.paths
            store(out,source_tar_shape(s,recipe))
        elif a.mode=="source-keg":
            keg, out=a.paths
            store(out,snapshot_source(keg))
        elif a.mode=="bottle":
            bottle, metadata, original, out=a.paths
            store(out,verify_bottle(bottle,metadata,record(original)))
        elif a.mode=="poured":
            keg,bottle,metadata,evidence,out=a.paths
            store(out,{"poured_receipt_sha256":verify_pour(keg,bottle,metadata,record(evidence))})
        elif a.mode=="consumer":
            work,keg,recipe,bottle,metadata,evidence,pour_observation,out=a.paths
            saved=record(evidence)
            receipt=verify_pour(keg,bottle,metadata,saved)
            need(receipt==record(pour_observation)["poured_receipt_sha256"],"receipt-changed-after-formula-test")
            result=consumer(work,keg,recipe,saved)
            need(verify_pour(keg,bottle,metadata,saved)==receipt,"post-consumer-receipt-changed")
            store(out,{**result,"poured_receipt_sha256":receipt})
        else:
            work,keg,bottle,metadata,evidence,source,link=a.paths
            saved,result,origin=record(evidence),record(link),record(source)
            need(verify_pour(keg,bottle,metadata,saved)==result["poured_receipt_sha256"] and
                 sha(raw(work/"consumer"))==result["consumer_sha256"] and
                 sha(raw(work/"consumer.map"))==result["consumer_link_map_sha256"],
                 "final-artifacts-changed")
            print(json.dumps({
                "status":"fresh-cheapglk-hosted-static-pour-and-consumer-passed",
                "publication_admitted":False,"monterey_abi_verified":False,"monterey_runtime_verified":False,
                "core_sha":CORE,"source_sha256":origin["source_sha256"],"recipe_sha256":origin["recipe_sha256"],
                "bottle_sha256":saved["bottle_sha256"],"metadata_sha256":saved["bottle_metadata_sha256"],
                "archive_sha256":saved["archive"]["sha256"],
                "member_sha256":{r["name"]:r["sha256"] for r in saved["archive"]["members"]},
                "runtime_dependency_closure_sha256":sha(b"[]"),**result
            },sort_keys=True))
    except Exception:
        # Do not let tool messages, paths, provider names, or regex input become diagnostics.
        print("cheapglk-"+a.mode+"-unverified")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
