#!/usr/bin/env python3
"""Cold CheapGlk hosted proof controls. No release admission or native claim."""

import argparse
import datetime
import gzip
import io
import hashlib
import json
import os
from pathlib import Path
import re
from runpy import run_path
import stat
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
A = run_path(str(ROOT/"scripts/audit-cheapglk-static-bottle.py"))
SDK = run_path(str(ROOT/"scripts/probe-monterey-sdk.py"))
IMPORTS = run_path(str(ROOT/"scripts/check-monterey-imports.py"))
SBOM = run_path(str(ROOT/"scripts/cheapglk-brew7019-sbom-proof.py"))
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




def observed_brew_profile():
    """Observation on the canonical pinned hosted checkout, not a caller-supplied label."""
    brew = Path("/opt/homebrew")
    core = brew/"Library/Taps/homebrew/homebrew-core"
    recipe = core/"Formula/c/cheapglk.rb"
    def checked(command, stdout=False):
        r = subprocess.run([str(x) for x in command],capture_output=True,text=True,timeout=30,check=False,
                           stdin=subprocess.DEVNULL)
        need(r.returncode==0 and len(r.stdout)<4096 and len(r.stderr)<4096,"brew-profile-observation-failed")
        return r.stdout.strip() if stdout else None
    brew_git=checked(["/usr/bin/git","-C",brew,"rev-parse","HEAD"],True)
    core_git=checked(["/usr/bin/git","-C",core,"rev-parse","HEAD"],True)
    need((brew_git,core_git)==(SBOM["PROFILE"].brew_commit,CORE),"unverified-brew-core-head")
    checked(["/usr/bin/git","-C",brew,"diff","--quiet","HEAD","--","bin/brew",
             "Library/Homebrew/sbom.rb","Library/Homebrew/formula_installer.rb","Library/Homebrew/tab.rb"])
    checked(["/usr/bin/git","-C",core,"diff","--quiet","HEAD","--","Formula/c/cheapglk.rb"])
    release=checked([brew/"bin/brew","--version"],True).splitlines()
    need(release and release[0]=="Homebrew 7.0.19","wrong-brew-release")
    result=SBOM["Brew7019Profile"](brew_git,"7.0.19",core_git,sha(checked_recipe(recipe)))
    need(result==SBOM["PROFILE"],"wrong-brew-profile")
    return result


def prove_pour(keg,bottle,metadata,witness,profile=None):
    if profile is None:
        # No override, byte equivalence, or new interpretation on the default path.
        return {"poured_receipt_sha256":verify_pour(keg,bottle,metadata,witness)}
    need(profile==SBOM["PROFILE"],"unverified-pour-profile")
    compressed = raw(bottle)
    need(sha(compressed)==witness["bottle_sha256"] and
         sha(raw(metadata))==witness["bottle_metadata_sha256"],"bottle-or-sidecar-bytes-changed")
    original_files, original_archive = A["inspect_bottle"](compressed,witness["bottle_sha256"])
    need(witness["files"]==original_files and witness["archive"]==original_archive,"original-bottle-witness-mismatch")
    # No alternate artifact or hand-edited SPDX; recover exact bytes from the
    # same structurally verified, pinned archive. This is an in-memory read.
    name = "sbom.spdx.json"
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as g:
        tar_bytes=g.read(A["MAX_TAR"]+1)
    need(len(tar_bytes)<=A["MAX_TAR"],"original-sbom-envelope-too-large")
    with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode="r:") as t:
        sbom=t.getmember(A["ROOT"]+"/"+name)
        need(sbom.isfile() and 0<sbom.size<=A["MAX_FILE"],"original-sbom-size-unverified")
        with t.extractfile(sbom) as f:
            original=f.read(A["MAX_FILE"]+1)
    need(keg==keg.resolve(strict=True) and keg.is_dir() and keg.name=="1.0.7" and
         keg.parent.name=="cheapglk","unverified-poured-keg")
    poured=raw(keg/name)
    receipt=raw(keg/RECEIPT)
    proof=SBOM["exact_equivalence"](original,poured,receipt,profile,original_files[name],sha(receipt))
    # Keep original_files/witness untouched. Reuse the original strict gate,
    # with exactly one derived digest justified by the independent proof.
    expected={**original_files,name:proof["poured_sbom_sha256"]}
    need(A["inspect_pour"](keg,expected,original_archive)==proof["poured_receipt_sha256"],
         "strict-poured-tree-or-receipt-unverified")
    need(sha(raw(keg/name))==proof["poured_sbom_sha256"] and
         sha(raw(keg/RECEIPT))==proof["poured_receipt_sha256"],"poured-proof-bytes-changed")
    return {"poured_receipt_sha256":proof["poured_receipt_sha256"],"sbom_pour_proof":proof}


def diagnose_pour(keg, bottle, metadata, witness):
    """Read-only refinement after a strict failure; never admits a pour."""
    out = {
        "candidate": "not-inspected", "tree": "not-inspected",
        "receipt": "not-inspected", "archive": "not-inspected",
        "payload_text": "not-inspected", "embedded_recipe": "not-inspected",
        "sbom": "not-inspected",
    }
    try:
        compressed = raw(bottle)
    except (OSError, ValueError):
        out["candidate"] = "bottle-unreadable"
        return out
    try:
        sidecar = raw(metadata)
    except (OSError, ValueError):
        out["candidate"] = "sidecar-unreadable"
        return out
    if sha(compressed) != witness["bottle_sha256"]:
        out["candidate"] = "bottle-bytes-changed"
        return out
    if sha(sidecar) != witness["bottle_metadata_sha256"]:
        out["candidate"] = "sidecar-bytes-changed"
        return out
    try:
        locked, arc = A["inspect_bottle"](compressed,witness["bottle_sha256"])
    except (OSError, ValueError, EOFError, tarfile.TarError):
        out["candidate"] = "original-bottle-envelope-unverified"
        return out
    if locked != witness["files"] or arc != witness["archive"]:
        out["candidate"] = "original-bottle-witness-disagreement"
        return out
    out["candidate"] = "exact-bottle-sidecar-and-witness"

    if (keg.name != "1.0.7" or keg.parent.name != "cheapglk" or not keg.is_dir() or
        keg.is_symlink() or keg != keg.resolve(strict=True)):
        out["tree"] = "keg-root-not-canonical"
        return out
    expected_dirs = {str(Path(rel).parent) for rel in locked if "/" in rel}
    pending, present, count = [keg], set(), 0
    tree_issues = set()
    while pending:
        current = pending.pop()
        with os.scandir(current) as entries:
            for entry in entries:
                count += 1
                if count > 32:
                    out["tree"] = "tree-entry-budget-exceeded"
                    return out
                p = Path(entry.path)
                rel = p.relative_to(keg).as_posix()
                kind = entry.stat(follow_symlinks=False).st_mode
                if stat.S_ISDIR(kind):
                    if rel in expected_dirs:
                        pending.append(p)
                    else:
                        tree_issues.add("unexpected-directory")
                elif stat.S_ISREG(kind):
                    if rel in locked:
                        present.add(rel)
                    else:
                        tree_issues.add("unexpected-file")
                else:
                    tree_issues.add("symlink-or-nonregular-entry")
    if present != set(locked):
        tree_issues.add("expected-file-missing")
    if tree_issues:
        out["tree"] = next(iter(tree_issues)) if len(tree_issues)==1 else "multiple-tree-disagreements"
        return out
    out["tree"] = "exact-regular-tree"

    def file_kind(name):
        if name not in locked:
            return "not-packaged", None
        try:
            raw_bytes, mode = A["read_file"](keg/name)
        except (OSError, ValueError):
            return "file-read-or-hardlink-refused", None
        if mode & 0o7111:
            return "file-mode-refused", None
        try:
            A["lexical_kind"](name,raw_bytes,mode)
        except (ValueError, TypeError):
            if name in A["SOURCE_FILES"]:
                if sha(raw_bytes) != A["SOURCE_FILES"][name]:
                    return "source-or-generated-bytes-disagree", None
            if name == "README.txt" and sha(raw_bytes) != A["README"]:
                return "source-or-generated-bytes-disagree", None
            return "file-shape-refused", None
        return "checked", raw_bytes

    out["receipt"], receipt_raw = file_kind(RECEIPT)
    receipt = None
    if receipt_raw is not None:
        receipt = A["json_dict"](receipt_raw)
        if receipt.get("poured_from_bottle") is not True:
            out["receipt"] = "poured-from-bottle-flag-not-true"
        elif receipt.get("built_as_bottle") is not True:
            out["receipt"] = "built-as-bottle-flag-not-true"
        elif not isinstance(receipt.get("runtime_dependencies"),list):
            out["receipt"] = "runtime-dependency-list-absent-or-invalid"
        elif receipt["runtime_dependencies"]:
            out["receipt"] = "runtime-dependency-list-not-empty"
        elif not isinstance(receipt.get("source"),dict) or not isinstance(receipt["source"].get("versions"),dict):
            out["receipt"] = "source-versions-metadata-absent-or-invalid"
        elif receipt["source"]["versions"].get("stable") != "1.0.7":
            out["receipt"] = "stable-version-not-exact"
        else:
            out["receipt"] = "exact-poured-receipt"

    out["archive"], library = file_kind(LIB)
    if library is not None:
        if sha(library) == locked[LIB]:
            out["archive"] = "exact-archive-bytes"
        else:
            try:
                poured_arc = A["object_fingerprint"](library)
            except (ValueError, TypeError):
                out["archive"] = "changed-archive-shape-or-object-target-unverified"
            else:
                out["archive"] = ("archive-container-changed-members-same" if poured_arc["members"] == arc["members"]
                                  else "archive-member-bytes-changed")

    text_issues = set()
    for label, names in (
        ("license", ["LICENSE"]),
        ("header", [p for p in A["SOURCE_FILES"] if p.endswith(".h")]),
        ("generated-make-snippet", ["include/Make.cheapglk"]),
        ("readme", ["README.txt"] if "README.txt" in locked else []),
    ):
        for name in names:
            status,b = file_kind(name)
            if status == "source-or-generated-bytes-disagree" or (b is not None and sha(b) != locked[name]):
                text_issues.add(label+"-bytes-disagree")
            elif status != "checked":
                text_issues.add(label+"-file-shape-refused")
    out["payload_text"] = ("exact-immutable-text" if not text_issues else
                           next(iter(text_issues)) if len(text_issues)==1 else "multiple-text-disagreements")

    out["embedded_recipe"], recipe = file_kind(A["RECIPE"])
    if recipe is not None:
        out["embedded_recipe"] = ("exact-embedded-recipe" if sha(recipe)==locked[A["RECIPE"]]
                                  else "embedded-recipe-bytes-disagree")

    sbom_name = "sbom.spdx.json"
    out["sbom"], sbom = file_kind(sbom_name)
    if sbom is not None:
        if sha(sbom)==locked[sbom_name]:
            out["sbom"] = "exact-sbom-bytes"
        else:
            # Authentic original: complete archive/sidecar were revalidated above.
            with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as g:
                tar_bytes = g.read(A["MAX_TAR"]+1)
            if len(tar_bytes)>A["MAX_TAR"]:
                out["sbom"] = "original-sbom-unverified"
                return out
            with tarfile.open(fileobj=io.BytesIO(tar_bytes),mode="r:") as t:
                member=t.getmember(A["ROOT"]+"/"+sbom_name)
                with t.extractfile(member) as f:
                    original=f.read(A["MAX_FILE"]+1)
            if sha(original)!=locked[sbom_name]:
                out["sbom"] = "original-sbom-unverified"
            else:
                out["sbom"] = diagnose_sbom(original,sbom,receipt)
    return out


def diagnose_sbom(before, after, receipt):
    original,poured = A["json_dict"](before),A["json_dict"](after)
    def canonical(obj):
        return json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
    if canonical(original)==canonical(poured):
        return "sbom-representation-only"
    if not isinstance(original.get("creationInfo"),dict) or not isinstance(poured.get("creationInfo"),dict):
        return "sbom-creation-info-shape-disagrees"
    if not isinstance(receipt,dict) or type(receipt.get("time")) is not int or not 0 < receipt["time"] < 2**40:
        return "sbom-receipt-time-unverified"
    try:
        created = datetime.datetime.fromtimestamp(receipt["time"],datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError, OSError):
        return "sbom-receipt-time-unverified"
    original["creationInfo"]["created"] = created
    original["creationInfo"]["creators"] = ["Tool: https://github.com/Homebrew/brew@7.0.19"]
    if canonical(original)==canonical(poured):
        # Diagnostic only: the unmodified archive/poured equality gate already refused it.
        return "sbom-only-pinned-brew-creation-rewrite"
    return "sbom-diff-not-explained-by-pinned-brew-creation-rewrite"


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
    p.add_argument("mode",choices=("source","source-keg","bottle","poured","diagnose-pour","consumer","final"))
    p.add_argument("--prove-pinned-brew7019-sbom-creation-only",action="store_true")
    p.add_argument("paths",nargs="+",type=Path)
    a=p.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        print("hosted-action-required")
        return 2
    try:
        profile=None
        if a.prove_pinned_brew7019_sbom_creation_only:
            need(a.mode in ("poured","consumer","final"),"invalid-sbom-proof-phase")
            need(os.environ.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and
                 os.environ.get("GITHUB_REF")=="refs/heads/dot/cheapglk-static-actual","exact-sbom-proof-lane-required")
            profile=observed_brew_profile()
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
            store(out,prove_pour(keg,bottle,metadata,record(evidence),profile))
        elif a.mode=="diagnose-pour":
            keg,bottle,metadata,evidence=a.paths
            result=diagnose_pour(keg,bottle,metadata,record(evidence))
            print("::error title=CheapGlk exact pour diagnosis::"+json.dumps(result,sort_keys=True,separators=(",",":")))
            # There is intentionally no success result for the diagnostic.
            return 2
        elif a.mode=="consumer":
            work,keg,recipe,bottle,metadata,evidence,pour_observation,out=a.paths
            saved=record(evidence)
            proof=prove_pour(keg,bottle,metadata,saved,profile)
            need(proof==record(pour_observation),"poured-proof-changed-after-formula-test")
            result=consumer(work,keg,recipe,saved)
            need(prove_pour(keg,bottle,metadata,saved,profile)==proof,"post-consumer-poured-proof-changed")
            store(out,{**result,**proof})
        else:
            work,keg,bottle,metadata,evidence,source,link=a.paths
            saved,result,origin=record(evidence),record(link),record(source)
            proof=prove_pour(keg,bottle,metadata,saved,profile)
            expected={k:result[k] for k in ("poured_receipt_sha256","sbom_pour_proof") if k in result}
            need(proof==expected and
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
    except Exception as error:
        # Only a fixed code is ever emitted; do not expose exceptions or tool output.
        if a.mode == "diagnose-pour":
            print("::error title=CheapGlk exact pour diagnosis::diagnostic-incomplete")
        elif a.prove_pinned_brew7019_sbom_creation_only:
            known = {
                "brew-profile-observation-failed","unverified-brew-core-head","wrong-brew-release",
                "wrong-brew-profile","core-recipe-pin-refused","bottle-or-sidecar-bytes-changed",
                "original-bottle-witness-mismatch","original-sbom-envelope-too-large",
                "original-sbom-size-unverified","unverified-poured-keg","not-pinned-homebrew-and-core",
                "source-sbom-or-receipt-pin-mismatch","poured-receipt-toolchain-mismatch",
                "poured-receipt-bottle-or-closure-mismatch","poured-receipt-tap-or-revision-mismatch",
                "poured-receipt-formula-version-mismatch","poured-receipt-time-unverified",
                "original-sbom-creation-time-format","original-sbom-profile-or-clock-unverified",
                "poured-sbom-not-exact-two-field-byte-rewrite","poured-sbom-profile-mismatch",
                "strict-poured-tree-or-receipt-unverified","poured-proof-bytes-changed",
                "poured-proof-changed-after-formula-test","post-consumer-poured-proof-changed",
                "final-artifacts-changed","positive-fixture-compile-failed","positive-consumer-link-failed",
                "consumer-link-map-layout-unverified","consumer-link-map-member-unverified",
                "consumer-linked-platform-or-library-unverified","consumer-import-inventory-unverified",
                "ordinary-consumer-version-or-exit-mismatch","deliberate-mismatch-compile-failed",
                "deliberate-mismatch-not-specific","no-network-sandbox-unavailable",
            }
            code = str(error)
            print("::error title=CheapGlk exact proof closed::"+(code if code in known else "proof-unverified"))
        else:
            print("cheapglk-"+a.mode+"-unverified")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
