#!/usr/bin/env python3
"""Exact uthash 2.3.0 hosted-only proof. Not a generic or release-admission gate."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile

CORE = "885d32ab960dcf1c09ebfef14d3d0b149bb2b8f6"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE = "9e35523977d47775cfd3ca422eaa361f3f9c4a7d9c2289a03134bcd2d486dbd0"
EMBEDDED_RECIPE = "13f7ab1372c57880b6f0dc88cde975651295bd911fdd6009fa70232dacd806b0"
SOURCE = "e10382ab75518bad8319eb922ad04f907cb20cccb451a3aa980c9d005e661acc"
SOURCE_URL = "https://github.com/troydhanson/uthash/archive/refs/tags/v2.3.0.tar.gz"
SOURCE_COMMIT = "e493aa90a2833b4655927598f169c31cfcdf7861"
KEG = Path("/opt/homebrew/Cellar/uthash/2.3.0")
META = {".brew/uthash.rb", "INSTALL_RECEIPT.json", "sbom.spdx.json"}
PAYLOAD = {
    "LICENSE": ("LICENSE", "e9b9aac8421b6d29176c6f23f6f7a907194245e35ef99ace10839734961cfaa2"),
    "README.md": ("README.md", "f3352796bd1dffa8a66f48bac30a8b0ae5d5e5acf67f6e9604fc024c120a0f2d"),
    "include/utarray.h": ("src/utarray.h", "d186b8af1ce440eb7d086d575a3a753e653d7827a1f4b563115fc3f1dd5f4f12"),
    "include/uthash.h": ("src/uthash.h", "344175d0ae3d0d7651887f932fc224f6d133559f0fc83ee73fe641697d77211a"),
    "include/utlist.h": ("src/utlist.h", "2f505d4ade3183bc04bb625aed2835360f769e76ede8aa1d0f48ed31a5b2d5b9"),
    "include/utringbuffer.h": ("src/utringbuffer.h", "179582b10f14f6a45627a26e3072e771122329f0b20c619f0dce82862690ab5f"),
    "include/utstack.h": ("src/utstack.h", "3de6efad81b265e590937ca224b0c38f3d4131a3a210f96ecff13d42463554ee"),
    "include/utstring.h": ("src/utstring.h", "75c3ee1d120981db80e687241a96361c28912c7e2f92af44c0b91d0de9da7b89"),
}
# No repository prefixes, dynamic globbing, aliases, or recipe extensions.
EXPECTED = set(PAYLOAD) | META
DIRS = {"include", ".brew"}
MAGIC = tuple(bytes.fromhex(x) for x in (
    "feedface", "cefaedfe", "feedfacf", "cffaedfe", "cafebabe", "bebafeca",
    "cafebabf", "bfbafeca", "7f454c46", "4d5a", "0061736d", "4243c0de", "dec0170b",
)) + (b"#!", b"!<arch>\n", b"!<thin>\n")
DEP_FIELDS = ("dependencies", "build_dependencies", "test_dependencies", "recommended_dependencies",
              "optional_dependencies", "uses_from_macos", "requirements")
MAX_RAW = 8000000
MAX_FILE = 400000


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_json(data):
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, f"duplicate JSON key: {key}")
            out[key] = value
        return out
    return json.loads(data, object_pairs_hook=pairs)


def regular(path, max_size=MAX_FILE):
    need(not path.is_symlink() and path.is_file(), f"not a regular file: {path}")
    with path.open("rb") as f:
        b = f.read(max_size+1)
    need(len(b) <= max_size, f"oversized file: {path}")
    return b


def tar_data(data):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
        raw = stream.read(MAX_RAW+1)
    need(len(raw) <= MAX_RAW, "oversized inflated tar")
    # Continue through padding to validate gzip CRC and forbid hidden concatenated tar entries.
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            name = member.name
            need(re.fullmatch(r"[A-Za-z0-9_.@+/-]+", name) is not None, f"bad archive path: {name!r}")
            need(all(p not in ("", ".", "..") for p in name.split("/")), f"noncanonical member: {name}")
            yield member, tar
        need(len(raw)-tar.offset >= 1024 and not any(raw[tar.offset:]),
             "missing tar end records or nonzero data after final member")


def observe(name, mode, data, poured):
    need(name in EXPECTED, f"unreviewed file: {name}")
    need((mode & ~0o777) == 0 and (mode & 0o111) == 0, f"executable or special mode: {name}")
    need(data and not data.startswith(MAGIC) and b"\0" not in data, f"non-reviewed executable/binary: {name}")
    data.decode("utf-8", errors="strict")
    digest = sha(data)
    if name in PAYLOAD:
        need(digest == PAYLOAD[name][1], f"source-content mismatch: {name}")
    elif name == ".brew/uthash.rb":
        need(digest == EMBEDDED_RECIPE, "embedded recipe differs from exact Brew-normalized original")
    elif name == "sbom.spdx.json":
        sbom = load_json(data)
        need(sbom["SPDXID"] == "SPDXRef-DOCUMENT" and sbom["spdxVersion"] == "SPDX-2.3"
             and sbom["name"] == "SBOM-SPDX-uthash-2.3.0", "wrong generated Brew SBOM")
        spdx_ids = {p["SPDXID"] for p in sbom["packages"]}
        need(spdx_ids <= {"SPDXRef-Archive-uthash-src", "SPDXRef-Bottle-uthash",
                          "SPDXRef-Compiler", "SPDXRef-Stdlib"}
             and len(spdx_ids) == len(sbom["packages"])
             and "SPDXRef-Archive-uthash-src" in spdx_ids, "unexpected SBOM package")
        for edge in sbom["relationships"]:
            kind = edge["relationshipType"]
            need(kind in {"PACKAGE_OF", "BUILD_TOOL_OF", "DEPENDENCY_OF"},
                 f"unexpected SBOM dependency or relationship: {kind}")
            if kind == "DEPENDENCY_OF":
                need(edge["spdxElementId"] == "SPDXRef-Stdlib", "non-system SBOM dependency")
        source = next(p for p in sbom["packages"] if p["SPDXID"] == "SPDXRef-Archive-uthash-src")
        need(source["downloadLocation"] == SOURCE_URL and source["licenseConcluded"] == "BSD-1-Clause"
             and source["checksums"] == [{"algorithm": "SHA256", "checksumValue": SOURCE}],
             "unexpected SBOM source, license, or checksum")
    else:
        tab = load_json(data)
        need(isinstance(tab, dict) and tab.get("runtime_dependencies") == [],
             "missing or nonempty receipt dependency list")
        need(tab.get("poured_from_bottle") is poured, "receipt does not attest expected source/pour")
    return {"path": name, "mode": format(mode, "04o"), "size": len(data), "sha256": digest,
            "kind": "payload" if name in PAYLOAD else "brew-metadata"}


def source_records(archive, recipe, info):
    r = regular(recipe)
    s = regular(archive)
    need(sha(r) == RECIPE, "wrong original formula SHA-256")
    embedded, replacements = re.subn(rb"  bottle do.+?end\n\n?", b"", r, flags=re.S)
    need(replacements == 1 and sha(embedded) == EMBEDDED_RECIPE,
         "wrong embedded recipe for this exact Brew bottle-block removal")
    need(len(s) == 191291 and sha(s) == SOURCE, "wrong upstream archive size/digest")
    doc = load_json(regular(info))
    need(isinstance(doc, dict) and set(doc) == {"formulae", "casks"} and doc["casks"] == []
         and isinstance(doc["formulae"], list) and len(doc["formulae"]) == 1, "unexpected Brew formulae shape")
    formula = doc["formulae"][0]
    need(formula["name"] == "uthash" and formula["full_name"] == "uthash" and
         formula["versions"]["stable"] == "2.3.0" and formula["license"] == "BSD-1-Clause",
         "unexpected Brew formula identity")
    need(all(formula.get(k) == [] for k in DEP_FIELDS), "unknown or declared formula dependency/requirement")
    src = {f"uthash-2.3.0/{v[0]}": v[1] for v in PAYLOAD.values()}
    entries = {}
    for member, tar in tar_data(s):
        if member.name not in src:
            continue
        need(member.name not in entries and member.isfile() and member.size < MAX_FILE,
             f"ambiguous or nonregular upstream member: {member.name}")
        data = tar.extractfile(member).read()
        need(sha(data) == src[member.name], f"wrong upstream member: {member.name}")
        entries[member.name] = {"size": len(data), "sha256": sha(data)}
    need(set(entries) == set(src), "source lacks a reviewed file")
    return {"formula": "homebrew/core/uthash", "version": "2.3.0", "tap_git_revision": CORE,
            "brew_git_revision": BREW, "recipe_sha256": RECIPE, "embedded_recipe_sha256": EMBEDDED_RECIPE, "license": "BSD-1-Clause",
            "source_url": SOURCE_URL, "source_commit": SOURCE_COMMIT, "source_sha256": SOURCE,
            "source_size": len(s), "source_members": entries}


def bottle_records(archive, metadata):
    raw = regular(archive)
    prefix = "uthash/2.3.0"
    dirs = {prefix, "uthash"} | {f"{prefix}/{d}" for d in DIRS}
    seen = set()
    files = []
    for obj, tar in tar_data(raw):
        name = obj.name
        need(name not in seen, f"duplicate archive member: {name}")
        seen.add(name)
        need(set(obj.pax_headers) <= {"path", "mtime", "atime", "ctime"}, f"unreviewed PAX metadata: {name}")
        if obj.isdir():
            need(name in dirs and (obj.mode & ~0o777) == 0, f"unreviewed archive directory: {name}")
            continue
        need(name.startswith(prefix+"/") and obj.isfile() and not obj.linkname and
             not obj.issparse() and obj.size <= MAX_FILE,
             f"archive member not allowed (path/link/type): {name}")
        files.append(observe(name[len(prefix)+1:], obj.mode, tar.extractfile(obj).read(), False))
    need({f["path"] for f in files} == EXPECTED, "missing reviewed bottle file")
    meta = regular(metadata)
    doc = load_json(meta)
    need(set(doc) <= {"uthash", "homebrew/core/uthash"} and len(doc) == 1, "unexpected bottle formula key")
    obj = next(iter(doc.values()))
    fm = obj["formula"]
    need(fm["name"] == "uthash" and fm["pkg_version"] == "2.3.0" and fm["tap_git_revision"] == CORE
         and fm["tap_git_path"] == "Formula/u/uthash.rb" and fm["license"] == "BSD-1-Clause",
         "bottle metadata identity/revision/path/license mismatch")
    b = obj["bottle"]
    tags = b["tags"]
    need(set(tags) == {"arm64_monterey"} and b["rebuild"] == 0, "not fresh arm64_monterey bottle metadata")
    tag = tags["arm64_monterey"]
    need(tag["sha256"] == sha(raw) and tag["local_filename"] == archive.name
         and archive.name == "uthash--2.3.0.arm64_monterey.bottle.tar.gz"
         and tag["path_exec_files"] == [] and tag["tab"]["runtime_dependencies"] == [],
         "bottle checksum, filename, executable or dependency mismatch")
    need(len(tag["all_files"]) == len(EXPECTED) and set(tag["all_files"]) == EXPECTED,
         "generated metadata inventory differs from reviewed archive")
    return {"archive_sha256": sha(raw), "archive_size": len(raw), "metadata_sha256": sha(meta),
            "tag": "arm64_monterey", "reported_cellar": b["cellar"],
            "files": sorted(files, key=lambda f:f["path"])}


def installed_records(root, poured):
    need(not root.is_symlink() and root.resolve() == root and root.is_dir(), "not a canonical keg directory")
    results = []
    def visit(directory):
        for child in sorted(directory.iterdir()):
            name = child.relative_to(root).as_posix()
            s = child.lstat()
            if stat.S_ISDIR(s.st_mode):
                need(name in DIRS and (stat.S_IMODE(s.st_mode) & ~0o777) == 0,
                     f"unreviewed installed directory: {name}")
                visit(child)
            else:
                need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, f"installed link/special file: {name}")
                results.append(observe(name, stat.S_IMODE(s.st_mode), regular(child), poured))
    visit(root)
    expected = EXPECTED if poured else EXPECTED - {"sbom.spdx.json"}
    need({f["path"] for f in results} == expected, "wrong reviewed installed inventory for this phase")
    return {"files": sorted(results, key=lambda f:f["path"]), "poured_from_bottle": poured}


def final(source, original, bottle, poured):
    def contents(report):
        return {r["path"]: (r["sha256"], r["size"]) for r in report["files"] if r["kind"] == "payload"}
    need(contents(original) == contents(bottle) == contents(poured), "payload changed after bottle/pour")
    return {"status": "hosted-header-only-consumer-proof", "source": source, "source_install": original,
            "bottle": bottle, "poured_install": poured, "publication_admitted": False,
            "monterey_abi_admitted": False, "monterey_native_admitted": False}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=("source", "bottle", "keg", "final"))
    p.add_argument("args", nargs="+", type=Path)
    a = p.parse_args()
    try:
        if a.action == "source" and len(a.args) == 3:
            out = source_records(*a.args)
        elif a.action == "bottle" and len(a.args) == 2:
            out = bottle_records(*a.args)
        elif a.action == "keg" and len(a.args) == 1 and a.args[0].name in ("source", "poured"):
            out = installed_records(KEG, a.args[0].name == "poured")
        elif a.action == "final" and len(a.args) == 4:
            out = final(*(load_json(regular(path)) for path in a.args))
        else:
            p.error("invalid argument count or mode")
        print(json.dumps(out, indent=2, sort_keys=True))
    except (ValueError, OSError, EOFError, tarfile.TarError, KeyError, TypeError) as e:
        p.exit(1, f"uthash fixed-scope audit failed: {e}\n")


if __name__ == "__main__":
    main()
