#!/usr/bin/env python3
"""Separate cheapglk 1.0.7 static-only preflight; never grants release or ABI status."""

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

ROOT = "cheapglk/1.0.7"
LIB = "lib/libcheapglk.a"
RECEIPT = "INSTALL_RECEIPT.json"
RECIPE = ".brew/cheapglk.rb"
SOURCE = "87b9a19d741c71a8d3bffbb0fd7833410672006d3815717c70860e1681043d4c"
CORE_RECIPE = "d1973691f4f197ed8946ca2a525fa626d796ece56a00cd048a60daaa0e26b9df"
SOURCE_FILES = {
    "LICENSE": "339c754265943bb712772eef695e8a7ca535b090cf26967fbaa7143a894a87db",
    "include/gi_blorb.h": "dc1aaa09d538da3f709710fc235f51380376aa826c5002ffb0fdf93e65ff07c7",
    "include/gi_dispa.h": "59faf2794e9c9ed81597c5d64f885788c7e3845f5df2843c0be6471252d95e88",
    "include/glk.h": "57070a945bb7ed3aaeecf7fc3b4d2372b30b39c1937e1d80ecbde13917836dc0",
    "include/glkstart.h": "116b6344c836f6e558a259f7050e28eddad29ca87fc5c4541949d61bb8809a47",
    "include/Make.cheapglk": "62d8fe370f3ca6c29b7ff8c598acf6989d894b40da2c6c26c230037950c15c20",
}
# Reviewed static inputs from the upstream Makefile, not a loose *.o search.
OBJECTS = tuple(n+".o" for n in """
cgfref cggestal cgmisc cgstream cgstyle cgwindow cgschan cgdate
cgunicod main gi_dispa gi_blorb gi_debug cgblorb
""".split())
REQUIRED = {LIB, RECEIPT, RECIPE, *SOURCE_FILES}
OPTIONAL = {"README.txt", "sbom.spdx.json"}
README = "b3e74337117bc85e01c0e24c1b494e2e3e8b35373ec6c44b6a1e03955a01d302"
MAX_FILE = 8 * 1024**2
MAX_TAR = 16 * 1024**2

spec = importlib.util.spec_from_file_location(
    "cheapglk_archive_screen", Path(__file__).with_name("check-monterey-archive.py"))
ar = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ar)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_dict(raw):
    def unique(pairs):
        out = {}
        for k, v in pairs:
            require(k not in out, "duplicate metadata field")
            out[k] = v
        return out
    obj = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(obj, dict), "unexpected metadata type")
    return obj


def read_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        a = os.fstat(handle.fileno())
        require(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 < a.st_size <= MAX_FILE,
                "not a bounded, nonlinked regular file")
        raw = handle.read(MAX_FILE+1)
        b = os.fstat(handle.fileno())
        require(len(raw) == a.st_size and (a.st_ino, a.st_dev, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
                (b.st_ino, b.st_dev, b.st_size, b.st_mtime_ns, b.st_ctime_ns), "file changed while read")
    return raw, a.st_mode


def object_fingerprint(data, expected=OBJECTS):
    require(0 < len(data) <= MAX_FILE and data.startswith(ar.AR), "not an ordinary static ar")
    rows = []
    for index, (name, content) in enumerate(ar.members(data)):
        require(index < len(expected) and name == expected[index], "unexpected order or archive member")
        report = ar.object_screen(content)
        # Existing scanner proves macOS ordinary ARM64 MH_OBJECT and deployment <=12.0;
        # missing target or symbol table is intentionally not credited in this specific lane.
        require(report["declared_target"] == ar.MIN_12 and not report["unverified_reasons"],
                "object must carry exact macOS 12.0 declaration and symbol table")
        rows.append({"name": name, "sha256": sha(content), "declared_minos": "12.0",
                     "mandatory_undefined": report["mandatory_undefined"], "weak_undefined": report["weak_undefined"]})
    require(len(rows) == len(expected), "missing archive members")
    return {"sha256":sha(data), "architecture":"ordinary-arm64", "members":rows,
            "undefined_provider_status":"unresolved-in-archive; inspect actual final link"}


def lexical_kind(path, data, mode):
    require(mode & 0o7111 == 0 and 0 < len(data) <= MAX_FILE, "unexpected executable, privileged, or oversized file")
    if path == LIB:
        require(data.startswith(ar.AR), "not a static archive")
        return
    require(not data.startswith((b"#!", b"!<arch>\n", b"!<thin>\n", b"MZ", b"\x7fELF")) and
            all(x >= 32 and x != 127 or x in (9,10,13) for x in data), "unexpected non-text payload")
    data.decode("utf-8")
    if path.endswith(".json"):
        json_dict(data)
    if path in SOURCE_FILES or path == "README.txt":
        require(sha(data) == SOURCE_FILES.get(path, README), "source or license byte identity mismatch")


def inspect_bottle(data, digest):
    require(0 < len(data) <= MAX_FILE and sha(data) == digest, "candidate bottle digest mismatch")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
        tar_bytes = g.read(MAX_TAR+1)
    require(len(tar_bytes) <= MAX_TAR and len(tar_bytes) % 512 == 0, "tar budget/alignment problem")
    paths = {ROOT+"/"+p for p in REQUIRED | OPTIONAL}
    folders = {p.as_posix() for name in paths for p in PurePosixPath(name).parents if p.as_posix() != "."}
    seen = set()
    files = {}
    archive_report = None
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as bottle:
        for member in bottle:
            name = member.name
            require(name not in seen and len(seen) < 32 and not member.pax_headers and
                    member.offset_data == member.offset+512 and not member.sparse, "unsupported or duplicate tar member")
            seen.add(name)
            if member.isdir():
                require(name in folders and member.size == 0 and member.mode & 0o7000 == 0, "unexpected directory")
                continue
            require(name in paths and member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                    not member.linkname and 0 < member.size <= MAX_FILE, "unexpected or linked archive payload")
            with bottle.extractfile(member) as f:
                raw = f.read(MAX_FILE+1)  # Bytes only, never extract a path.
            require(len(raw) == member.size, "incomplete tar member")
            rel = name[len(ROOT)+1:]
            lexical_kind(rel, raw, member.mode)
            files[rel] = sha(raw)
            if rel == LIB:
                archive_report = object_fingerprint(raw)
        tail = tar_bytes[bottle.offset:]
        require(len(tail) >= 1024 and not any(tail), "noncanonical trailing tar data")
    require(REQUIRED <= files.keys() and archive_report is not None, "missing required bottle payload")
    return files, archive_report


def inspect_pour(root, files, archive_report):
    require(root == root.resolve(strict=True) and root.is_dir() and root.name == "1.0.7" and
            root.parent.name == "cheapglk", "not canonical expected keg")
    folders = {p.as_posix() for name in files for p in PurePosixPath(name).parents if p.as_posix() != "."}
    seen = set()
    receipt_sha = None
    for directory, subdirs, names in os.walk(root, followlinks=False):
        for name in subdirs:
            p = Path(directory)/name
            require(p.relative_to(root).as_posix() in folders and stat.S_ISDIR(p.lstat().st_mode),
                    "unexpected or linked poured directory")
        for name in names:
            p = Path(directory)/name
            rel = p.relative_to(root).as_posix()
            require(rel in files, "unexpected poured payload")
            data, mode = read_file(p)
            lexical_kind(rel, data, mode)
            seen.add(rel)
            if rel == RECEIPT:
                receipt = json_dict(data)
                require(receipt.get("poured_from_bottle") is True and
                        receipt.get("built_as_bottle") is True and receipt.get("runtime_dependencies") == [] and
                        receipt.get("source", {}).get("versions", {}).get("stable") == "1.0.7",
                        "poured receipt not established for exact version and empty runtime closure")
                receipt_sha = sha(data)
                continue
            require(sha(data) == files[rel], "poured payload bytes differ from bottle")
            if rel == LIB:
                require(object_fingerprint(data) == archive_report, "poured archive fingerprint mismatch")
    require(seen == set(files) and receipt_sha, "poured payload is incomplete")
    return receipt_sha


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source-tar", type=Path, required=True)
    p.add_argument("--core-recipe", type=Path, required=True)
    p.add_argument("--bottle", type=Path, required=True)
    p.add_argument("--bottle-sha256", required=True)
    p.add_argument("--poured-keg", type=Path)
    a = p.parse_args()
    stage = "source-license-or-recipe-prerequisites-unverified"
    try:
        require(sha(read_file(a.source_tar)[0]) == SOURCE and
                sha(read_file(a.core_recipe)[0]) == CORE_RECIPE, "source or recipe pin mismatch")
        stage = "candidate-static-archive-or-bottle-layout-unverified"
        f, arc = inspect_bottle(read_file(a.bottle)[0], a.bottle_sha256)
        stage = "poured-static-payload-unverified"
        r = inspect_pour(a.poured_keg, f, arc) if a.poured_keg else None
    except (OSError, ValueError, EOFError, TypeError, AttributeError, tarfile.TarError):
        print(json.dumps({"status": stage}))
        return 2
    print(json.dumps({"status":"exact-static-shape-screened", "full_monterey_abi_verified":False,
                      "monterey_runtime_verified":False, "source_sha256":SOURCE, "core_recipe_sha256":CORE_RECIPE,
                      "bottle_sha256":a.bottle_sha256, "archive":arc, "payload_sha256":f, "poured_receipt_sha256":r},
                     sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
