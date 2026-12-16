#!/usr/bin/env python3
"""Exact clitest 0.5.0 official all-bottle text proof, separate from Mach-O ABI."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

PREFIX = "clitest/0.5.0"
OFFICIAL_BOTTLE = "f1cbfc94748a8712ab8a8845fd800d0009519c4d5ffbbcf03efce267406b91e5"
SOURCE_SCRIPT = "ea4dd9b97c83676c404a3a88262fd7804e9f87d99f05c877395f6edd48393031"
SOURCE_LICENSE = "c4b16abb8e82b4c10ef13c73491d3a6d01d41366cd6e8975d54f0c6d66e01198"
SCRIPT = "bin/clitest"
REQUIRED = {SCRIPT, "LICENSE.txt", ".brew/clitest.rb", "INSTALL_RECEIPT.json"}
OPTIONAL = {"README.md", "CHANGELOG.md", "sbom.spdx.json"}
LIMIT = 2 * 1024**2
TAR_LIMIT = 8 * 1024**2


def demand(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def hex_pin(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def unique(pairs):
    out = {}
    for key, value in pairs:
        demand(key not in out, "duplicate-json-key")
        out[key] = value
    return out


def read_regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fp:
        a = os.fstat(fp.fileno())
        demand(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 < a.st_size <= limit,
               "nonregular-linked-empty-or-oversized-file")
        data = fp.read(limit+1)
        b = os.fstat(fp.fileno())
        demand((a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
               (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns) and len(data) == a.st_size,
               "input-changed-during-read")
        return data, a.st_mode


def validate_lock(lock, bottle_pin, script_pin, license_pin):
    demand(isinstance(lock, dict) and set(lock) == {"schema", "formula", "version", "bottle_sha256", "files"} and
           type(lock["schema"]) is int and lock["schema"] == 1 and
           lock["formula"] == "clitest" and lock["version"] == "0.5.0" and
           lock["bottle_sha256"] == bottle_pin, "wrong-formula-or-bottle-pin")
    files = lock["files"]
    demand(isinstance(files, dict) and REQUIRED <= files.keys() <= REQUIRED | OPTIONAL and
           all(hex_pin(x) for x in files.values()), "unrecognized-or-incomplete-manifest")
    demand(files[SCRIPT] == script_pin and files["LICENSE.txt"] == license_pin, "source-or-license-pin-mismatch")
    return files


def verify_file(path, raw, mode, files, *, poured_receipt=False):
    demand(0 < len(raw) <= LIMIT and mode & 0o7000 == 0, "unexpected-file-mode-or-size")
    demand((mode & 0o111 == 0o111 if path == SCRIPT else mode & 0o111 == 0), "unexpected-executable-mode")
    demand(not raw.startswith((b"!<arch>\n", b"!<thin>\n", b"\x7fELF", b"MZ")) and
           not any(b < 32 and b not in (9,10) or b == 127 for b in raw), "nontext-or-control-byte")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as e:
        raise ValueError("non-utf8-payload") from e
    if path == SCRIPT:
        demand(raw.startswith(b"#!/bin/sh\n"), "wrong-shebang")
    else:
        demand(not raw.startswith(b"#!"), "unexpected-second-script")
    if path.endswith(".json"):
        data = json.loads(text, object_pairs_hook=unique)
        demand(isinstance(data, dict), "invalid-static-json")
    if poured_receipt:
        # Brew rewrites time, arch, and source path on pour; never compare or publish those
        # as immutable package bytes. Keep the official archive's exact receipt hash pinned.
        demand(path == "INSTALL_RECEIPT.json" and data.get("poured_from_bottle") is True and
               data.get("built_as_bottle") is True and data.get("runtime_dependencies") == [] and
               isinstance(data.get("source"), dict) and isinstance(data["source"].get("versions"), dict) and
               data["source"]["versions"].get("stable") == "0.5.0", "unproven-poured-receipt")
    else:
        demand(sha(raw) == files[path], "pinned-file-bytes-differ")


def audit_archive(compressed, lock, *, bottle_pin=OFFICIAL_BOTTLE,
                  script_pin=SOURCE_SCRIPT, license_pin=SOURCE_LICENSE):
    demand(0 < len(compressed) <= LIMIT and hex_pin(bottle_pin) and sha(compressed) == bottle_pin,
           "compressed-bottle-hash-mismatch")
    files = validate_lock(lock, bottle_pin, script_pin, license_pin)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as gz:
        raw = gz.read(TAR_LIMIT+1)
    demand(len(raw) <= TAR_LIMIT and len(raw) % 512 == 0, "tar-byte-budget-or-alignment")
    members, witnessed = set(), set()
    expected_files = {PREFIX+"/"+p for p in files}
    expected_dirs = {parent.as_posix() for path in expected_files
                     for parent in PurePosixPath(path).parents if parent.as_posix() != "."}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = member.name
            demand(name not in members and len(members) < 32 and not member.pax_headers and
                   member.offset_data == member.offset + 512 and not member.sparse,
                   "duplicate-or-extended-tar-member")
            members.add(name)
            if member.isdir():
                demand(name in expected_dirs and member.size == 0 and member.mode & 0o7000 == 0,
                       "unexpected-archive-directory")
                continue
            demand(member.type in (tarfile.REGTYPE, tarfile.AREGTYPE) and
                   name in expected_files and 0 < member.size <= LIMIT and not member.linkname,
                   "nonregular-link-or-unexpected-tar-member")
            with archive.extractfile(member) as fp:  # Read bytes only; never extract a pathname.
                b = fp.read(LIMIT+1)
            demand(len(b) == member.size, "truncated-archive-member")
            relative = name[len(PREFIX)+1:]
            verify_file(relative, b, member.mode, files)
            witnessed.add(relative)
        demand(witnessed == set(files), "archive-manifest-member-missing")
        tail = raw[archive.offset:]
        demand(len(tail) >= 1024 and not any(tail), "noncanonical-or-nonzero-trailing-tar")
    return files


def audit_poured_keg(root, files):
    root = Path(root)
    demand(root.name == "0.5.0" and root.parent.name == "clitest" and
           root == root.resolve(strict=True) and root.is_dir(), "unexpected-poured-keg-location")
    # This directory must be a fresh, unshared, independently restricted CI prefix.
    expected_dirs = {parent.as_posix() for path in files for parent in PurePosixPath(path).parents
                     if parent.as_posix() != "."}
    seen = set()
    for dirpath, subdirs, filenames in os.walk(root, followlinks=False):
        for name in subdirs:
            d = Path(dirpath)/name
            demand(d.relative_to(root).as_posix() in expected_dirs and
                   stat.S_ISDIR(d.lstat().st_mode), "unexpected-or-linked-poured-directory")
        for name in filenames:
            f = Path(dirpath)/name
            relative = f.relative_to(root).as_posix()
            demand(relative in files, "unexpected-poured-member")
            raw, mode = read_regular(f, LIMIT)
            verify_file(relative, raw, mode, files, poured_receipt=(relative == "INSTALL_RECEIPT.json"))
            seen.add(relative)
    demand(seen == set(files), "poured-manifest-member-missing")


class QuietParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "clitest-hosted-proof-invalid-arguments\n")


def main():
    p = QuietParser(description=__doc__)
    p.add_argument("--archive", required=True, type=Path)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--poured-keg", type=Path)
    args = p.parse_args()
    try:
        m, _ = read_regular(args.manifest, 32768)
        demand(hex_pin(args.manifest_sha256) and sha(m) == args.manifest_sha256, "manifest-pin-mismatch")
        lock = json.loads(m, object_pairs_hook=unique)
        raw, _ = read_regular(args.archive, LIMIT)
        files = audit_archive(raw, lock)
        if args.poured_keg:
            audit_poured_keg(args.poured_keg, files)
    except (OSError, ValueError, TypeError, EOFError, tarfile.TarError):
        print("clitest-text-shape-unverified")
        return 2
    print("clitest-poured-text-shape-verified" if args.poured_keg else "clitest-archive-text-shape-verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
