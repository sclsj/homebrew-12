#!/usr/bin/env python3
"""Read-only, offline verification of exactly GNU Readline 8.3 + Homebrew patches 001–006."""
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

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
RECIPE = "Formula/r/readline.rb"
RECIPE_SHA256 = "acc766d0e99685a772b79a4400bf7d0021fb019720080635c111d57b4cbef47b"
VERSION, BASE, PACKAGE = "8.3.6", "8.3", "readline-8.3"
TARBALL = PACKAGE + ".tar.gz"
NOTICE = PACKAGE + "/COPYING"
NOTICE_SIZE = 35147
NOTICE_SHA256 = "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"
LICENSE = "GPL-3.0-or-later"
CHANGES = (
    ("input.c", "patchlevel"), ("display.c", "patchlevel"), ("input.c", "isearch.c", "patchlevel"),
    ("display.c", "patchlevel"), ("display.c", "patchlevel"), ("display.c", "patchlevel"),
)
COMPRESSED_MAX, DECOMPRESSED_MAX, PATCH_MAX = 4_000_000, 10_000_000, 16_384
FILE_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
PATCH_ENGINE = "pinned-context-8.3-only/p0/full-preimage"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_at(directory_fd, name, max_bytes):
    fd = os.open(name, FILE_FLAGS, dir_fd=directory_fd)
    try:
        a = os.fstat(fd)
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 < a.st_size <= max_bytes,
             f"not a bounded single-link regular file: {name}")
        with os.fdopen(os.dup(fd), "rb") as stream:
            data = stream.read(max_bytes + 1)
        b = os.fstat(fd)
        need(len(data) == a.st_size and (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) ==
             (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns),
             f"input changed during read: {name}")
        current = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        need((b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns) ==
             (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns, current.st_ctime_ns),
             f"input replaced during read: {name}")
        return data
    finally:
        os.close(fd)


def directory(path):
    return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)


def parse_recipe(raw):
    need(sha(raw) == RECIPE_SHA256, "not the immutable reviewed GNU Readline recipe")
    text = raw.decode("utf-8", errors="strict")
    need(text.startswith("class Readline < Formula\n"), "wrong pinned formula class")
    if text.count("\n  patch_checksum_pairs = %w[\n") != 1:
        raise ValueError("expected one exact pinned patch-list declaration")
    header, declarations = text.split("\n  patch_checksum_pairs = %w[\n", 1)
    pairs, patch_code = declarations.split("\n  ]\n", 1)

    def single(label):
        values = re.findall(r'(?m)^  ' + re.escape(label) + r' "([^"\r\n]+)"$', header)
        need(len(values) == 1, f"wrong literal recipe field: {label}")
        return values[0]

    url, mirror, version, digest, license_id = (single(k) for k in ("url", "mirror", "version", "sha256", "license"))
    need(url == "https://ftpmirror.gnu.org/readline/" + TARBALL
         and mirror == "https://ftp.gnu.org/gnu/readline/" + TARBALL
         and version == VERSION and license_id == LICENSE and re.fullmatch("[0-9a-f]{64}", digest),
         "reviewed source archive or license declaration mismatch")
    template = re.match(
        r'\n  patch_checksum_pairs.each_slice\(2\) do \|p, checksum\|\n'
        r'    patch :p0 do\n'
        r'      url "(https://ftpmirror\.gnu\.org/readline/readline-8\.3-patches/readline83-#\{p\})"\n'
        r'      mirror "(https://ftp\.gnu\.org/gnu/readline/readline-8\.3-patches/readline83-#\{p\})"\n'
        r'      sha256 checksum\n'
        r'      type :cherry_pick\n'
        r'    end\n  end\n',
        patch_code,
    )
    need(template is not None, "missing the exact reviewed literal patch expansion template")
    rows = [{"name": TARBALL, "url": url, "official_mirror": mirror, "sha256": digest}]
    need(len(pairs.splitlines()) == len(CHANGES), "wrong patch count")
    for number,line in enumerate(pairs.splitlines(), 1):
        m = re.fullmatch(r"    (00[1-6]) ([0-9a-f]{64})", line)
        need(m is not None and m[1] == f"{number:03d}", "patch order, number, or checksum format mismatch")
        label, value = m.groups()
        rows.append({"name": "readline83-" + label, "url": template[1].replace("#{p}", label),
                     "official_mirror": template[2].replace("#{p}", label), "sha256": value})
    return rows


def checked_archive(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        tree_bytes = stream.read(DECOMPRESSED_MAX + 1)
    need(len(tree_bytes) <= DECOMPRESSED_MAX, "source archive inflation exceeds reviewed cap")
    seen, data = set(), {}
    with tarfile.open(fileobj=io.BytesIO(tree_bytes), mode="r:") as archive:
        for m in archive:
            n = m.name
            need(n not in seen and re.fullmatch(r"[A-Za-z0-9_.+@/-]+", n) is not None
                 and all(part not in ("", ".", "..") for part in n.split("/"))
                 and (n == PACKAGE or n.startswith(PACKAGE + "/")), "ambiguous or escaping source tar member")
            seen.add(n)
            if m.isdir():
                need(not m.linkname, "directory contains unexpected link metadata")
            else:
                need(m.isfile() and not m.issparse() and not m.linkname and 0 <= m.size <= DECOMPRESSED_MAX,
                     "unreviewed archive link, special member, or invalid size")
                contents = archive.extractfile(m).read()
                need(len(contents) == m.size, "truncated source member")
                data[n] = contents
        need(len(tree_bytes) - archive.offset >= 1024 and not any(tree_bytes[archive.offset:]),
             "missing tar end marker or unexpected trailing tar bytes")
    license_bytes = data.get(NOTICE)
    need(license_bytes and len(license_bytes) == NOTICE_SIZE and sha(license_bytes) == NOTICE_SHA256
         and b"GNU GENERAL PUBLIC LICENSE" in license_bytes and b"Version 3, 29 June 2007" in license_bytes,
         "missing or wrong exact GNU GPL COPYING member")
    return data


def apply_patch(tree, raw, patch_num):
    """Replay only the audited GNU context-diff grammar, in memory, never execute source."""
    name = f"readline83-{patch_num:03d}"
    need(re.findall(rb"(?m)^Readline-Release: ([^\n]+)$", raw) == [BASE.encode()]
         and re.findall(rb"(?m)^Patch-ID: ([^\n]+)$", raw) == [name.encode()], "wrong GNU patch report identity")
    src = raw.splitlines(keepends=True)
    old_file = re.compile(rb"\*\*\* \.\./readline-8\.[23](?:-patched)?/(input\.c|display\.c|isearch\.c|patchlevel)\t[^\n]+\n")
    new_file = re.compile(rb"--- (input\.c|display\.c|isearch\.c|patchlevel)\t[^\n]+\n")
    old_range = re.compile(rb"\*\*\* ([0-9]+),([0-9]+) \*\*\*\*\n")
    new_range = re.compile(rb"--- ([0-9]+),([0-9]+) ----\n")
    try:
        i = next(j for j, l in enumerate(src) if old_file.fullmatch(l))
    except StopIteration:
        raise ValueError("missing exact GNU context-diff header") from None
    reports = []
    while i < len(src):
        if src[i] in (b"\n", b"\r\n"):
            i += 1
            continue
        m = old_file.fullmatch(src[i])
        n = new_file.fullmatch(src[i + 1]) if i + 1 < len(src) else None
        need(m and n and m[1] == n[1], "unreviewed context-diff source/target path")
        target = n[1].decode("ascii")
        path = PACKAGE + "/" + target
        lines = tree[path].splitlines(keepends=True)
        before = sha(tree[path])
        i += 2
        hunks, prior_end, delta = [], 0, 0
        while i < len(src) and src[i] == b"***************\n":
            p = old_range.fullmatch(src[i + 1]) if i + 1 < len(src) else None
            need(p is not None, "wrong old context-diff range")
            old_start, old_end = map(int, p.groups())
            i += 2
            minus = []
            while i < len(src) and src[i][:2] in (b"  ", b"! ", b"- "):
                minus.append(src[i])
                i += 1
            q = new_range.fullmatch(src[i]) if i < len(src) else None
            need(q is not None, "wrong new context-diff range")
            new_start, new_end = map(int, q.groups())
            i += 1
            plus = []
            while i < len(src) and src[i][:2] in (b"  ", b"! ", b"+ "):
                plus.append(src[i])
                i += 1
            if not minus:
                minus = [line for line in plus if line.startswith(b"  ")]
            if not plus:
                plus = [line for line in minus if line.startswith(b"  ")]
            need([x for x in minus if x.startswith(b"  ")] == [x for x in plus if x.startswith(b"  ")],
                 "old and new unchanged context differs")
            old, new = [x[2:] for x in minus], [x[2:] for x in plus]
            need(0 < old_start <= old_end and 0 < new_start <= new_end
                 and len(old) == old_end - old_start + 1 and len(new) == new_end - new_start + 1
                 and old != new, "unexpected context hunk span")
            suggested = old_start - 1 + delta
            if suggested >= prior_end and lines[suggested:suggested+len(old)] == old:
                pos = suggested
            else:
                # GNU patch may use line offsets; never use fuzzy context, reversed
                # patches, basename fallback, or an ambiguous alternate occurrence.
                possible = [j for j in range(prior_end, len(lines)-len(old)+1)
                            if lines[j:j+len(old)] == old]
                need(len(possible) == 1, "missing or ambiguous full preimage at alternate hunk offset")
                pos, = possible
            lines[pos:pos+len(old)] = new
            prior_end = pos + len(new)
            delta += len(new)-len(old)
            hunks.append({"offset_from_declared_line": pos-suggested})
        need(bool(hunks), "patch target without any hunks")
        tree[path] = b"".join(lines)
        reports.append({"path": path, "before_sha256": before, "after_sha256": sha(tree[path]), "hunks": hunks})
    need(tuple(r["path"].removeprefix(PACKAGE+"/") for r in reports) == CHANGES[patch_num-1],
         "wrong changed source paths or patch target order")
    need(tree[PACKAGE+"/patchlevel"] == b"# Do not edit -- exists only for use by patch\n\n" + str(patch_num).encode() + b"\n",
         "patchlevel did not progress exactly one step")
    return {"patch": name, "targets": reports}


def verifies(recipe_raw, source):
    inputs = parse_recipe(recipe_raw)
    names = {r["name"] for r in inputs}
    need(set(source) == names, "source inputs must contain precisely the reviewed seven filenames")
    for row in inputs:
        name = row["name"]
        data = source[name]
        cap = COMPRESSED_MAX if name == TARBALL else PATCH_MAX
        need(0 < len(data) <= cap and sha(data) == row["sha256"], f"wrong official bytes: {name}")
        row["size"] = len(data)
    tree = checked_archive(source[TARBALL])
    license_before = tree[NOTICE]
    need(tree[PACKAGE+"/patchlevel"] == b"# Do not edit -- exists only for use by patch\n\n0\n",
         "not the expected unpatched GNU archive")
    files_before = set(tree)
    patches = [apply_patch(tree, source[entry["name"]], i) for i,entry in enumerate(inputs[1:], 1)]
    need(set(tree) == files_before and tree[NOTICE] == license_before, "patch replay changed file set or COPYING")
    return {
        "schema": 1, "kind": "gnu-readline-offline-corresponding-source-input-proof",
        "formula": "readline", "version": VERSION, "core_revision": CORE,
        "recipe_path": RECIPE, "recipe_sha256": RECIPE_SHA256, "license_spdx": LICENSE,
        "notice": {"archive_member": NOTICE, "size": NOTICE_SIZE, "sha256": NOTICE_SHA256},
        "raw_inputs_in_order": inputs, "patch_replay": {"engine": PATCH_ENGINE, "patchlevel": len(CHANGES), "steps": patches},
        "scope": "reviewed GNU source and patches only; no binary admission, release, or legal completeness determination",
    }


def verify_dir(recipe_file, source_dir):
    rd = directory(recipe_file.parent)
    try:
        recipe = read_at(rd, recipe_file.name, 16384)
    finally:
        os.close(rd)
    formulas = parse_recipe(recipe)
    names = {row["name"] for row in formulas}
    fd = directory(source_dir)
    try:
        need(set(os.listdir(fd)) == names, "source directory must contain exactly the seven reviewed filenames, no extras")
        contents = {name: read_at(fd, name, COMPRESSED_MAX if name == TARBALL else PATCH_MAX) for name in names}
        need(set(os.listdir(fd)) == names, "source directory changed during verification")
        return verifies(recipe, contents)
    finally:
        os.close(fd)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--recipe", required=True, type=Path)
    p.add_argument("--source-dir", required=True, type=Path)
    a = p.parse_args()
    try:
        print(json.dumps(verify_dir(a.recipe, a.source_dir), indent=2, sort_keys=True))
    except (OSError, ValueError, EOFError, KeyError, TypeError, tarfile.TarError) as exc:
        p.exit(1, f"Readline source proof refused: {exc}\n")


if __name__ == "__main__":
    main()
