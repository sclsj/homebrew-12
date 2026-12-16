#!/usr/bin/env python3
"""Verify one entr source payload; only seed a disposable empty Brew source cache."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE_SHA = "5225302db41b665e4533f833b7a675e702c8abe00c5a6744d4695f0c2df2a8ea"
NAME = "entr-5.9.tar.gz"
URL = "https://eradman.com/entrproject/code/" + NAME
SOURCE_SHA = "0ef2ce7db728167844a91904944cd07c7ccc6fd3041b849cad861224d106a845"
SOURCE_SIZE = 22991
LICENSE = "ISC"
NOTICE = "entr-5.9/LICENSE"
NOTICE_SHA = "0c404a92df2531d97fed6d8be68cb44d99cf71d2a2d54910d92bf9fb9da3d8f0"
NOTICE_SIZE = 834
MAX_TAR = 512000
URL_KEY = hashlib.sha256(URL.encode("ascii")).hexdigest()
CACHE_NAME = URL_KEY + "--" + NAME


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= limit,
             "unbounded-or-nonregular-input")
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        need(len(data) == before.st_size and (before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
             (after.st_size,after.st_mtime_ns,after.st_ctime_ns), "input-changed")
    return data


def check_recipe(raw):
    need(sha(raw) == RECIPE_SHA, "recipe-pin-mismatch")
    text = raw.decode("utf-8", errors="strict")
    head = text.split("\n  livecheck do\n", 1)[0]
    need(head.startswith("class Entr < Formula\n"), "recipe-scope-mismatch")
    for key,value in (("url", URL), ("sha256", SOURCE_SHA), ("license", LICENSE)):
        need(re.findall(r'(?m)^  '+key+r' "([^"\r\n]+)"$', head) == [value],
             "wrong-pinned-recipe-field")


def checked_notice(raw):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        plain = stream.read(MAX_TAR+1)
    need(len(plain) <= MAX_TAR, "unexpected-inflated-source-size")
    seen, notice = set(), None
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:") as archive:
        for member in archive:
            name = member.name
            need(name not in seen and (name == "entr-5.9" or name.startswith("entr-5.9/"))
                 and re.fullmatch(r"[A-Za-z0-9._+@/-]+", name)
                 and all(p not in ("", ".", "..") for p in name.split("/")),
                 "unreviewed-source-tar-path")
            seen.add(name)
            need((member.isfile() or member.isdir()) and not member.linkname and not member.issparse(),
                 "unreviewed-source-tar-member")
            if name == NOTICE:
                need(member.isfile() and member.size == NOTICE_SIZE, "wrong-notice-member")
                notice = archive.extractfile(member).read()
        need(len(plain)-archive.offset >= 1024 and not any(plain[archive.offset:]), "unexpected-tar-ending")
    need(notice is not None and sha(notice) == NOTICE_SHA, "wrong-exact-source-notice")


def check_source(raw):
    need(len(raw) == SOURCE_SIZE and sha(raw) == SOURCE_SHA, "official-source-byte-mismatch")
    checked_notice(raw)


def one_payload(directory):
    need(not directory.is_symlink() and directory.is_dir() and {p.name for p in directory.iterdir()} == {NAME},
         "transport-must-contain-only-reviewed-source-basename")
    payload = regular(directory / NAME, SOURCE_SIZE)
    check_source(payload)
    return payload


def cache_location(cache):
    need(cache.is_absolute() and not cache.is_symlink() and cache.resolve() == cache and cache.is_dir(),
         "cache-must-be-an-existing-canonical-disposable-directory")
    return cache / "downloads" / CACHE_NAME


def seed(cache, raw):
    check_source(raw)
    target = cache_location(cache)
    need(not any(cache.iterdir()), "cache-not-empty")
    target.parent.mkdir(mode=0o700)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
    check_source(regular(target, SOURCE_SIZE))
    return target


def verify_verbose_location(fetch_log, target):
    """Prove one exact fulfilled Brew queue location; no generic path/marker matching."""
    # Pinned Homebrew prints ohai("Download locations", *fulfilled_locations).
    # Only the heading is styled by ohai (blue/bold/reset/default); Ruby puts
    # prints the fulfilled Pathname on its own line with no styling.
    heading_sgr = re.compile(rb"\x1b\[(?:(?:0|1|34|39)(?:;(?:0|1|34|39))*)?m")
    forbidden = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f-\x9f]")
    rows = re.split(rb"\r?\n", fetch_log)
    headings = []
    for i, line in enumerate(rows):
        clear = heading_sgr.sub(b"", line)
        if clear == b"==> Download locations" and not forbidden.search(clear):
            headings.append(i)
    need(bool(headings), "verbose-download-locations-heading-missing")
    need(len(headings) == 1, "verbose-download-locations-heading-ambiguous")
    section = rows[headings[0]+1:]
    while section and section[-1] == b"":
        section.pop()
    need(len(section) == 1, "verbose-download-locations-not-one-path")
    need(section[0] == os.fsencode(target), "verbose-fulfilled-cache-path-mismatch")


REPLAY_DIAGNOSTICS = {
    "cache-must-be-an-existing-canonical-disposable-directory",
    "brew-did-not-select-exact-url-keyed-source",
    "unexpected-download-cache-entries-directory",
    "unexpected-download-cache-entries-missing-source",
    "unexpected-download-cache-entries-extra",
    "post-fetch-cache-entry-unavailable",
    "post-fetch-transcript-unavailable",
    "official-source-byte-mismatch", "unexpected-inflated-source-size",
    "unreviewed-source-tar-path", "unreviewed-source-tar-member", "wrong-notice-member",
    "wrong-exact-source-notice", "unexpected-tar-ending", "unbounded-or-nonregular-input",
    "input-changed", "recipe-pin-mismatch", "recipe-scope-mismatch", "wrong-pinned-recipe-field",
    "verbose-download-locations-heading-missing", "verbose-download-locations-heading-ambiguous",
    "verbose-download-locations-not-one-path", "verbose-fulfilled-cache-path-mismatch",
    "local-input-cache-or-tar-unavailable",
}


def replay_annotation(code):
    if code not in REPLAY_DIAGNOSTICS:
        code = "local-input-cache-or-tar-unavailable"
    print("::error title=entr source cache diagnostic::" + code, file=sys.stderr)


def verify_replay(cache, brew_path, fetch_log):
    target = cache_location(cache)
    need(brew_path == str(target), "brew-did-not-select-exact-url-keyed-source")
    need(target.parent.is_dir() and not target.parent.is_symlink(),
         "unexpected-download-cache-entries-directory")
    present = {p.name for p in target.parent.iterdir()}
    need(CACHE_NAME in present, "unexpected-download-cache-entries-missing-source")
    need(present == {CACHE_NAME}, "unexpected-download-cache-entries-extra")
    try:
        raw = regular(target, SOURCE_SIZE)
    except OSError:
        raise ValueError("post-fetch-cache-entry-unavailable") from None
    check_source(raw)
    verify_verbose_location(fetch_log, target)
    return {"status":"entr-source-prefetch-offline-cache-replayed", "scope":"source-only",
            "recipe_sha256": RECIPE_SHA, "brew_revision": BREW, "core_revision": CORE,
            "source_https_url": URL, "source_sha256": SOURCE_SHA, "source_size": SOURCE_SIZE,
            "url_cache_key": URL_KEY, "cache_basename": CACHE_NAME,
            "fulfilled_source_cache_path_verified": True,
            "notice": {"path": NOTICE, "license": LICENSE, "sha256": NOTICE_SHA, "size": NOTICE_SIZE},
            "archive_or_release_admitted": False, "package_built_or_tested": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    for name in ("verify-source", "seed", "verify-replay"):
        s = sub.add_parser(name)
        s.add_argument("--recipe", type=Path, required=True)
        if name != "verify-replay":
            s.add_argument("--artifact-dir", type=Path, required=True)
        if name != "verify-source":
            s.add_argument("--cache", type=Path, required=True)
        if name == "verify-replay":
            s.add_argument("--brew-path", required=True)
            s.add_argument("--fetch-log", type=Path, required=True)
    a = p.parse_args()
    try:
        check_recipe(regular(a.recipe, 8192))
        if a.action == "verify-source":
            one_payload(a.artifact_dir)
            print("entr-official-source-and-isc-notice-verified")
        elif a.action == "seed":
            print(seed(a.cache, one_payload(a.artifact_dir)))
        else:
            try:
                fetch_log = regular(a.fetch_log, 100000)
            except (OSError, ValueError):
                raise ValueError("post-fetch-transcript-unavailable") from None
            print(json.dumps(verify_replay(a.cache, a.brew_path, fetch_log), sort_keys=True))
    except ValueError as e:
        if a.action == "verify-replay":
            replay_annotation(str(e))
            p.exit(1)
        p.exit(1, f"entr prefetch refused: {e}\n")
    except (OSError, EOFError, tarfile.TarError):
        if a.action == "verify-replay":
            replay_annotation("local-input-cache-or-tar-unavailable")
            p.exit(1)
        p.exit(1, "entr prefetch refused: local input, cache, or tar format unavailable\n")


if __name__ == "__main__":
    main()
