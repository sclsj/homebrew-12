#!/usr/bin/env python3
"""Offline preflight; reads trusted metadata and one manifest-named bottle, no extraction."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import tarfile
import zipfile

RUN = 49921958727
HEAD = "ec944740b61151f3522df3e7533a37357913e2e2"
WF = ".github/workflows/monterey-closed-cohort.yml"
AID = 17056562628
ANAME = "monterey-closed-cohort-evidence"
ZIP_SIZE = 67174
ZIP_SHA = "d7301725fcab60866d2e1f26857f9eb2736bb8ca707a0ea608241cdec134787a"
REPO = 1496035881
BRANCH = "dot/monterey-cohort-roll"
BOTTLE = "release-layout/assets/roll-2.7.0.arm64_monterey.bottle.tar.gz"
PREFIX = "roll/2.7.0"
COMPLETION = PREFIX + "/share/bash-completion/completions/roll"
COMPLETION_SHA = "b66b057cce7014cea630339ddbbad42e37fb278cfa52122cce31988f8f8e2ffb"
MAX_TAR = 2 * 1024 * 1024
SAFE = re.compile(r"[A-Za-z0-9_.+@=-]+(?:/[A-Za-z0-9_.+@=-]+)*\Z", re.ASCII)


class Refused(Exception):
    pass


def need(ok, status):
    if not ok:
        raise Refused(status)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_bounded(path, cap):
    with path.open("rb") as fp:
        raw = fp.read(cap + 1)
    need(0 < len(raw) <= cap, "bounded-input-refused")
    return raw


def unique(rows):
    d = {}
    for k, v in rows:
        need(k not in d, "metadata-refused")
        d[k] = v
    return d


def check_binding(run, artifact, raw):
    need(run["id"] == RUN and run["head_sha"] == HEAD and run["head_branch"] == BRANCH
         and run["run_attempt"] == 1 and run["path"] == WF
         and run["repository"]["id"] == REPO and run["head_repository"]["id"] == REPO
         and (run["status"], run["conclusion"]) == ("completed", "success"), "producer-binding-refused")
    r = artifact["workflow_run"]
    need(artifact["id"] == AID and artifact["name"] == ANAME and artifact["expired"] is False
         and artifact["size_in_bytes"] == ZIP_SIZE and artifact["digest"] == "sha256:" + ZIP_SHA
         and r["id"] == RUN and r["head_sha"] == HEAD and r["head_branch"] == BRANCH
         and r["repository_id"] == REPO and r["head_repository_id"] == REPO, "artifact-binding-refused")
    need(len(raw) == ZIP_SIZE and digest(raw) == ZIP_SHA, "zip-identity-refused")


def canonical(p, isdir):
    n = p[:-1] if isdir and p.endswith("/") else p
    return (SAFE.fullmatch(n) is not None and len(n) <= 256
            and all(part not in (".", "..") for part in n.split("/")))


def inspect(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        need(0 < len(infos) <= 256, "zip-inventory-refused")
        seen = set()
        for i in infos:
            need(i.orig_filename == i.filename and canonical(i.filename, i.is_dir())
                 and i.filename.rstrip("/") not in seen, "zip-inventory-refused")
            seen.add(i.filename.rstrip("/"))
        matches = [m for m in infos if m.filename == BOTTLE]
        need(len(matches) == 1, "roll-bottle-missing")
        member = matches[0]
        # GitHub's ZIP may omit Unix mode; if supplied, accept only an ordinary file.
        mode = (member.external_attr >> 16) & 0xffff
        need(not member.is_dir() and stat.S_IFMT(mode) in (0, stat.S_IFREG)
             and 0 < member.file_size <= ZIP_SIZE, "roll-bottle-member-refused")
        with z.open(member) as bottle, gzip.GzipFile(fileobj=bottle) as expanded:
            stream = expanded.read(MAX_TAR + 1)
        need(0 < len(stream) <= MAX_TAR, "roll-tar-size-refused")

    with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as tar:
        members = {}
        for t in tar:
            n = t.name.rstrip("/") if t.isdir() else t.name
            need(canonical(t.name, t.isdir()) and n not in members
                 and (n == "roll" and t.isdir() or n == PREFIX and t.isdir() or n.startswith(PREFIX + "/"))
                 and t.type in (tarfile.DIRTYPE, tarfile.REGTYPE, tarfile.AREGTYPE)
                 and not t.linkname, "roll-tar-inventory-refused")
            members[n] = t
            need(len(members) <= 128, "roll-tar-inventory-refused")
        # A post-EOF concatenated payload is not part of the reviewed format.
        need(not any(stream[tar.offset:]), "roll-tar-inventory-refused")
        for name in members:
            for part in Path(name).parents:
                key = part.as_posix()
                need(key not in members or members[key].isdir(), "roll-tar-inventory-refused")
        locations = {p for p in members if "/bash-completion/" in p and members[p].isfile()}
        need(COMPLETION in locations, "roll-completion-missing")
        need(locations == {COMPLETION}, "roll-tar-inventory-refused")
        c = members[COMPLETION]
        need(c.isfile() and c.mode & 0o7111 == 0 and 0 < c.size <= 8192, "roll-completion-shape-refused")
        # Only this exact shell-completion DATA file is read beyond tar headers.
        with tar.extractfile(c) as fp:
            data = fp.read(c.size + 1)
        need(len(data) == c.size and digest(data) == COMPLETION_SHA, "roll-completion-bytes-refused")
    return "roll-stock-completion-packaged"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "artifact", "zip"):
        p.add_argument(name, type=Path)
    args = p.parse_args()
    try:
        run = json.loads(read_bounded(args.run, 65536), object_pairs_hook=unique)
        artifact = json.loads(read_bounded(args.artifact, 65536), object_pairs_hook=unique)
        raw = read_bounded(args.zip, ZIP_SIZE)
        check_binding(run, artifact, raw)
        print(inspect(raw))
    except Refused as exc:
        print(exc)
        return 2
    except (AttributeError, KeyError, OSError, RuntimeError, TypeError, ValueError, zipfile.BadZipFile,
            tarfile.TarError, EOFError):
        print("input-or-container-refused")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
