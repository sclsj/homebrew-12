#!/usr/bin/env python3
"""Verify official Lout 3.43.5 source/notice only; no build, bottle intake, or release."""
import argparse
import gzip
import hashlib
import io
import json
import os
import stat
import subprocess
import tarfile
from pathlib import Path, PurePosixPath

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
RECIPE = "Formula/l/lout.rb"
RECIPE_SHA = "465b3fcd1356ba5de22014b3141049f50590cfa7e7600064b0a92a715f41d9af"
URL = "https://github.com/william8000/lout/archive/refs/tags/3.43.5.tar.gz"
SOURCE_SHA = "4fad5c0a23d42e05e127fa236b1bd60693829d61d98dcf2bec5d80b1a212bdaf"
SOURCE_SIZE = 1679118
TREE = "lout-3.43.5"
NOTICE = TREE + "/COPYING"
NOTICE_SHA = "8ceb4b9ee5adedde47b31e975c1d90c73ad27b6b165a1dcd80c7c545eb65b903"
NOTICE_SIZE = 35147
RAW_TAR_LIMIT = 10 * 1024**2
MEMBER_LIMIT = 1000


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(buf):
    return hashlib.sha256(buf).hexdigest()


def source_archive(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        base = os.fstat(f.fileno())
        require(stat.S_ISREG(base.st_mode) and base.st_size == SOURCE_SIZE,"source-not-exact-regular-archive")
        data=f.read(SOURCE_SIZE+1)
        current=os.fstat(f.fileno())
        require((base.st_size,base.st_mtime_ns,base.st_ctime_ns)==
                (current.st_size,current.st_mtime_ns,current.st_ctime_ns) and
                len(data)==SOURCE_SIZE and sha(data)==SOURCE_SHA,"source-archive-digest-or-identity-drift")
        return data


def notice_in(source):
    with gzip.GzipFile(fileobj=io.BytesIO(source),mode="rb") as f:
        data=f.read(RAW_TAR_LIMIT+1)
    require(len(data)<=RAW_TAR_LIMIT,"source-inflation-over-reviewed-budget")
    seen=set()
    notice=None
    with tarfile.open(fileobj=io.BytesIO(data),mode="r:") as t:
        for entry in t:
            n=entry.name
            path=PurePosixPath(n)
            require(len(seen)<MEMBER_LIMIT and n not in seen and n==str(path) and
                    not path.is_absolute() and path.parts[:1]==(TREE,) and ".." not in path.parts and
                    "\\" not in n and all(31<ord(x)<127 for x in n),
                    "unexpected-source-member-or-count")
            seen.add(n)
            require((entry.isdir() or entry.isfile()) and not entry.issparse(),
                    "unexpected-source-member-type")
            if n!=NOTICE:
                continue
            require(entry.isfile() and entry.size==NOTICE_SIZE,
                    "wrong-original-copying-member")
            with t.extractfile(entry) as contents:
                notice=contents.read(NOTICE_SIZE+1)
    require(notice is not None and len(notice)==NOTICE_SIZE and sha(notice)==NOTICE_SHA,
            "copying-notice-digest-mismatch")
    return notice


def git_recipe(core):
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects","-C",str(core),*args],
                                       stderr=subprocess.DEVNULL)
    entry=git("ls-tree",CORE,"--",RECIPE).decode().strip().split()
    require(len(entry)==4 and entry[:2]==["100644","blob"] and entry[-1]==RECIPE,
            "not-exact-regular-core-recipe")
    recipe=git("show",CORE+":"+RECIPE)
    require(sha(recipe)==RECIPE_SHA and f'  url "{URL}"\n'.encode() in recipe and
            f'  sha256 "{SOURCE_SHA}"\n'.encode() in recipe and b'  license "GPL-3.0-or-later"\n' in recipe,
            "core-recipe-or-source-pin-drift")
    return recipe


def verify(source, core):
    git_recipe(core)
    notice_in(source_archive(source))
    return {"status":"lout-exact-source-and-copying-verified-only","formula":"lout","version":"3.43.5",
            "source_sha256":SOURCE_SHA,"source_bytes":SOURCE_SIZE,"recipe_sha256":RECIPE_SHA,"core_revision":CORE,
            "copying_sha256":NOTICE_SHA,"copying_bytes":NOTICE_SIZE,"license":"GPL-3.0-or-later",
            "bottle_admitted":False,"publication_admitted":False,"monterey_abi_verified":False,
            "native_runtime_verified":False}


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source",type=Path,required=True)
    ap.add_argument("--core",type=Path,required=True)
    a=ap.parse_args()
    try:
        print(json.dumps(verify(a.source,a.core),sort_keys=True))
    except (OSError, EOFError, TypeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as e:
        ap.exit(1,"Lout exact source/COPYING proof refused: "+str(e)+"\n")
