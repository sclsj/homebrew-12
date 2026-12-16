#!/usr/bin/env python3
"""Read, hash, and compare all locked gem lib files to the managed vendor install."""
import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile

DIGEST="19e0a2c3425dfbf2d4fc1189747bdb2f849b6c5e74180401b15734bc97b5d142"
VENDOR=Path("/opt/homebrew/Library/Homebrew/vendor/bundle/ruby")
PACKAGE="rexml-3.4.4"
DOCUMENT="lib/rexml/document.rb"


def need(ok):
    if not ok:
        raise ValueError("unreviewed-managed-rexml-input")


def bounded_read(path,cap):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=cap)
        data=f.read(a.st_size+1)
        b=os.fstat(f.fileno())
        need(len(data)==a.st_size and (a.st_size,a.st_mtime_ns,a.st_ctime_ns)==(b.st_size,b.st_mtime_ns,b.st_ctime_ns))
        return data


def safe_path(name):
    p=PurePosixPath(name)
    need(str(p)==name and not p.is_absolute() and
         all(re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}",x) and x not in {".",".."} for x in p.parts))
    return p


def package_lib(raw, expected=DIGEST):
    need(hashlib.sha256(raw).hexdigest()==expected)
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as envelope:
        p=envelope.getmember("data.tar.gz")
        need(p.isfile() and not p.issparse() and 0<p.size<=1_048_576)
        with envelope.extractfile(p) as f:
            inner=f.read(p.size+1)
        need(len(inner)==p.size)
    with gzip.GzipFile(fileobj=io.BytesIO(inner)) as f:
        tar=f.read(8_388_609)
    need(0<len(tar)<=8_388_608)
    source={}
    rows=set()
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as contents:
        for row in contents:
            p=safe_path(row.name)
            need(len(rows)<500 and row.name not in rows and not row.issparse() and not row.linkname and
                 (row.isfile() or row.isdir()) and 0<=row.size<=2_097_152)
            rows.add(row.name)
            if row.isfile() and p.parts[:1]==("lib",):
                with contents.extractfile(row) as f:
                    data=f.read(row.size+1)
                need(len(data)==row.size)
                source[row.name]=hashlib.sha256(data).hexdigest()
    need(DOCUMENT in source and len(source)>1)
    return source


def compare_vendor(root, expected):
    need(root.is_absolute() and root.resolve(strict=True)==root)
    library=root/"lib"
    need(library.is_dir() and not library.is_symlink())
    actual={}
    for path in sorted(library.rglob("*")):
        need(not path.is_symlink() and len(actual)<500)
        if path.is_dir():
            continue
        rel=path.relative_to(root).as_posix()
        safe_path(rel)
        actual[rel]=hashlib.sha256(bounded_read(path,2_097_152)).hexdigest()
    need(actual==expected)
    return actual[DOCUMENT]


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument("--ruby-abi",required=True)
    arg=a.parse_args()
    try:
        need(bool(re.fullmatch(r"4\.[0-9]+\.[0-9]+",arg.ruby_abi)))
        vendor=VENDOR/arg.ruby_abi
        archive=vendor/"cache"/(PACKAGE+".gem")
        need(archive.resolve(strict=True)==archive)
        data=bounded_read(archive,1_048_576)
        print(compare_vendor(vendor/"gems"/PACKAGE,package_lib(data)))
    except (ValueError,OSError,KeyError,tarfile.TarError,EOFError):
        a.exit(1,"REXML prereq refused: managed locked gem bytes or library inventory were not proven\n")


if __name__=="__main__":
    main()
