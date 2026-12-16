#!/usr/bin/env python3
"""Failure-only enum classifier; not a producer, selector or admission gate."""
import hashlib
import os
from pathlib import Path
import stat
import sys
import types

CODE=Path(__file__).with_name("check-mpg123-fixed-inventory.py")
CODE_SHA="1083b90620ee8956992529e5fe8b9e822480086b99cdf44c904051310a298045"
FALLBACK="bottle-diagnostic-refused"
class Classified(Exception):
    pass

def checked():
    with os.fdopen(os.open(CODE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        data=f.read(65536)
        b=os.fstat(f.fileno())
    def ident(x):
        return x.st_dev,x.st_ino,x.st_mtime_ns,x.st_ctime_ns,x.st_size
    if not stat.S_ISREG(a.st_mode) or ident(a)!=ident(b) or hashlib.sha256(data).hexdigest()!=CODE_SHA:
        raise Classified(FALLBACK)
    mod=types.ModuleType("pinned_inventory")
    mod.__file__=str(CODE)
    exec(compile(data,str(CODE),"exec"),mod.__dict__)
    return mod

def original_metadata(m,data,blobsha):
    try:
        m.metadata(data,blobsha)
        return
    except Exception:
        pass
    try:
        d=m.obj(data)
        if set(d) not in ({m.FORMULA},{f"homebrew/core/{m.FORMULA}"}):
            raise Classified("bottle-metadata-formula-refused")
        item,=d.values()
        b=item["bottle"]; f=item["formula"]
        if f["name"]!=m.FORMULA or f["pkg_version"]!=m.VER:
            raise Classified("bottle-metadata-formula-refused")
        if set(b["tags"])!={m.TARGET} or b.get("rebuild",0)!=0:
            raise Classified("bottle-metadata-target-refused")
        tag=b["tags"][m.TARGET]
        if tag["sha256"]!=blobsha:
            raise Classified("bottle-archive-digest-refused")
        if tag["local_filename"]!=m.STEM+".tar.gz" or tag["filename"] not in (
            m.STEM+".tar.gz",f"{m.FORMULA}-{m.VER}.{m.TARGET}.bottle.tar.gz"):
            raise Classified("bottle-metadata-filenames-refused")
        if (any(x["prefix"]!=m.PREFIX for x in (b,tag) if "prefix" in x)
                or {x["cellar"] for x in (b,tag) if "cellar" in x}!={m.CELLAR}):
            raise Classified("bottle-fixed-location-refused")
    except Classified:
        raise
    except Exception:
        pass
    raise Classified("bottle-metadata-parse-refused")

def classified_inventory(m,raw):
    def wrap(fn,label):
        def inner(*a,**kw):
            try:
                return fn(*a,**kw)
            except Classified:
                raise
            except Exception:
                raise Classified(label) from None
        return inner
    m.normalized=wrap(m.normalized,"bottle-member-path-refused")
    m.link=wrap(m.link,"bottle-member-link-refused")
    m.links_closed=wrap(m.links_closed,"bottle-member-link-refused")
    m.static_objects=wrap(m.static_objects,"bottle-static-inventory-refused")
    payload=m.payload_row
    def row(name,data):
        label=("bottle-static-inventory-refused" if name.endswith(".a") else
               "bottle-module-inventory-refused" if name.endswith(".so") else "bottle-mach-inventory-refused")
        return wrap(payload,label)(name,data)
    m.payload_row=row
    try:
        m.btl(raw)
    except Classified:
        raise
    except Exception:
        raise Classified("bottle-container-or-required-inventory-refused") from None

def diagnose(m,archive,meta):
    try:
        raw=m.read(archive,m.ARCHIVE_MAX)
    except Exception:
        return "bottle-archive-read-refused"
    try:
        metadata=m.read(meta)
    except Exception:
        return "bottle-metadata-read-refused"
    try:
        original_metadata(m,metadata,m.sha(raw))
        classified_inventory(m,raw)
    except Classified as why:
        return str(why)
    return "bottle-original-refusal-not-reproduced"

def main():
    try:
        archive,meta=map(Path,sys.argv[1:])
        print(diagnose(checked(),archive,meta))
    except Exception:
        print(FALLBACK)

if __name__=="__main__": main()
