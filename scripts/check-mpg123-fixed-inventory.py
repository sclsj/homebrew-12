#!/usr/bin/env python3
"""Private structural inventory of one original, fixed mpg123 bottle."""
import argparse, hashlib, json, os, posixpath, re, stat, struct, sys, tarfile
from pathlib import Path, PurePosixPath
FORMULA="mpg123"
VER="1.34.1"
TARGET="arm64_monterey"
PREFIX="/opt/homebrew"
CELLAR=PREFIX+"/Cellar"
STEM=f"{FORMULA}--{VER}.{TARGET}.bottle"
SOURCE="e96ff1978a60511fa2e23c06bcd056d81f57e2a11de7d3dcbbaca71975fcb0ad"
SOURCE_URL="https://www.mpg123.de/download/mpg123-1.34.1.tar.bz2"
RECIPE="251d74b664e9ef7d1b758f1d6d5682faea0b896d1053f0703cdf7555d74bc8ca"
FIXTURE="ed6179bca746797a903a8ea92174a7babeffc9a0d257fe6b504573f82c8f4408"
NOTICES={"COPYING":"c22482728a634a8dfdb4ff72a96d4c1ed64cd8f3e79335c401751ac591609366",
         "doc/LICENSE":"cca79ea6fc0a7715e52450df2d86311f990e85067dd13f4d7f5a88d4fd23a07c"}
ARCHIVE_MAX=32*1024*1024
MEMBER_MAX=8*1024*1024
ROOT=f"{FORMULA}/{VER}"
MAGIC=0xfeedfacf
ARM64=0x0100000c

def require(x):
    if not x: raise ValueError("inventory-refused")

def sha(b):
    return hashlib.sha256(b).hexdigest()

def read(p,limit=MEMBER_MAX):
    require(not p.is_symlink() and p.is_file() and 0<p.stat().st_size<=limit)
    with p.open("rb") as f:
        a=os.fstat(f.fileno()); b=f.read(limit+1); z=os.fstat(f.fileno())
    identity=lambda s:(s.st_ino,s.st_dev,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    require(stat.S_ISREG(a.st_mode) and identity(a)==identity(z)==identity(p.lstat()) and len(b)==a.st_size)
    return b

def obj(b):
    def unique(pairs):
        d={}
        for k,v in pairs:
            require(k not in d); d[k]=v
        return d
    return json.loads(b,object_pairs_hook=unique)

def source(recipe,fixture,archive):
    require(sha(read(recipe))==RECIPE and sha(read(fixture))==FIXTURE)
    data=read(archive)
    require(len(data)==1141694 and sha(data)==SOURCE)
    with tarfile.open(fileobj=__import__("io").BytesIO(data),mode="r:bz2") as t:
        for n,d in NOTICES.items():
            matches=[m for m in t if m.name==f"{FORMULA}-{VER}/{n}"]
            require(len(matches)==1 and matches[0].isfile() and matches[0].size<128*1024)
            require(sha(t.extractfile(matches[0]).read())==d)

def source_replay(cache,target,log):
    expected=cache/"downloads"/(sha(SOURCE_URL.encode("ascii"))+"--mpg123-1.34.1.tar.bz2")
    require(cache.resolve(strict=True)==cache and target==expected and target.resolve(strict=True)==target)
    heading_sgr=re.compile(rb"\x1b\[(?:(?:0|1|34|39)(?:;(?:0|1|34|39))*)?m")
    lines=re.split(rb"\r?\n",read(log,256*1024))
    match=[i for i,line in enumerate(lines) if heading_sgr.sub(b"",line)==b"==> Download locations"]
    require(len(match)==1)
    tail=lines[match[0]+1:]
    while tail and not tail[-1]: tail.pop()
    require(tail==[os.fsencode(expected)])
    require(sha(read(expected))==SOURCE)

def normalized(name):
    p=PurePosixPath(name)
    require(0<len(name)<1024 and str(p)==name and not p.is_absolute() and
            ".." not in p.parts and all(32<=ord(k)<127 for k in name))
    return name

def link(name,target):
    require(bool(target) and not PurePosixPath(target).is_absolute() and
            len(target)<1024 and all(32<=ord(k)<127 for k in target))
    merged=posixpath.normpath(posixpath.join(posixpath.dirname(name),target))
    require(merged.startswith(ROOT+"/"))
    return target

def links_closed(syms,seen):
    for n in syms:
        touched=set()
        while n in syms:
            require(n not in touched)
            touched.add(n)
            n=posixpath.normpath(posixpath.join(posixpath.dirname(n),syms[n]))
            require(n.startswith(ROOT+"/") and n in seen)

def metadata(raw,blobsha):
    d=obj(raw)
    require(set(d) in ({FORMULA},{f"homebrew/core/{FORMULA}"}))
    item,=d.values(); b=item["bottle"]; f=item["formula"]
    require(f["name"]==FORMULA and f["pkg_version"]==VER and b.get("rebuild",0)==0 and set(b["tags"])=={TARGET})
    tag=b["tags"][TARGET]
    require(tag["sha256"]==blobsha and tag["local_filename"]==STEM+".tar.gz" and
            tag["filename"] in (STEM+".tar.gz",f"{FORMULA}-{VER}.{TARGET}.bottle.tar.gz"))
    require(all(x["prefix"]==PREFIX for x in (b,tag) if "prefix" in x))
    locations=[x["cellar"] for x in (b,tag) if "cellar" in x]
    require(locations and set(locations)=={CELLAR})

def mach(b,allowed):
    require(len(b)>=32)
    magic,cpu,_,kind,n,size,_,_=struct.unpack_from("<8I",b)
    require(magic==MAGIC and cpu==ARM64 and kind in allowed and 0<n<=2048 and 8*n<=size<=len(b)-32)
    cursor=32
    for _ in range(n):
        require(cursor+8<=size+32)
        _,ln=struct.unpack_from("<2I",b,cursor)
        require(ln>=8 and ln%8==0 and cursor+ln<=size+32)
        cursor+=ln
    require(cursor==size+32)
    return kind

def static_objects(b):
    require(b.startswith(b"!<arch>\n"))
    pos=8; count=0
    while pos<len(b):
        require(pos+60<=len(b) and b[pos+58:pos+60]==b"\x60\n")
        name=b[pos:pos+16].rstrip()
        sizes=b[pos+48:pos+58].strip()
        require(sizes.isdigit())
        size=int(sizes); start=pos+60; end=start+size
        require(0<size<=MEMBER_MAX and end<=len(b))
        if name.startswith(b"#1/"):
            require(name[3:].isdigit())
            extra=int(name[3:])
            require(0<extra<size and extra<=1024)
            name=b[start:start+extra].rstrip(b"\0"); start+=extra
        else:
            require(not name.startswith(b"/") or name==b"/")
        if name not in {b"/",b"__.SYMDEF",b"__.SYMDEF SORTED",b"__.SYMDEF_64",b"__.SYMDEF_64 SORTED"}:
            require(name and b"/" not in name.rstrip(b"/") and b"\0" not in name)
            mach(b[start:end],{1})
            count+=1
        if size%2:
            require(b[end:end+1]==b"\n")
        pos=end+size%2
    require(pos==len(b) and count>0)
    return count

def payload_row(name,data):
    rel=name.removeprefix(ROOT+"/")
    require(rel!=name)
    if name.endswith(".a"):
        require(rel.startswith("lib/"))
        return "static",sha(data),static_objects(data)
    if name.endswith(".so"):
        require(rel.startswith("lib/"))
        mach(data,{6,8})
        return "module",sha(data),0
    if data[:4]==struct.pack("<I",MAGIC):
        kind=mach(data,{2,6,8})
        if kind==8: raise ValueError("undeclared-bundle")
        return "mach",sha(data),0
    require(data[:4] not in (b"\xca\xfe\xba\xbe",b"\xbe\xba\xfe\xca",b"\xca\xfe\xba\xbf",b"\xbf\xba\xfe\xca",
                             b"\xfe\xed\xfa\xce",b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xcf") and
            not data.startswith((b"!<arch>\n",b"!<thin>\n")))
    return None

def btl(archive):
    rows={}; syms={}; seen=set(); total=0
    with tarfile.open(fileobj=__import__("io").BytesIO(archive),mode="r:gz") as t:
        for m in t:
            n=normalized(m.name)
            require((n==FORMULA or n==ROOT or n.startswith(ROOT+"/")) and n not in seen and len(seen)<1024)
            seen.add(n)
            if m.issym(): syms[n]=link(n,m.linkname)
            elif m.isfile():
                require(0<=m.size<=MEMBER_MAX)
                total+=m.size; require(total<=ARCHIVE_MAX)
                data=t.extractfile(m).read(MEMBER_MAX+1); require(len(data)==m.size)
                kind=payload_row(n,data)
                if kind: rows[n]=kind
            else: require(m.isdir())
    links_closed(syms,seen)
    require(ROOT+"/bin/mpg123" in rows and rows[ROOT+"/bin/mpg123"][0]=="mach")
    require(any(row[0]=="static" for row in rows.values()))
    return rows,syms

def keg(path):
    require(path==Path(CELLAR)/ROOT and path.resolve(strict=True)==path)
    rows={}; syms={}; seen=set()
    for p in path.rglob("*"):
        n=normalized(ROOT+"/"+p.relative_to(path).as_posix())
        require(len(seen)<1024); seen.add(n)
        if p.is_symlink():
            syms[n]=link(n,os.readlink(p))
            require(p.resolve(strict=True).is_relative_to(path))
        elif p.is_file():
            # Empty docs are valid but are not executable payload.
            data=read(p) if p.stat().st_size else b""
            k=payload_row(n,data)
            if k: rows[n]=k
        else: require(p.is_dir())
    links_closed(syms,seen)
    return rows,syms

def inspect(archive,meta,installed):
    raw=read(archive,ARCHIVE_MAX)
    metadata(read(meta),sha(raw))
    payload,syms=btl(raw)
    if installed:
        require(keg(installed)==(payload,syms))
        r=obj(read(installed/"INSTALL_RECEIPT.json"))
        require(r["poured_from_bottle"] is True and r["runtime_dependencies"]==[])
    return "module-payload-observed" if any(x[0]=="module" for x in payload.values()) else "no-module-payload-observed"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    q=sub.add_parser("source")
    for n in ["recipe","fixture","archive"]: q.add_argument(n,type=Path)
    q=sub.add_parser("replay")
    for n in ("cache","target","log"): q.add_argument(n,type=Path)
    q=sub.add_parser("inspect")
    q.add_argument("archive",type=Path); q.add_argument("metadata",type=Path); q.add_argument("--installed",type=Path)
    a=p.parse_args()
    try:
        if a.mode=="source": source(a.recipe,a.fixture,a.archive)
        elif a.mode=="replay": source_replay(a.cache,a.target,a.log)
        else: print(inspect(a.archive,a.metadata,a.installed))
        return 0
    except Exception:
        print("fixed-inventory-refused",file=sys.stderr)
        return 1

if __name__=="__main__": raise SystemExit(main())
