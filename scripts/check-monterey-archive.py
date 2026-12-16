#!/usr/bin/env python3
"""Read-only structural screen for static ar members, NOT Monterey ABI evidence."""
import argparse
import json
import re
import struct
from pathlib import Path

ARM64=0x0100000c
MIN_12=0x000c0000
MAX_FILE=256*1024*1024
MAX_MEMBERS=200_000
MAX_SYMBOLS=1_000_000
AR=b"!<arch>\n"
THIN=b"!<thin>\n"
INDEX={b"/",b"/SYM64/",b"__.SYMDEF",b"__.SYMDEF SORTED",
       b"__.SYMDEF_64",b"__.SYMDEF_64 SORTED"}

class Unsupported(ValueError):
    """The scope does not implement this input format or feature."""

def require(ok,message):
    if not ok:
        raise ValueError(message)

def view(data,start,size):
    require(0 <= start <= len(data) and 0 <= size <= len(data)-start,
            "truncated or out-of-range binary extent")
    return data[start:start+size]

def read(fmt,data,offset=0):
    return struct.unpack(fmt,view(data,offset,struct.calcsize(fmt)))

def number(field):
    f=bytes(field).rstrip(b" ")
    require(re.fullmatch(rb"[0-9]+",f) is not None,"invalid archive decimal field")
    return int(f)

def safe_display(raw):
    # Member paths are labels only and must never be opened or extracted.
    require(raw and not any(c < 32 or c == 127 for c in raw),"invalid archive member name")
    return raw.decode("utf-8",errors="backslashreplace")

def members(data):
    data=memoryview(data)
    if bytes(data[:8])==THIN:
        raise Unsupported("thin archives point outside the archive; external members are not read")
    require(bytes(data[:8])==AR,"invalid ar magic")
    cursor=8
    count=0
    gnu=None
    # GNU's long-name table may contain multiple entries. Index valid entry
    # boundaries once and reject references into the middle of an entry.
    gnu_names={}
    while cursor<len(data):
        count+=1
        if count>MAX_MEMBERS:
            raise Unsupported("archive member budget exceeded")
        header=view(data,cursor,60)
        require(bytes(header[58:60])==b"\x60\n","invalid archive member trailer")
        size=number(header[48:58])
        raw=bytes(header[:16]).rstrip(b" ")
        payload=view(data,cursor+60,size)
        cursor+=60+size
        if size%2:
            require(bytes(view(data,cursor,1))==b"\n","missing or invalid ar padding")
            cursor+=1
        if raw==b"//":
            require(gnu is None,"duplicate GNU archive name table")
            gnu=bytes(payload)
            start=0
            for gname in gnu.splitlines(keepends=True):
                if gname==b"\n":
                    # GNU ar may include one additional terminal padding byte
                    # in the long-name table itself.
                    require(start==len(gnu)-1,"unexpected GNU name table padding")
                    start+=1
                    continue
                require(gname.endswith(b"/\n"),"malformed GNU archive name table entry")
                gnu_names[start]=gname[:-2]
                start+=len(gname)
            continue
        if raw.startswith(b"#1/"):
            name_bytes=number(raw[3:])
            require(0<name_bytes<=4096,"unsupported BSD extended name size")
            raw=bytes(view(payload,0,name_bytes)).rstrip(b"\0")
            payload=payload[name_bytes:]
        elif re.fullmatch(rb"/[0-9]+",raw):
            require(gnu is not None,"reference before GNU archive name table")
            off=number(raw[1:])
            require(off in gnu_names,"GNU archive name offset is not an entry boundary")
            raw=gnu_names[off]
        elif raw not in INDEX and raw.endswith(b"/"):
            raw=raw[:-1]
        if raw in INDEX:
            continue
        yield safe_display(raw),payload

def symbol(data,start):
    require(0<start<len(data),"invalid undefined-symbol string index")
    # Bound each lookup so an unterminated string does not scan the whole table.
    end=data.find(b"\0",start,min(len(data),start+16384))
    require(end>start,"unterminated or empty undefined-symbol name")
    return data[start:end].decode("utf-8",errors="surrogateescape")

def object_screen(data):
    if bytes(data[:4]) in (b"BC\xc0\xde",b"\xde\xc0\x17\x0b"):
        raise Unsupported("LLVM bitcode has no final Mach-O deployment target or provider")
    magic,=read("<I",data)
    if magic in (0xcafebabe,0xbebafeca,0xcafebabf,0xbfbafeca):
        raise Unsupported("universal/fat object member not screened")
    if magic==0xfeedface or magic==0xcefaedfe:
        raise ValueError("32-bit Mach-O object is incompatible with ARM64")
    if magic!=0xfeedfacf:
        if bytes(data[:4])==b"\x7fELF" or bytes(data[:2])==b"MZ":
            raise ValueError("non-Mach-O ELF or PE/COFF member cannot link into arm64 macOS")
        raise Unsupported("unrecognized object member format")
    _,cpu,sub,kind,n,sz,_,_=read("<8I",data)
    require(cpu==ARM64,"non-ARM64 Mach-O member")
    if (sub & 0xffffff) not in (0,1):
        raise Unsupported("unverified ARM64 member CPU subtype (including arm64e)")
    require(kind==1,"Mach-O archive member is not MH_OBJECT")
    cmds=view(data,32,sz)
    where=0
    targeting=[]
    symtab=None
    for _ in range(n):
        cmd,size=read("<II",cmds,where)
        require(size>=8 and size%8==0,"invalid object load command size")
        part=view(cmds,where,size)
        where+=size
        if cmd==0x32:
            platform,version,_,tools=read("<4I",part,8)
            require(24+8*tools==size,"invalid LC_BUILD_VERSION tool count")
            targeting.append((platform,version))
        elif cmd in (0x24,0x25,0x2f,0x30):
            require(size==16,"invalid legacy LC_VERSION_MIN command size")
            version,_=read("<II",part,8)
            targeting.append((1 if cmd==0x24 else 0,version))
        elif cmd==0x2:
            require(size==24 and symtab is None,"invalid or duplicate LC_SYMTAB")
            symtab=read("<4I",part,8)
    require(where==sz,"trailing unread object load commands")
    if len(targeting)>1:
        raise Unsupported("multiple object deployment/platform commands")
    if targeting:
        platform,minimum=targeting[0]
        require(platform==1 and 0<minimum<=MIN_12,"object platform or deployment target is incompatible with macOS 12.0")
    reasons=[] if targeting else ["object has no declared deployment target"]
    undefined={}
    if symtab is not None:
        loc,count,strings,size=symtab
        if count>MAX_SYMBOLS:
            raise Unsupported("object symbol budget exceeded")
        table=view(data,loc,16*count)
        strings=bytes(view(data,strings,size))
        seen_bytes=0
        for i in range(count):
            name,kind,_,desc,value=read("<IBBHQ",table,16*i)
            if kind&0xe0 or not kind&1 or kind&0xe or value != 0:
                continue
            nm=symbol(strings,name)
            weak=bool(desc&0x40)
            # For repeat records, mandatory dominates weak.
            if nm not in undefined:
                seen_bytes+=len(nm)
                if seen_bytes>8*1024*1024:
                    raise Unsupported("undefined-symbol name budget exceeded")
            undefined[nm]=undefined.get(nm,True) and weak
    else:
        reasons.append("object has no symbol table to inspect")
    return {"declared_target":targeting[0][1] if targeting else None,
            "mandatory_undefined":sorted(x for x,w in undefined.items() if not w),
            "weak_undefined":sorted(x for x,w in undefined.items() if w),
            "unverified_reasons":reasons}

def audit(data):
    screened,failures,unverified=[],[],[]
    try:
        for index,(name,content) in enumerate(members(data)):
            info={"member":name,"index":index}
            try:
                screened.append({**info,**object_screen(content)})
            except Unsupported as exc:
                unverified.append({**info,"reason":str(exc)})
            except ValueError as exc:
                failures.append({**info,"reason":str(exc)})
    except Unsupported as exc:
        unverified.append({"reason":str(exc)})
    except ValueError as exc:
        failures.append({"reason":str(exc)})
    return {"status":"fail" if failures else "unverified",
            "member_screen":"incompatible" if failures else
                            ("partial" if unverified or not screened or any(
                                x["unverified_reasons"] for x in screened) else "passed"),
            "screened":screened,"failures":failures,"unscreened":unverified,
            "limitation":"Static objects do not identify final dylib providers. "
                         "Link context and resulting Mach-O imports must still be verified."}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive",type=Path)
    args=parser.parse_args()
    with args.archive.open("rb") as f:
        blob=f.read(MAX_FILE+1)
    if len(blob)>MAX_FILE:
        print(json.dumps({"status":"unverified","reason":"archive byte budget exceeded"}))
        return 2
    report=audit(blob)
    print(json.dumps(report,sort_keys=True,indent=2))
    # Even a structurally valid archive cannot earn full ABI verification.
    return 1 if report["status"]=="fail" else 2

if __name__=="__main__":
    raise SystemExit(main())
