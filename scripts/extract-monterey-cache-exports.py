#!/usr/bin/env python3
"""Extract export names from a pinned, authorized dyld-955-layout Monterey cache."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct

spec=importlib.util.spec_from_file_location(
    "macho_imports",Path(__file__).with_name("check-monterey-imports.py"))
macho=importlib.util.module_from_spec(spec)
spec.loader.exec_module(macho)
Unsupported=macho.Unsupported
need=macho.require
u=macho.fields
LD=macho.LD
MAX_MAPS=1024
MAX_IMAGES=100000
MAX_TRIE=32*1024*1024

def text_field(buf,start,end_upper,what):
    need(0<=start<end_upper<=len(buf),f"out-of-range {what} offset")
    end=buf.find(b"\0",start,min(end_upper,start+4096))
    need(end>start,f"unterminated or empty {what}")
    try:
        s=buf[start:end].decode("utf-8")
    except UnicodeDecodeError as e:
        raise Unsupported(f"non UTF-8 {what}") from e
    need(not any(ord(c)<32 or ord(c)==127 for c in s),f"control character in {what}")
    return s

def name_ok(s):
    return (isinstance(s,str) and s.startswith("/") and "//" not in s and
            ".." not in s.split("/") and str(PurePosixPath(s))==s)

def pin_hex(x,n):
    return isinstance(x,str) and bool(re.fullmatch(fr"[0-9a-f]{{{n}}}",x))

def dedup_json(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,f"duplicate JSON field: {k}")
        d[k]=v
    return d

def cache_hash(buf):
    h=hashlib.sha256()
    for i in range(0,len(buf),4*1024*1024):
        h.update(buf[i:i+4*1024*1024])
    return h.hexdigest()

def part(buf,pin,arch):
    need(pin_hex(pin.get("sha256"),64) and pin_hex(pin.get("uuid"),32),"invalid pinned cache digest/UUID")
    need(cache_hash(buf)==pin["sha256"],f"cache digest mismatch: {pin['name']}")
    need(bytes(buf[:16]).rstrip(b"\0 ").split()==[b"dyld_v1",arch.encode()],
         "unexpected dyld cache signature or architecture")
    need(bytes(macho.take(buf,88,16)).hex()==pin["uuid"],f"cache UUID mismatch: {pin['name']}")
    off,count=u("<2I",buf,16)
    if off<456:
        raise Unsupported("pre-dyld-955 header layout outside this decoder")
    need(1<=count<=MAX_MAPS and off+32*count<=len(buf),"invalid cache mapping table")
    maps=[]
    for i in range(count):
        va,sz,fileoff,_,_=u("<3Q2I",buf,off+32*i)
        need(sz>0 and va+sz<=1<<64 and fileoff+sz<=len(buf),"bad cache map extent")
        maps.append((va,va+sz,fileoff,buf))
    return maps,off

def mapped(maps,va,sz):
    need(sz>0 and va+sz<=1<<64,"bad requested VM range")
    hits=[(start,offset,buf) for start,end,offset,buf in maps if start<=va and va+sz<=end]
    if len(hits)!=1:
        raise Unsupported("unmapped or split requested cache VM range")
    start,offset,buf=hits[0]
    return macho.take(buf,offset+va-start,sz)

def provider(maps,va):
    head=mapped(maps,va,32)
    magic,cpu,sub,kind,n,span,_,_=u("<8I",head)
    if magic!=0xfeedfacf or cpu!=0x0100000c or (sub&0xffffff) not in (0,1,2) or kind!=6:
        raise Unsupported("cache member is not a supported ARM64 dylib")
    if span>8*1024*1024:
        raise Unsupported("cache image exceeds load-command budget")
    cmds=mapped(maps,va+32,span)
    p=0
    dependencies=[]
    loader_deps=[]
    rpaths=[]
    ld_kind={0xc:"load",0x80000018:"weak",0x8000001f:"reexport",0x80000023:"upward",0x20:"lazy"}
    whole=[]
    extents=set()
    linkedit=[]
    install_name=None
    for _ in range(n):
        cmd,size=u("<2I",cmds,p)
        need(size>=8 and size%8==0,"invalid cache image load command")
        c=macho.take(cmds,p,size)
        p+=size
        if cmd in LD or cmd==0xd:
            pos,=u("<I",c,8)
            need(pos>=24,"invalid cache image dylib name offset")
            nm=text_field(c,pos,len(c),"dylib name")
            if cmd==0xd:
                need(install_name is None and name_ok(nm),"invalid or duplicate cache dylib ID")
                install_name=nm
            else:
                dependencies.append(nm)
                loader_deps.append({"name":nm,"kind":ld_kind[cmd]})
                if cmd==0x8000001f:
                    whole.append(nm)
        elif cmd==0x8000001c:
            pos,=u("<I",c,8)
            need(pos>=12,"invalid cache image rpath offset")
            rpaths.append(text_field(c,pos,len(c),"rpath"))
        elif cmd in (0x22,0x80000022,0x80000033):
            need(size==(16 if cmd==0x80000033 else 48),"invalid cache image export command")
            off,length=u("<2I",c,8 if cmd==0x80000033 else 40)
            if length:
                extents.add((off,length))
        elif cmd==0x19:
            name,v,vs,fo,fs,_,_,ns,_=u("<16s4Q4I",c,8)
            need(size==72+80*ns and fs<=vs and v+vs<=1<<64,"invalid cache image segment")
            if name.rstrip(b"\0")==b"__LINKEDIT":
                linkedit.append((v,fo,fs))
    need(p==len(cmds) and install_name is not None,"incomplete cache image load metadata")
    if len(linkedit)!=1 or len(extents)!=1:
        raise Unsupported("cache image has absent/conflicting export trie or __LINKEDIT")
    off,sz=next(iter(extents))
    vm,base,length=linkedit[0]
    need(base<=off and off+sz<=base+length,"cache export trie lies outside its image __LINKEDIT")
    if sz>MAX_TRIE:
        raise Unsupported("cache export trie exceeds byte budget")
    trie=mapped(maps,vm+off-base,sz)
    exports,aliases,attrs=macho.decode_export_trie(trie,dependencies)
    return {"complete":True,"source_kind":"monterey-dyld-cache-image-v1",
            "install_name":install_name,"exports":sorted(exports),
            "reexports":aliases,"reexport_libraries":whole,"export_attributes":attrs,
            "export_trie_sha256":hashlib.sha256(trie).hexdigest(),
            "load_commands_sha256":hashlib.sha256(cmds).hexdigest(),
            "loader_metadata":{"dependencies":loader_deps,"rpaths":rpaths}}

def inventory(lock,buffers):
    need(lock.get("schema")==1 and lock.get("layout")=="apple-dyld-955-subcache-v1",
         "invalid cache lock schema/layout")
    arch=lock.get("arch")
    need(arch in ("arm64","arm64e"),"only Apple Silicon caches supported")
    version=lock.get("os_version")
    need(isinstance(version,str) and re.fullmatch(r"12\.[0-9]{1,3}\.[0-9]{1,3}",version),
         "lock must name an exact Monterey major.minor.patch")
    numbers=list(map(int,version.split(".")))
    need(max(numbers)<256,"OS patch/minor exceeds packed version width")
    encoded=numbers[0]<<16 | numbers[1]<<8 | numbers[2]
    build=lock.get("os_build")
    need(isinstance(build,str) and re.fullmatch(r"21[A-Z][0-9]{1,5}[a-z]?",build),
         "lock must declare Monterey build provenance")
    files=lock.get("files")
    need(isinstance(files,list) and 1<=len(files)<=64 and len(files)==len(buffers),"wrong number of cache files")
    need(len({f["name"] for f in files})==len(files) and len({f["uuid"] for f in files})==len(files),
         "duplicate names or UUIDs in cache lock")
    maps=[]
    for pin,buf in zip(files,buffers):
        mm,_=part(buf,pin,arch)
        maps.extend(mm)
    main=buffers[0]
    need(u("<I",main,216)[0]==1 and u("<I",main,364)[0]==encoded,
         "cache platform or packed OS version differs from lock")
    suboff,count=u("<2I",main,392)
    need(len(files)==count+1,"missing or unexpected cache subfiles")
    base=u("<Q",main,224)[0]
    need(u("<Q",main,u("<I",main,16)[0])[0]==base,"unexpected main mapping base")
    for i in range(count):
        uid,relative=u("<16sQ",main,suboff+24*i)
        need(uid.hex()==files[i+1]["uuid"],"subcache UUID order differs from main cache")
        sub=buffers[i+1]
        first=u("<I",sub,16)[0]
        need(relative>0 and u("<Q",sub,first)[0]==base+relative,
             "subcache VM offset differs from main cache")
    maps.sort(key=lambda m:m[0])
    need(len(maps)<=MAX_MAPS*4 and all(x[1]<=y[0] for x,y in zip(maps,maps[1:])),
         "overlapping or excessive cache mappings")
    imageoff,imagecount=u("<2I",main,448)
    need(0<imagecount<=MAX_IMAGES and imageoff+32*imagecount<=len(main),"invalid modern cache image table")
    paths={}
    for i in range(imagecount):
        addr,_,_,pathoff,_=u("<3Q2I",main,imageoff+32*i)
        path=text_field(main,pathoff,len(main),"cache image path")
        need(name_ok(path) and path not in paths,"invalid or duplicate cached image path")
        paths[path]=addr
    requested=lock.get("providers")
    need(isinstance(requested,list) and 0<len(requested)<=4096 and
         all(name_ok(p) for p in requested) and len(set(requested))==len(requested),
         "lock must name exact unique requested provider install paths")
    records={}
    gaps={}
    for path in sorted(requested):
        if path not in paths:
            gaps[path]="not present in cache image table; disk providers not searched"
            continue
        try:
            records[path]=provider(maps,paths[path])
        except Unsupported as exc:
            gaps[path]=str(exc)
    return {"schema":1,"providers":records,"missing_or_unverified":gaps,
            "provenance":{"layout":lock["layout"],"arch":arch,"os_version":version,
                          "declared_os_build":build,
                          "files":[{"name":f["name"],"uuid":f["uuid"],"sha256":f["sha256"]}
                                   for f in files]},
            "scope":"selected cache export names and metadata only; system cache/disk lookup, "
                    "runtime coalescing, and whole Monterey ABI are not certified"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("cache_dir",type=Path)
    p.add_argument("--lock",required=True,type=Path)
    p.add_argument("--lock-sha256",required=True)
    args=p.parse_args()
    try:
        with args.lock.open("rb") as fp:
            raw=fp.read(2*1024*1024+1)
        need(len(raw)<=2*1024*1024 and pin_hex(args.lock_sha256,64) and
             hashlib.sha256(raw).hexdigest()==args.lock_sha256,"cache lock digest mismatch")
        lock=json.loads(raw,object_pairs_hook=dedup_json)
        need(isinstance(lock.get("files"),list) and 1<=len(lock["files"])<=64,"invalid cache file list")
        with contextlib.ExitStack() as stack:
            root=stack.enter_context(contextlib.closing(_Directory(args.cache_dir)))
            buffers=[]
            total_bytes=0
            for f in lock["files"]:
                name=f["name"]
                need(isinstance(name,str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}",name),
                     "cache file name must be a safe basename")
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=root.fd)
                stack.callback(os.close,fd)
                st=os.fstat(fd)
                need(stat.S_ISREG(st.st_mode) and 456<=st.st_size<=16*1024**3,
                     "cache input must be a bounded regular file")
                total_bytes+=st.st_size
                if total_bytes>16*1024**3:
                    raise Unsupported("combined cache inputs exceed byte budget")
                buffers.append(stack.enter_context(mmap.mmap(fd,0,access=mmap.ACCESS_READ)))
            report=inventory(lock,buffers)
    except Unsupported as e:
        print(json.dumps({"status":"unverified","reason":str(e)}))
        return 2
    except (ValueError,OSError,TypeError,KeyError,AttributeError,struct.error) as e:
        print(json.dumps({"status":"fail","error":str(e)}))
        return 1
    print(json.dumps(report,indent=2,sort_keys=True))
    return 2 if report["missing_or_unverified"] else 0

class _Directory:
    def __init__(self,path):
        self.fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_DIRECTORY)
    def close(self):
        os.close(self.fd)

if __name__=="__main__":
    raise SystemExit(main())
