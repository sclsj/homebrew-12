#!/usr/bin/env python3
"""Bounded Monterey import audit; success is NOT a whole-package ABI claim."""
import argparse
import json
import struct
from pathlib import Path

LD={0xc, 0x80000018, 0x8000001f, 0x20, 0x80000023}
DYLD_INFO={0x22,0x80000022}
CHAIN=0x80000034
BUILD_VERSION=0x32
OLDER_MIN=0x24
MAC12=0x000c0000
ARM64=0x0100000c

class Unsupported(ValueError):
    pass

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def take(data, offset, length):
    require(0<=offset<=len(data) and 0<=length<=len(data)-offset,"out-of-range file extent")
    return data[offset:offset+length]

def fields(fmt, data, offset=0):
    return struct.unpack(fmt,take(data,offset,struct.calcsize(fmt)))

def cstr(data, p):
    require(0<=p<len(data),"out-of-range string")
    end=data.find(b"\0",p)
    require(end>p,"missing or empty NUL-terminated string")
    return data[p:end].decode("utf-8"),end+1

def leb(data,p,signed=False):
    val=0
    for i in range(10):
        byte,=fields("<B",data,p)
        p+=1
        val|=(byte&127)<<(i*7)
        if byte<128:
            if signed and byte&64:
                val-=1<<(7*(i+1))
            require(-(1<<63)<=val<(1<<63 if signed else 1<<64),"oversized bind LEB128")
            return val,p
    raise ValueError("unterminated bind LEB128")

def bindings(s,lazy=False,segments=None,linkedit_index=None):
    """Read ordinary ARM64 pointer bind rows; optionally bind actual VM destinations.

    Classic dyld maintains an explicit ordinal, type and segment state. For
    repeated operations the row is identical for every target; use arithmetic
    to check the final slot instead of allocating an attacker-controlled list.
    Loader-time value, lazy dispatch, rebases and text fixups are not certified.
    """
    if len(s)>16*1024*1024:
        raise Unsupported("classic bind stream exceeds byte budget")
    p=0
    ordinal=None
    symbol=None
    segment=None
    offset=0
    kind=1 if lazy else None
    weak=False
    record_binds=0
    record_dirty=False
    total=0
    ended=not s
    max_u64=(1<<64)-1
    while p<len(s):
        code=s[p]
        p+=1
        op,imm=code&0xf0,code&0x0f
        ended=op==0
        if op==0:
            require(imm==0,"invalid bind DONE")
            if lazy:
                require(not record_dirty or record_binds==1,"lazy bind record does not bind exactly one pointer")
                ordinal,symbol,segment,offset,kind,weak=None,None,None,0,1,False
                record_binds,record_dirty=0,False
                continue
            require(not any(s[p:]),"nonpadding bytes after bind DONE")
            break
        record_dirty=True
        if lazy and op not in (0x10,0x20,0x30,0x40,0x60,0x70,0x90):
            raise Unsupported(f"unsupported lazy bind opcode {op:#x}")
        if op==0x10:
            ordinal=imm
        elif op==0x20:
            require(imm==0,"reserved classic dylib ordinal opcode bits")
            ordinal,p=leb(s,p)
            require(ordinal<1<<31,"classic dylib ordinal exceeds signed range")
        elif op==0x30:
            ordinal=imm-16 if imm else 0
            require(ordinal>=-3,"invalid classic special dylib ordinal")
        elif op==0x40:
            require(imm in (0,1),"unsupported bind symbol flags")
            weak=bool(imm&1)
            symbol,p=cstr(s,p)
        elif op==0x50:
            require(imm in (1,2,3),"invalid bind type")
            kind=imm
        elif op==0x60:
            require(imm==0,"reserved classic bind addend opcode bits")
            _,p=leb(s,p,True)
        elif op==0x70:
            segment=imm
            offset,p=leb(s,p)
        elif op==0x80:
            require(imm==0 and segment is not None,"invalid classic bind offset advance")
            delta,p=leb(s,p)
            require(delta<=max_u64-offset,"classic bind offset arithmetic overflows")
            offset+=delta
        elif op in (0x90,0xa0,0xb0,0xc0):
            require(op==0xb0 or imm==0,"reserved classic bind operation bits")
            require(symbol is not None and ordinal is not None and segment is not None and kind is not None,
                    "incomplete classic bind state (symbol, ordinal, segment and type required)")
            if kind!=1:
                raise Unsupported("classic text-relocation binding not audited")
            count,skip=1,0
            if op==0xc0:
                count,p=leb(s,p)
                skip,p=leb(s,p)
                require(count>0,"empty repeat bind")
            elif op==0xa0:
                skip,p=leb(s,p)
            elif op==0xb0:
                skip=imm*8
            if count>1_000_000-total:
                raise Unsupported("classic bind target count exceeds budget")
            stride=8+skip
            require(count*stride<=max_u64-offset,"classic bind offset arithmetic overflows")
            last=offset+(count-1)*stride
            if segments is not None:
                require(segment<len(segments) and segment<linkedit_index,
                        "classic bind segment does not precede __LINKEDIT")
                name,vm_size,initprot=segments[segment]
                require(name not in (b"__PAGEZERO",b"__TEXT") and initprot&2,
                        "classic pointer bind in nonwritable or non-data segment")
                if initprot&4 or offset%8 or (count>1 and stride%8):
                    raise Unsupported("unaligned or executable classic pointer targets not audited")
                require(last<=vm_size and 8<=vm_size-last,"classic bind pointer exceeds segment VM bounds")
            if lazy:
                require(record_binds==0,"multiple classic lazy binds in one record")
                record_binds+=1
            total+=count
            yield ordinal,symbol,weak
            offset+=count*stride
        else:
            raise Unsupported(f"unsupported bind opcode {op:#x}")
    require(ended,"missing bind DONE")


def classic_bind_layout(data,block,n,active):
    """Recover exact indexed ARM64 segments and contain bind streams in __LINKEDIT."""
    segments=[]
    mapped_vm=[]
    mapped_file=[]
    linkedit=[]
    p=0
    for _ in range(n):
        cmd,length=fields("<II",block,p)
        b=take(block,p,length)
        p+=length
        if cmd!=0x19:
            continue
        name,va,vs,fo,fs,_,initprot,nsects,_=fields("<16s4Q4I",b,8)
        require(length==72+nsects*80 and va+vs<=1<<64 and fs<=vs and fo+fs<=len(data),
                "invalid classic bind segment mapping")
        if len(segments)>=1024:
            raise Unsupported("classic segment count exceeds audit budget")
        name=name.rstrip(b"\0")
        if name==b"__LINKEDIT":
            linkedit.append((len(segments),fo,fs))
        segments.append((name,vs,initprot))
        if vs:
            mapped_vm.append((va,va+vs))
        if fs:
            mapped_file.append((fo,fo+fs))
    if len(linkedit)!=1:
        raise Unsupported("unambiguous __LINKEDIT unavailable for classic bind targets")
    for spans in (sorted(mapped_vm),sorted(mapped_file)):
        require(all(x[1]<=y[0] for x,y in zip(spans,spans[1:])),"overlapping classic bind segment mappings")
    i,lo,size=linkedit[0]
    spans=sorted((off,off+length) for off,length in active if length)
    require(all(lo<=a<b<=lo+size for a,b in spans),"classic bind stream outside __LINKEDIT")
    require(all(x[1]<=y[0] for x,y in zip(spans,spans[1:])),"overlapping classic bind streams")
    return segments,i


def chained_imports(payload):
    version,starts,it,st,n,fmt,sfmt=fields("<7I",payload)
    if version or sfmt or fmt not in (1,2,3):
        raise Unsupported("unsupported chained import table version, format or symbol compression")
    # Declared count is untrusted input; do not allocate an unbounded row table.
    if n>1_000_000:
        raise Unsupported("chained import rows exceed audit budget")
    width={1:4,2:8,3:16}[fmt]
    require(28<=starts<it<=st<=len(payload) and n*width<=st-it,
            "out-of-range chained starts/import/symbol tables")
    count,=fields("<I",payload,starts)
    require(starts+4+4*count<=it,"out-of-range chained segment offset table")
    out=[]
    for i in range(n):
        word,=fields("<Q" if fmt==3 else "<I",payload,it+i*width)
        if fmt==3:
            ordinal,weak,offset=word&65535,bool((word>>16)&1),word>>32
            require(not ((word>>17)&32767),"reserved chained import bits")
            if ordinal>0xfff0: ordinal-=65536
        else:
            ordinal,weak,offset=word&255,bool((word>>8)&1),word>>9
            if ordinal>0xf0: ordinal-=256
        symbol,_=cstr(payload,st+offset)
        out.append((ordinal,symbol,weak))
    return out

def parse(data):
    if data.startswith(b"!<arch>\n"):
        raise Unsupported("static archive inspection is not implemented")
    magic,cpu,sub,filetype,n,sz,flags,_=fields("<8I",data)
    if magic!=0xfeedfacf or cpu!=ARM64 or (sub&0xffffff)!=0:
        raise Unsupported("only thin little-endian arm64 (not arm64e) is supported")
    if filetype not in (2,6,8) or not flags&0x80:
        raise Unsupported("requires a two-level executable, dylib or bundle")
    block=take(data,32,sz)
    libs=[]
    imports=[]
    p=0
    versions=[]
    encodings=set()
    incomplete=[]
    classic=None
    for _ in range(n):
        cmd,length=fields("<II",block,p)
        require(length>=8 and length%8==0,"invalid load command size")
        b=take(block,p,length)
        p+=length
        if filetype==2 and cmd==0x27:  # LC_DYLD_ENVIRONMENT
            raise Unsupported("LC_DYLD_ENVIRONMENT executable path overrides not verified")
        if cmd in LD:
            pos,=fields("<I",b,8)
            require(pos>=24,"invalid dylib name offset")
            libs.append(cstr(b,pos)[0])
        elif cmd==BUILD_VERSION:
            platform,minimum=fields("<II",b,8)
            require(length>=24,"invalid LC_BUILD_VERSION")
            versions.append((platform,minimum))
        elif cmd==OLDER_MIN:
            minimum,_=fields("<II",b,8)
            versions.append((1,minimum))
        elif cmd in DYLD_INFO:
            require("classic" not in encodings,"duplicate classic dyld info")
            encodings.add("classic")
            require(length==48,"invalid classic dyld info size")
            classic=fields("<10I",b,8)
        elif cmd==CHAIN:
            require("chained" not in encodings,"duplicate chained fixup command")
            encodings.add("chained")
            off,length=fields("<II",b,8)
            table=chained_imports(take(data,off,length))
            try:
                walk=chained_bind_walk(data)
            except Unsupported as exc:
                imports.extend(table)
                incomplete.append(str(exc))
            else:
                require(walk["imports"]==table,"chained walk/table mismatch")
                imports.extend(table[i] for i in walk["referenced_import_rows"])
                incomplete.append(f"{walk['format']} chain traversal checked; rebase targets and runtime pointer semantics not certified")
    require(p==len(block),"trailing unread load commands")
    require(len(versions)==1 and versions[0][0]==1 and 0<versions[0][1]<=MAC12,
            "missing/ambiguous macOS target or deployment target above 12.0")
    if classic is not None:
        _,_,bo,bs,wo,ws,lo,ls,_,_=classic
        segments,linkedit_index=None,None
        if bs or ls:
            try:
                segments,linkedit_index=classic_bind_layout(data,block,n,((bo,bs),(wo,ws),(lo,ls)))
            except Unsupported as exc:
                incomplete.append(str(exc))
        if ws:
            take(data,wo,ws)
            try:
                weak_report=weak_bind_structure_image(data)
            except Unsupported as exc:
                incomplete.append(str(exc))
            else:
                incomplete.append("weak-bind stream structure checked; runtime coalescing not verified")
                incomplete.extend(weak_report["unverified_reasons"])
        for off,length,lazy in ((bo,bs,False),(lo,ls,True)):
            if length:
                try:
                    imports.extend(list(bindings(take(data,off,length),lazy,segments,linkedit_index)))
                except Unsupported as exc:
                    incomplete.append(str(exc))
    if not encodings:
        incomplete.append("no classic/chained import encoding")
    if len(encodings)>1:
        incomplete.append("both classic and chained import metadata present")
    return libs,sorted(set(imports)),sorted(encodings),incomplete

def resolve_export(db, library, symbol, seen=None):
    """Resolve a declared two-level export including ordered umbrella reexports.

    An unknown earlier provider can shadow a later provider; fail closed
    rather than reporting the later match. An explicit trie alias suppresses
    image-wide fallback even when that alias has no match in its provider.
    """
    def norm_name(name):
        if not isinstance(name,str) or not name or len(name)>16384 or "\0" in name:
            raise Unsupported("invalid export or provider name")
        return name

    budget=[50000]
    def walk(lib,sym,path):
        norm_name(lib)
        norm_name(sym)
        pair=(lib,sym)
        if pair in path:
            raise Unsupported(f"re-export cycle for {lib}: {sym}")
        if len(path)>=128 or not budget[0]:
            raise Unsupported("re-export lookup exceeds traversal budget")
        budget[0]-=1
        previous=path+(pair,)
        record=db.get(lib)
        if not isinstance(record,dict) or record.get("complete") is not True:
            raise Unsupported(f"missing complete provider record: {lib}")
        exports=record.get("exports")
        aliases=record.get("reexports",{})
        umbrellas=record.get("reexport_libraries",[])
        if (not isinstance(exports,(list,set,frozenset,tuple)) or
            not isinstance(aliases,dict) or not isinstance(umbrellas,list)):
            raise Unsupported(f"invalid export DB record: {lib}")
        if sym in aliases:
            if sym in exports:
                raise Unsupported(f"ambiguous direct/aliased export declaration: {lib}: {sym}")
            target=aliases[sym]
            if not isinstance(target,dict) or "library" not in target:
                raise Unsupported(f"invalid explicit re-export declaration: {lib}: {sym}")
            return walk(target["library"],target.get("symbol",sym),previous)
        if sym in exports:
            return {"library":lib,"symbol":sym,"path":[{"library":a,"symbol":b} for a,b in previous]}
        for target in umbrellas:
            match=walk(target,sym,previous)
            if match is not None:
                return match
        return None

    return walk(library,symbol,tuple(seen or ()))

def has_export(db, library, symbol, seen=None):
    """Compatibility wrapper for code that only needs existence."""
    return resolve_export(db,library,symbol,seen) is not None

def audit(data,database):
    require(database.get("schema")==1 and isinstance(database.get("providers"),dict),
            "invalid export database")
    libs,imports,encodings,incomplete=parse(data)
    errors=[]
    weak_missing=[]
    verified=[]
    providers=database["providers"]
    for lib in libs:
        if not lib.startswith("/"):
            incomplete.append(f"unresolved relative install name: {lib}; use bound import audit")
            continue
        if lib not in providers or providers[lib].get("complete") is not True:
            incomplete.append(f"missing complete provider record: {lib}")
    for ordinal,symbol,weak in imports:
        if ordinal<=0:
            incomplete.append(f"unsupported special ordinal {ordinal}: {symbol}")
            continue
        if ordinal>len(libs):
            errors.append(f"invalid ordinal {ordinal}: {symbol}")
            continue
        lib=libs[ordinal-1]
        if not lib.startswith("/"):
            continue
        try:
            found=resolve_export(providers,lib,symbol)
        except Unsupported as exc:
            incomplete.append(str(exc))
            continue
        if not found:
            msg=f"{lib}: {symbol}"
            (weak_missing if weak else errors).append(msg)
        else:
            verified.append({"ordinal":ordinal,"provider":lib,"symbol":symbol,"weak":weak, "resolved_export":found})
    return {"status":"fail" if errors else ("unverified" if incomplete else "pass_import_slice"),
            "encodings":encodings,"provider_loads":libs,"import_count":len(imports),
            "verified_imports":verified,
            "missing_mandatory":sorted(set(errors)),"missing_weak":sorted(set(weak_missing)),
            "unverified_reasons":sorted(set(incomplete))}


def decode_export_trie(blob, dependencies):
    """Decode canonical exports and explicit aliases from an already bounded trie.

    This consumes a Mach-O export trie section, not an entire dyld cache. The
    caller must map LC_DYLD_EXPORTS_TRIE or dyld_info export offsets to bytes
    for the exact image. Image-wide LC_REEXPORT_DYLIB edges remain separate.
    """
    exports, aliases, attrs = set(), {}, {}
    pending = [(0, "", frozenset())]
    visits = 0
    if not blob:
        return exports, aliases, attrs
    while pending:
        offset, prefix, ancestors = pending.pop()
        visits += 1
        require(visits <= min(1_000_000, len(blob) * 4) and len(prefix) <= 4096,
                "export trie exceeds traversal budget")
        require(offset not in ancestors, "export trie contains a cycle")
        terminal_size, p = leb(blob, offset)
        terminal = take(blob,p,terminal_size)
        _, = fields("<B",blob,p+terminal_size)
        if terminal:
            require(prefix and prefix not in exports and prefix not in aliases,
                    "empty or duplicate export name")
            flags,t = leb(terminal,0)
            kind=flags&3
            if kind not in (0,1,2) or flags & ~0x1f or flags & 8 and flags & 16:
                raise Unsupported(f"unsupported export trie flags {flags:#x}")
            if flags & 8:
                ordinal,t=leb(terminal,t)
                require(0 < ordinal <= len(dependencies),"invalid re-export ordinal")
                if t < len(terminal) and terminal[t] == 0:
                    imported,t=prefix,t+1
                else:
                    imported,t=cstr(terminal,t)
                aliases[prefix]={"library":dependencies[ordinal-1],"symbol":imported}
            else:
                _,t=leb(terminal,t)  # exported symbol value
                if flags & 16:
                    _,t=leb(terminal,t)  # resolver
                exports.add(prefix)
            require(t==len(terminal),"trailing export-trie terminal payload")
            attrs[prefix]={"weak_definition":bool(flags&4),"kind":kind}
        p += terminal_size
        count,=fields("<B",blob,p)
        p+=1
        edges=set()
        for _ in range(count):
            suffix,p=cstr(blob,p)
            require(suffix[0] not in edges,"malformed overlapping export-trie edges")
            edges.add(suffix[0])
            child,p=leb(blob,p)
            require(child<len(blob),"out-of-range export-trie child")
            pending.append((child,prefix+suffix,ancestors|{offset}))
    return exports, aliases, attrs



# This helper expects the existing require/take/fields/Unsupported bindings.
def chained_bind_walk(image):
    """Walk format-2 (DYLD_CHAINED_PTR_64) or format-6 (_64_OFFSET) chains.

    Return import-table *row indices*, not dylib ordinals. The caller looks
    each row up through chained_imports() to resolve the provider ordinal.
    This slice checks chain extent, shape, width and row index. Rebase target
    semantics, pointer auth, and multi-start pages are not implemented.
    """
    magic,cpu,sub,kind,n,span,_,_=fields("<8I",image)
    if magic!=0xfeedfacf or cpu!=0x0100000c or sub&0xffffff not in (0,1):
        raise Unsupported("chained pointer walk requires thin non-arm64e ARM64")
    if kind not in (2,6,8):
        raise Unsupported("unsupported image filetype for chained pointer walk")
    cmds=take(image,32,span)
    p=0
    segments=[]
    fixup=None
    for _ in range(n):
        cmd,sz=fields("<II",cmds,p)
        require(sz>=8 and sz%8==0,"invalid command size for chained pointer walk")
        c=take(cmds,p,sz)
        p+=sz
        if cmd==0x19:
            require(sz>=72,"truncated LC_SEGMENT_64")
            name,va,vs,fo,fs,_,_,nsects,_=fields("<16s4Q4I",c,8)
            require(sz==72+nsects*80,"bad LC_SEGMENT_64 section count")
            require(va+vs<=1<<64 and fs<=vs and fo+fs<=len(image),
                    "invalid chained segment mapping")
            if len(segments)>=1024:
                raise Unsupported("chained segment count exceeds budget")
            segments.append((name.rstrip(b"\0"),va,vs,fo,fs))
        elif cmd==0x80000034:
            require(fixup is None and sz==16,"duplicate or invalid chained fixups command")
            fixup=fields("<2I",c,8)
    require(p==len(cmds),"trailing unread load commands")
    if fixup is None:
        raise Unsupported("no chained fixup pointer metadata")
    text=[x for x in segments if x[0]==b"__TEXT" and x[3]==0 and x[4]>=32+span]
    linkedit=[x for x in segments if x[0]==b"__LINKEDIT"]
    if len(text)!=1 or len(linkedit)!=1:
        raise Unsupported("requires unambiguous __TEXT and __LINKEDIT mappings")
    # Do not accept overlapping file-backed VM mappings: the pointer's
    # byte-to-VM mapping must come from an unambiguous segment.
    for idx in (1,3):
        extents=sorted((s[idx],s[idx]+s[idx+1]) for s in segments if s[idx+1])
        require(all(first[1]<=second[0] for first,second in zip(extents,extents[1:])),
                "overlapping chained segment mappings")
    off,size=fixup
    _,_,_,le,lesize=linkedit[0]
    require(le<=off<=le+lesize and off+size<=le+lesize,"chained fixups outside __LINKEDIT")
    blob=take(image,off,size)
    imports=chained_imports(blob)
    _,starts,imp_off,_,_,_,_=fields("<7I",blob)
    segment_count,=fields("<I",blob,starts)
    if segment_count!=len(segments):
        raise Unsupported("chained starts table does not cover exact segment count")
    entries_end=starts+4+4*segment_count
    ranges=[]
    refs=set()
    words=0
    rebases=0
    tagged_rebases=0
    formats={2:("DYLD_CHAINED_PTR_64","preferred-unslid-vm-address"),
             6:("DYLD_CHAINED_PTR_64_OFFSET","image-relative-vm-offset")}
    chosen=None
    for idx,seg in enumerate(segments):
        relative,=fields("<I",blob,starts+4+4*idx)
        if not relative:
            continue
        start=starts+relative
        require(entries_end<=start and start+22<=imp_off,"out-of-bounds chained segment starts")
        entry_size,page_size,fmt,seg_offset,max_pointer,page_count=fields("<IHHQIH",blob,start)
        require(22+2*page_count<=entry_size and start+entry_size<=imp_off,
                "out-of-bounds chained page start array")
        ranges.append((start,start+entry_size))
        if fmt not in formats or page_size not in (4096,16384) or max_pointer:
            raise Unsupported(f"unsupported chained pointer format or page policy: {fmt}")
        require(chosen is None or chosen==fmt,
                "chained pointer format must be uniform across all segments")
        chosen=fmt
        name,va,vs,fo,fs=seg
        if name in (b"__PAGEZERO",b"__LINKEDIT"):
            raise Unsupported("fixup starts in a segment outside ordinary data")
        require(va>=text[0][1] and va-text[0][1]==seg_offset,
                "chained VM segment offset does not match load commands")
        require(fo%4==0 and (page_count==0 or (page_count-1)*page_size<vs),
                "invalid chained page segment extent")
        for page in range(page_count):
            at,=fields("<H",blob,start+22+2*page)
            if at==0xffff:
                continue
            if at&0x8000:
                raise Unsupported("multi-start chained pages not audited")
            base=page*page_size
            limit=min(page_size,fs-base,vs-base)
            require(at%4==0 and at+8<=limit,"chained word outside page or file-backed segment")
            while True:
                word,=fields("<Q",image,fo+base+at)
                words+=1
                if words>1_000_000:
                    raise Unsupported("chained pointer count exceeds budget")
                if word>>63:
                    ordinal=word&0xffffff
                    require(((word>>32)&0x7ffff)==0,"nonzero reserved chained bind bits")
                    require(ordinal<len(imports),"chained bind import ordinal out of range")
                    refs.add(ordinal)
                else:
                    require(((word>>44)&0x7f)==0,"nonzero reserved chained rebase bits")
                    # Both formats reserve bits 44..50; target low36 means an
                    # unslid preferred address for format 2 and an image offset
                    # for format 6. high8 can carry a top-byte tag. Neither
                    # target resolution nor tagging semantics are certified.
                    rebases+=1
                    tagged_rebases+=bool((word>>36)&0xff)
                step=((word>>51)&0xfff)*4
                if not step:
                    break
                require(step>=8 and at+step+8<=limit,"chain overlaps pointer or crosses page/file bounds")
                at+=step
    require(all(first[1]<=second[0] for first,second in zip(sorted(ranges),sorted(ranges)[1:])),
            "overlapping chained segment start records")
    if chosen is None:
        raise Unsupported("no known on-disk chained segment format observed")
    format_name,target_encoding=formats[chosen]
    return {"format":format_name,"rebase_target_encoding":target_encoding,
            "referenced_import_rows":sorted(refs),"imports":imports,"word_count":words,
            "tagged_rebase_targets":tagged_rebases,"unverified_rebase_targets":rebases}

# Uses the import module's Unsupported, require, take, fields, cstr and leb.
WEAK_LOOKUP_ORDINAL=-3
WEAK_IMPORT_FLAG=0x1
NON_WEAK_DEFINITION_FLAG=0x8

def weak_bind_structure(stream, segments=None, linkedit_index=None):
    """Parse bounded 64-bit classic coalesced targets and strong declarations.

    segments are (vm_size, writable, executable) in load-command order.
    Presence of a strong declaration is not evidence that it won process-wide
    lookup. Successful parsing always leaves runtime coalescing unverified.
    """
    p=0
    segment=None
    offset=0
    name=None
    weak=False
    addend=0
    done=False
    strong=[]
    targets=[]
    reasons=["process-wide weak symbol coalescing is not audited"]
    if segments is None:
        reasons.append("segment mappings unavailable; bind target bounds not audited")
    max_u64=(1<<64)-1

    def advance(delta):
        nonlocal offset
        require(delta<=max_u64-offset,"weak bind offset arithmetic overflows")
        offset+=delta

    def apply():
        require(segment is not None and name is not None,"incomplete coalesced bind target")
        if len(targets)>=100000:
            raise Unsupported("weak bind target count exceeds budget")
        if segments is not None:
            require(segment<len(segments) and (linkedit_index is None or segment<linkedit_index),
                    "weak bind segment does not precede __LINKEDIT")
            size,writable,executable=segments[segment]
            require(offset<=size and 8<=size-offset,"weak bind pointer exceeds segment VM bounds")
            require(writable,"weak bind pointer targets non-writable segment")
            if executable:
                raise Unsupported("executable segment weak pointer bind not audited")
        targets.append({"ordinal":WEAK_LOOKUP_ORDINAL,"symbol":name,"weak_import":weak,
                        "segment":segment,"vm_offset":offset,"pointer_width":8,"addend":addend})

    if len(stream)>16*1024*1024:
        raise Unsupported("weak bind stream exceeds byte budget")
    while p<len(stream):
        op,imm=stream[p]&0xf0,stream[p]&0x0f
        p+=1
        if op==0:
            require(imm==0 and not any(stream[p:]),"invalid weak bind DONE or nonzero trailing bytes")
            done=True
            break
        if op in (0x10,0x20,0x30):
            raise ValueError("unexpected explicit dylib ordinal in coalesced weak_bind stream")
        if op==0x40:
            if imm&~(WEAK_IMPORT_FLAG|NON_WEAK_DEFINITION_FLAG):
                raise Unsupported(f"unsupported coalesced symbol flags {imm:#x}")
            name,p=cstr(stream,p)
            weak=bool(imm&WEAK_IMPORT_FLAG)
            if imm&NON_WEAK_DEFINITION_FLAG:
                if len(strong)>=100000:
                    raise Unsupported("strong declaration count exceeds budget")
                strong.append(name)
        elif op==0x50:
            if imm not in (1,2,3):
                raise ValueError(f"invalid coalesced bind type {imm}")
            if imm!=1:
                raise Unsupported("classic text-relocation weak binds not audited")
        elif op==0x60:
            addend,p=leb(stream,p,True)
        elif op==0x70:
            segment=imm
            offset,p=leb(stream,p)
        elif op==0x80:
            delta,p=leb(stream,p)
            advance(delta)
        elif op in (0x90,0xa0,0xb0,0xc0):
            if op==0xc0:
                count,p=leb(stream,p)
                skip,p=leb(stream,p)
                if count>100000-len(targets):
                    raise Unsupported("weak bind repetition exceeds target budget")
            else:
                count=1
                skip=0
                if op==0xa0:
                    skip,p=leb(stream,p)
                elif op==0xb0:
                    skip=imm*8
            for _ in range(count):
                apply()
                advance(8+skip)
        else:
            raise Unsupported(f"unknown or threaded weak-bind opcode {op:#x}")
    require(done or not stream,"missing coalesced weak bind DONE")
    return {"structure":"checked", "status":"unverified",
            "unverified_reasons":reasons,"strong_declarations":sorted(set(strong)),
            "coalesced_targets":targets}

def weak_bind_structure_image(image):
    """Map the actual weak stream and load-command segments before auditing it."""
    magic,cpu,sub,kind,n,span,_,_=fields("<8I",image)
    if magic!=0xfeedfacf or cpu!=0x0100000c or sub&0xffffff not in (0,1) or kind not in (2,6,8):
        raise Unsupported("requires a thin non-arm64e ARM64 linked Mach-O")
    cmds=take(image,32,span)
    p=0
    parts=[]
    linkedit=[]
    weak_info=None
    for _ in range(n):
        cmd,size=fields("<II",cmds,p)
        require(size>=8 and size%8==0,"invalid weak bind image load command size")
        c=take(cmds,p,size)
        p+=size
        if cmd==0x19:
            name,va,vs,fo,fs,_,initprot,nsects,_=fields("<16s4Q4I",c,8)
            require(size==72+80*nsects,"bad LC_SEGMENT_64 section count")
            require(fs<=vs and fo+fs<=len(image) and va+vs<=1<<64,
                    "invalid weak bind segment mapping")
            if name.rstrip(b"\0")==b"__LINKEDIT":
                linkedit.append((len(parts),fo,fs))
            parts.append((vs,bool(initprot&2),bool(initprot&4)))
        elif cmd in (0x22,0x80000022):
            require(weak_info is None and size==48,"invalid or duplicate classic dyld info")
            weak_info=fields("<II",c,24)
    require(p==len(cmds),"trailing unread image load commands")
    if weak_info is None:
        raise Unsupported("classic dyld info unavailable")
    off,size=weak_info
    if not size:
        return {"structure":"absent","status":"absent","strong_declarations":[],
                "coalesced_targets":[],"unverified_reasons":[]}
    if len(linkedit)!=1:
        raise Unsupported("unambiguous __LINKEDIT mapping unavailable")
    i,start,length=linkedit[0]
    require(start<=off and off+size<=start+length,"weak bind stream outside __LINKEDIT")
    return weak_bind_structure(take(image,off,size),parts,i)


def linked_provider_record(data):
    """Collect one standalone ARM64 dylib's on-disk export trie and aliases.

    Does not unpack the dyld shared cache or infer filesystem install-name
    resolution. A trusted measured inventory must still map paths/providers.
    """
    from hashlib import sha256
    magic,cpu,sub,kind,n,span,flags,_=fields("<8I",data)
    if magic!=0xfeedfacf or cpu!=ARM64 or sub&0xffffff not in (0,1) or kind!=6 or not flags&0x80:
        raise Unsupported("provider extraction requires a thin non-arm64e two-level ARM64 dylib")
    cmds=take(data,32,span)
    p=0
    lib_id=None
    dependencies=[]
    loader_deps=[]
    rpaths=[]
    load_kinds={0xc:"load",0x80000018:"weak",0x8000001f:"reexport",
                0x80000023:"upward",0x20:"lazy"}
    umbrella=[]
    linkedit=[]
    attempts=set()
    targets=[]
    for _ in range(n):
        cmd,size=fields("<II",cmds,p)
        require(size>=8 and size%8==0,"invalid export-provider load command")
        c=take(cmds,p,size)
        p+=size
        if cmd in LD or cmd==0xd:
            off,=fields("<I",c,8)
            require(off>=24,"invalid dylib path offset")
            path=cstr(c,off)[0]
            if cmd==0xd:
                require(lib_id is None,"multiple LC_ID_DYLIB records")
                lib_id=path
            else:
                dependencies.append(path)
                loader_deps.append({"name":path,"kind":load_kinds[cmd]})
                if cmd==0x8000001f:
                    umbrella.append(path)
        elif cmd==0x8000001c:  # LC_RPATH, in command order
            off,=fields("<I",c,8)
            require(off>=12,"invalid LC_RPATH offset in provider")
            rpaths.append(cstr(c,off)[0])
        elif cmd==BUILD_VERSION:
            platform,minimum,_,ntools=fields("<4I",c,8)
            require(size==24+8*ntools and platform>0 and minimum>0,
                    "invalid standalone provider LC_BUILD_VERSION")
            targets.append({"platform":platform,"minimum":minimum})
        elif cmd in (OLDER_MIN,0x25,0x2f,0x30):
            minimum,_=fields("<2I",c,8)
            require(size==16 and minimum>0,"invalid standalone provider LC_VERSION_MIN")
            platform={OLDER_MIN:1,0x25:2,0x2f:3,0x30:4}[cmd]
            targets.append({"platform":platform,"minimum":minimum})
        elif cmd in DYLD_INFO:
            require(size==48,"invalid classic dyld-info length in provider")
            offset,length=fields("<II",c,40)
            if length:
                attempts.add((offset,length))
        elif cmd==0x80000033:
            require(size==16,"invalid LC_DYLD_EXPORTS_TRIE length")
            offset,length=fields("<II",c,8)
            if length:
                attempts.add((offset,length))
        elif cmd==0x19:
            name,va,vs,fo,fs,_,_,nsects,_=fields("<16s4Q4I",c,8)
            require(size==72+80*nsects and fs<=vs and fo+fs<=len(data) and va+vs<=1<<64,
                    "invalid segment while extracting provider metadata")
            if name.rstrip(b"\0")==b"__LINKEDIT":
                linkedit.append((fo,fs))
    require(p==len(cmds),"trailing unread provider load commands")
    require(lib_id is not None,"linked dylib has no LC_ID_DYLIB")
    if len(targets)>1:
        raise Unsupported("multiple standalone provider deployment targets not modeled")
    if not attempts:
        raise Unsupported("provider has no export trie; legacy symbol-table fallback not audited")
    if len(attempts)!=1 or len(linkedit)!=1:
        raise Unsupported("conflicting export-trie extents or ambiguous __LINKEDIT mapping")
    offset,length=next(iter(attempts))
    start,size=linkedit[0]
    require(start<=offset and offset+length<=start+size,"provider export trie outside __LINKEDIT")
    direct,aliases,flags=decode_export_trie(take(data,offset,length),dependencies)
    return {"install_name":lib_id,"sha256":sha256(data).hexdigest(),"complete":True,
            "exports":sorted(direct),"reexports":aliases,"reexport_libraries":umbrella,
            "export_attributes":flags,
            "deployment_target":targets[0] if targets else None,
            "loader_metadata":{"dependencies":loader_deps,"rpaths":rpaths}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--exports",type=Path)
    mode.add_argument("--emit-linked-provider",action="store_true",
                      help="extract standalone dylib export metadata; do not grant an ABI verdict")
    args=p.parse_args()
    try:
        if args.emit_linked_provider:
            report={"status":"export_record_extracted",
                    "provider_record":linked_provider_record(args.image.read_bytes())}
        else:
            report=audit(args.image.read_bytes(),json.loads(args.exports.read_text()))
    except Unsupported as e:
        report={"status":"unverified","unverified_reasons":[str(e)]}
    except (ValueError,OSError,TypeError,KeyError) as e:
        report={"status":"fail","error":str(e)}
    print(json.dumps(report,indent=2,sort_keys=True))
    return {"pass_import_slice":0,"export_record_extracted":0,"fail":1,"unverified":2}[report["status"]]

if __name__=="__main__":
    raise SystemExit(main())
