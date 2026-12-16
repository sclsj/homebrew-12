#!/usr/bin/env python3
"""Audit a declared macOS loader graph, not arbitrary dyld runtime state."""
import argparse
import hashlib
import importlib.util
import json
import posixpath
import re
from pathlib import Path

identity_spec=importlib.util.spec_from_file_location(
    "monterey_provider_identity",Path(__file__).with_name("monterey-provider-identity.py"))
identities=importlib.util.module_from_spec(identity_spec)
identity_spec.loader.exec_module(identities)

SHA=re.compile(r"[0-9a-f]{64}")
MAX_NODES=50000
MAX_RPATHS=256
MAX_EDGES=250000

class Unsupported(ValueError):
    pass

def need(ok,message):
    if not ok:
        raise ValueError(message)

def label(x):
    need(isinstance(x,str) and 0<len(x)<=4096 and
         not any(ord(ch)<32 or ord(ch)==127 for ch in x),"invalid path text")
    return x

def canon(path):
    label(path)
    if not path.startswith("/") or "//" in path:
        raise Unsupported(f"non-absolute or ambiguous path spelling: {path}")
    result=[]
    for part in path.split("/")[1:]:
        if part==".." and not result:
            raise Unsupported(f"path escapes declared virtual root: {path}")
        if part=="..":
            result.pop()
        elif part not in (".",""):
            result.append(part)
    return "/"+"/".join(result)

def substitute(s,loader,exe):
    label(s)
    for token,base in (("@loader_path",loader),("@executable_path",exe)):
        if s==token:
            return posixpath.dirname(base)
        if s.startswith(token+"/"):
            tail=s[len(token)+1:]
            if not tail or tail.startswith("/"):
                raise Unsupported(f"ambiguous relative path token: {s}")
            return canon(posixpath.dirname(base).rstrip("/")+"/"+tail)
    if s.startswith("/"):
        return canon(s)
    raise Unsupported(f"unsupported relative path or token: {s}")

def list_field(source,key):
    value=source.get(key,[])
    need(isinstance(value,list),f"{key} is not a list")
    return value

def secure_digest(x):
    return isinstance(x,str) and SHA.fullmatch(x) is not None

def decode_inventory(data):
    need(isinstance(data,dict) and data.get("schema")==1,"invalid inventory")
    need(data.get("namespace")=="two-level","requires a two-level loader namespace")
    images=data.get("images")
    need(isinstance(images,dict) and 0<len(images)<=MAX_NODES,"invalid image inventory size")
    need(type(data.get("inventory_complete")) is bool,"inventory completeness must be declared")
    for path,img in images.items():
        need(canon(path)==path and path!="/" and not path.endswith("/"),f"noncanonical inventory path: {path}")
        need(isinstance(img,dict),f"invalid image inventory record: {path}")
        identities.inventory_identity(img,path)
        need(img.get("type") in ("executable","dylib"),f"unsupported image type: {path}")
        need(len(list_field(img,"rpaths"))<=MAX_RPATHS,f"too many rpaths: {path}")
        if "path_kind" in img and img["path_kind"] not in ("regular","unresolved-alias","system-cache"):
            raise Unsupported(f"unsupported physical path model at {path}")
    return images


MAX_INHERITED_RPATH_FRAMES=32
MAX_CHAIN_DEPTH=128
MAX_LOADER_CONTEXTS=50000
MAX_RESOLVED_CANDIDATES=1024
MAX_CANDIDATE_RECORDS=200000

def ordered_candidates(name,img,loader,exe,inherited):
    label(name)
    if name.startswith("@rpath/"):
        suffix=name[len("@rpath/"):]
        if not suffix or suffix.startswith("/"):
            raise Unsupported(f"ambiguous @rpath suffix: {name}")
        if ".." in suffix.split("/"):
            raise Unsupported(f"@rpath suffix traverses parent directories: {name}")
        result=[]
        seen=set()
        # dyld-955 Loader::forEachResolvedAtPathVar visits the current
        # loader first, then walks the loading ancestors back toward main.
        # @loader_path in each LC_RPATH belongs to its declaring image.
        for owner,raw_paths in ((loader,list_field(img,"rpaths")),*inherited):
            for raw in raw_paths:
                root=substitute(raw,owner,exe)
                path=canon(root.rstrip("/")+"/"+suffix)
                if path not in seen:
                    if len(result)>=MAX_RESOLVED_CANDIDATES:
                        raise Unsupported("expanded run-path candidate budget exceeded")
                    seen.add(path)
                    result.append(path)
        return result
    return [substitute(name,loader,exe)]

def audit(data):
    images=decode_inventory(data)
    root=canon(data["root"])
    need(root==data["root"] and root in images and images[root]["type"]=="executable",
         "root must be a declared canonical executable path")
    need(secure_digest(data.get("expected_root_sha256")),"missing expected root digest")
    if images[root].get("sha256")!=data["expected_root_sha256"]:
        return {"status":"fail","errors":[f"hash mismatch: {root}"],"edges":[],
                "unverified_reasons":[]}
    complete=data.get("inventory_complete") is True
    edges,pending_failures,unknown=[],[],[]
    by_ordinal,by_spelling={},{}
    todo=[(root,(),())]
    scheduled={(root,())}
    states=set()
    candidate_records=0
    while todo:
        path,inherited,ancestors=todo.pop()
        states.add((path,inherited))
        img=images[path]
        if img.get("path_kind")=="unresolved-alias":
            unknown.append(f"{path}: symlink/alias path not physically resolved")
            continue
        raw_rpaths=tuple(list_field(img,"rpaths"))
        for raw in raw_rpaths:
            label(raw)  # Put only validated, hashable spellings in context keys.
        dependencies=list_field(img,"dependencies")
        lineage=ancestors+(path,)
        if len(dependencies)>MAX_EDGES-len(edges):
            raise Unsupported("dependency-edge budget exceeded")
        for index,dep in enumerate(dependencies,1):
            need(isinstance(dep,dict),"invalid load command")
            name=label(dep.get("name"))
            kind=dep.get("kind")
            key=(path,index)
            e={"loader":path,"ordinal":index,"name":name,"kind":kind}
            if name.startswith("@rpath/"):
                e["runpath_owners"]=[owner for owner,paths in ((path,raw_rpaths),*inherited) if paths]
            edges.append(e)
            if kind not in ("load","weak","reexport"):
                unknown.append(f"{path} {name}: unsupported load kind {kind}")
                continue
            try:
                candidates=ordered_candidates(name,img,path,root,inherited)
            except Unsupported as ex:
                unknown.append(f"{path} {name}: {ex}")
                continue
            candidate_records+=len(candidates)
            if candidate_records>MAX_CANDIDATE_RECORDS:
                raise Unsupported("total run-path candidate record budget exceeded")
            e["candidates"]=candidates
            hits=[p for p in candidates if p in images]
            if not hits:
                if not complete:
                    unknown.append(f"{path} {name}: absent in incomplete inventory")
                else:
                    by_ordinal.setdefault(key,set()).add(None)
                    if name.startswith("@rpath/"):
                        by_spelling.setdefault(name,{})[key]=by_ordinal[key]
                    if kind=="weak":
                        e["weak_missing"]=True
                    else:
                        pending_failures.append((key,f"{path} {name}: mandatory provider absent"))
                continue
            provider=hits[0]
            if not complete and candidates[0]!=provider:
                unknown.append(f"{path} {name}: earlier unbound @rpath candidate may shadow provider")
                continue
            by_ordinal.setdefault(key,set()).add(provider)
            if name.startswith("@rpath/"):
                by_spelling.setdefault(name,{})[key]=by_ordinal[key]
            target=images[provider]
            identity=identities.inventory_identity(target,provider)
            e.update(provider=provider,provider_identity=identity,shadowed=hits[1:])
            if identity["kind"]==identities.FILE:
                e["sha256"]=identity["sha256"]
            if target.get("path_kind")=="unresolved-alias":
                unknown.append(f"{path} {name}: unresolved alias at {provider}")
                continue
            if target["type"]!="dylib":
                pending_failures.append((key,f"{path} {name}: first candidate is not a dylib"))
                continue
            expected=identities.expected_identity(dep)
            if expected is None:
                unknown.append(f"{path} {name}: missing expected provider hash or typed cache identity")
                continue
            if identity["kind"]!=expected["kind"]:
                pending_failures.append((key,f"{path} {name}: expected provider type differs at {provider}"))
                continue
            if identity["kind"]==identities.CACHE and (
                data.get("system_cache_policy")!=identities.CACHE_POLICY or
                name!=provider or not identities.system_path(name)
            ):
                unknown.append(f"{path} {name}: system cache requires explicit direct absolute selection; "
                               "no runpath or disk fallback is inferred")
                continue
            if identity!=expected:
                detail="hash" if identity["kind"]==identities.FILE else "typed cache identity"
                pending_failures.append((key,f"{path} {name}: first candidate {detail} mismatch at {provider}"))
                continue
            if provider in lineage:
                cycle=lineage[lineage.index(provider):]
                if any(images[node].get("rpaths") for node in cycle):
                    unknown.append(f"{path} {name}: cyclic inherited run-path context not inferred")
                continue
            child_stack=((path,raw_rpaths),*inherited) if raw_rpaths else inherited
            child=(provider,child_stack)
            if len(child_stack)>MAX_INHERITED_RPATH_FRAMES or len(lineage)>=MAX_CHAIN_DEPTH:
                unknown.append(f"{path} {name}: inherited run-path/loader-chain budget exceeded")
                continue
            if child not in scheduled:
                if len(scheduled)>=MAX_LOADER_CONTEXTS:
                    raise Unsupported("loader context budget exceeded")
                scheduled.add(child)
                todo.append((provider,child_stack,lineage))
    ambiguous=set()
    for key,options in by_ordinal.items():
        if len(options)>1:
            ambiguous.add(key)
            unknown.append(f"{key[0]} ordinal {key[1]}: ambiguous provider across inherited run-path contexts")
    for raw,choices in by_spelling.items():
        # dyld's previously loaded image behavior is intentionally not simulated.
        providers={p for options in choices.values() for p in options if p is not None}
        missing=any(None in options for options in choices.values())
        if len(providers)>1 or (providers and missing):
            ambiguous.update(choices)
            unknown.append(f"{raw}: different provider outcomes across loaders; process load-order reuse not inferred")
    failures=[message for key,message in pending_failures if key not in ambiguous]
    if not complete:
        unknown.append("virtual inventory is declared incomplete")
    return {"status":"fail" if failures else "unverified" if unknown else "pass_loader_slice",
            "errors":sorted(set(failures)),"unverified_reasons":sorted(set(unknown)),
            "edges":edges,"visited_states":len(states),
            "scope":"bounded ordinary inherited runpaths in a declared graph only; no dyld execution, "
                    "physical symlink resolution, shared-cache fallback, process load-order reuse, or runtime dlopen"}



def unique_object(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,f"duplicate JSON key {k}")
        d[k]=v
    return d


def macho_load_metadata(data):
    """Build a loader-inventory record from one thin, two-level ARM64 image.

    Resolver hash pins are a separate trusted input: this extracts each ordered
    load command without claiming which existing filesystem object it resolves.
    """
    import struct
    def pack(fmt, offset, limit):
        n=struct.calcsize(fmt)
        need(0<=offset<=limit and n<=limit-offset,"truncated Mach-O load metadata")
        return struct.unpack_from(fmt,data,offset)
    magic,cpu,sub,kind,n,span,flags,_=pack("<8I",0,len(data))
    if magic!=0xfeedfacf or cpu!=0x0100000c or sub&0xffffff not in (0,1):
        raise Unsupported("requires thin arm64 Mach-O loader metadata")
    if kind not in (2,6) or not flags&0x80:
        raise Unsupported("requires executable or dylib with a two-level namespace")
    need(span<=len(data)-32,"truncated Mach-O command bytes")
    end=32+span
    p=32
    rpaths,deps=[],[]
    install_name=None
    commands={0xc:"load",0x80000018:"weak",0x8000001f:"reexport",
              0x80000023:"upward",0x20:"lazy"}
    for _ in range(n):
        cmd,size=pack("<II",p,end)
        need(size>=8 and size%8==0 and p+size<=end,"invalid Mach-O command size")
        if kind==2 and cmd==0x27:  # LC_DYLD_ENVIRONMENT
            raise Unsupported("LC_DYLD_ENVIRONMENT executable path overrides not verified")
        if cmd in commands or cmd in (0xd,0x8000001c):
            off,=pack("<I",p+8,p+size)
            minimum=12 if cmd==0x8000001c else 24
            need(minimum<=off<size,"invalid Mach-O path offset")
            limit=data.find(b"\0",p+off,p+size)
            need(limit>p+off,"empty or unterminated Mach-O path")
            try:
                path=label(data[p+off:limit].decode("utf-8"))
            except UnicodeDecodeError as e:
                raise Unsupported("non-UTF-8 Mach-O path cannot be represented") from e
            if cmd==0x8000001c:
                rpaths.append(path)
            elif cmd==0xd:
                need(install_name is None and kind==6,"unexpected duplicate LC_ID_DYLIB")
                install_name=path
            else:
                deps.append({"name":path,"kind":commands[cmd]})
        p+=size
    need(p==end,"unparsed Mach-O command bytes")
    if kind==6:
        need(install_name is not None,"MH_DYLIB lacks LC_ID_DYLIB")
    return {"type":"executable" if kind==2 else "dylib",
            "sha256":hashlib.sha256(data).hexdigest(),"dependencies":deps,
            "rpaths":rpaths,"install_name":install_name}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory",type=Path)
    p.add_argument("--inventory-sha256",required=True)
    args=p.parse_args()
    try:
        with args.inventory.open("rb") as f:
            blob=f.read(64*1024*1024+1)
        if len(blob)>64*1024*1024:
            raise Unsupported("inventory exceeds byte budget")
        need(secure_digest(args.inventory_sha256) and
             hashlib.sha256(blob).hexdigest()==args.inventory_sha256,
             "inventory does not match the caller's independently pinned digest")
        report=audit(json.loads(blob,object_pairs_hook=unique_object))
    except Unsupported as e:
        report={"status":"unverified","unverified_reasons":[str(e)]}
    except (ValueError,OSError,KeyError,TypeError,RecursionError) as e:
        report={"status":"fail","errors":[str(e)]}
    print(json.dumps(report,sort_keys=True,indent=2))
    return {"pass_loader_slice":0,"fail":1,"unverified":2}[report["status"]]

if __name__=="__main__":
    raise SystemExit(main())
