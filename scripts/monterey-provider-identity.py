#!/usr/bin/env python3
"""Identity types for a declared Monterey loader graph, not runtime resolution."""
import re
from pathlib import PurePosixPath

CACHE="monterey-dyld-cache-image-v1"
FILE="standalone-mach-o-v1"
CACHE_POLICY="declared-direct-absolute-system-cache-only"

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def hex_digest(s,n=64):
    return isinstance(s,str) and bool(re.fullmatch(fr"[0-9a-f]{{{n}}}",s))

def system_path(s):
    return (isinstance(s,str) and s.startswith(("/usr/lib/","/System/Library/")) and
            "//" not in s and ".." not in s.split("/") and str(PurePosixPath(s))==s and
            not any(ord(c)<32 or ord(c)==127 for c in s))

def cache_identity(value):
    keys={"kind","arch","layout","os_version","declared_os_build","files",
          "install_name","export_trie_sha256","load_commands_sha256"}
    need(isinstance(value,dict) and value.keys()==keys and value["kind"]==CACHE,
         "invalid typed cache provider identity")
    need(value["arch"] in ("arm64","arm64e") and
         value["layout"]=="apple-dyld-955-subcache-v1","unsupported cache architecture/layout")
    need(isinstance(value["os_version"],str) and
         re.fullmatch(r"12\.[0-9]{1,3}\.[0-9]{1,3}",value["os_version"]) and
         all(int(p)<256 for p in value["os_version"].split(".")), "invalid Monterey packed version")
    need(isinstance(value["declared_os_build"],str) and
         re.fullmatch(r"21[A-Z][0-9]{1,5}[a-z]?",value["declared_os_build"]),
         "invalid declared Monterey build")
    need(system_path(value["install_name"]) and hex_digest(value["export_trie_sha256"]) and
         hex_digest(value["load_commands_sha256"]),"invalid cached image name or export/load-command witness")
    files=value["files"]
    need(isinstance(files,list) and 1<=len(files)<=64,"invalid cache part list")
    names=set()
    uuids=set()
    for f in files:
        need(isinstance(f,dict) and f.keys()=={"name","uuid","sha256"} and
             isinstance(f["name"],str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}",f["name"]) and
             hex_digest(f["uuid"],32) and hex_digest(f["sha256"]),"invalid cache part witness")
        need(f["name"] not in names and f["uuid"] not in uuids,"duplicate cache part name or UUID")
        names.add(f["name"])
        uuids.add(f["uuid"])
    return {**value,"files":[dict(f) for f in files]}

def from_cache_record(record,provenance):
    pkeys=("arch","layout","os_version","declared_os_build","files")
    need(isinstance(provenance,dict) and all(k in provenance for k in pkeys),
         "missing typed Monterey cache provenance")
    need(isinstance(record,dict) and record.get("source_kind")==CACHE and "sha256" not in record,
         "cached provider must not claim a standalone image digest")
    return cache_identity({"kind":CACHE,**{k:provenance[k] for k in pkeys},
                           **{k:record.get(k) for k in ("install_name","export_trie_sha256",
                                                       "load_commands_sha256")}})

def inventory_identity(record,path):
    if "cache_identity" in record:
        value=cache_identity(record["cache_identity"])
        need("sha256" not in record and path==value["install_name"] and
             record.get("type")=="dylib" and record.get("path_kind")=="system-cache",
             "typed cache image may only bind its own exact absolute system path")
        return value
    need(record.get("path_kind")!="system-cache" and hex_digest(record.get("sha256")),
         "missing measured standalone image digest or typed cache provider")
    return {"kind":FILE,"sha256":record["sha256"]}

def expected_identity(dependency):
    if "expected_cache_identity" in dependency:
        need("expected_sha256" not in dependency,"conflicting cache versus standalone dependency pins")
        return cache_identity(dependency["expected_cache_identity"])
    if "expected_sha256" in dependency:
        need(hex_digest(dependency["expected_sha256"]),"invalid expected standalone image digest")
        return {"kind":FILE,"sha256":dependency["expected_sha256"]}
    return None
