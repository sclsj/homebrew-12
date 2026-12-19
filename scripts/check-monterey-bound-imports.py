#!/usr/bin/env python3
"""Bind Mach-O import ordinals to a pinned loader graph and measured export DB."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

def module(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    obj=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj

macho=module("check-monterey-imports")
graph=module("check-monterey-loader-graph")
identities=graph.identities

class Unverified(ValueError):
    pass

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def digest(s):
    return isinstance(s,str) and re.fullmatch(r"[0-9a-f]{64}",s) is not None

def unique_json(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,f"duplicate JSON key: {k}")
        d[k]=v
    return d

def read_pinned(path,pin):
    with path.open("rb") as fp:
        raw=fp.read(64*1024*1024+1)
    need(len(raw)<=64*1024*1024 and digest(pin) and hashlib.sha256(raw).hexdigest()==pin,
         "independently pinned JSON digest mismatch")
    return json.loads(raw,object_pairs_hook=unique_json)

def edge_index(edges):
    index={}
    for edge in edges:
        key=(edge["loader"],edge["ordinal"])
        # The graph may visit one dylib under more than one inherited state.
        # Equivalent resolutions can be deduplicated, conflicting ones cannot.
        value={k:edge.get(k) for k in ("name","kind","provider","sha256","provider_identity","weak_missing")}
        if key in index and index[key]!=value:
            raise Unverified(f"ambiguous bound ordinal {key[1]} for {key[0]}")
        index[key]=value
    return index

def bound_audit(image,inventory,export_db,*,require_standalone_targets=False):
    need(export_db.get("schema")==1 and isinstance(export_db.get("providers"),dict),
         "invalid measured export database")
    root=inventory["root"]
    declared=inventory["images"][root]
    measured=graph.macho_load_metadata(image)
    need(measured["type"]=="executable" and
         measured["sha256"]==declared.get("sha256")==inventory.get("expected_root_sha256"),
         "actual executable digest differs from pinned graph root")
    pin_deps=declared.get("dependencies",[])
    need([{"name":d["name"],"kind":d["kind"]} for d in pin_deps]==measured["dependencies"] and
         declared.get("rpaths",[])==measured["rpaths"],
         "actual root load-command ordinals/runpaths differ from pinned inventory")
    g=graph.audit(inventory)
    if g["status"]!="pass_loader_slice":
        return {"status":"fail" if g["status"]=="fail" else "unverified",
                "missing_mandatory":[],"missing_weak":[],"verified_imports":[],
                "errors":g.get("errors",[]),
                "unverified_reasons":g.get("unverified_reasons",[]),
                "loader_status":g["status"]}
    edges=edge_index(g["edges"])
    names,imports,encodings,gaps=macho.parse(image)
    need(names==[d["name"] for d in measured["dependencies"]],
         "import parser and loader metadata disagree on root ordinals")
    providers=export_db["providers"]
    images=inventory["images"]
    errors,missing,weak_missing,verified=[],[],[],[]

    def declared_loader_metadata(path):
        return {"dependencies":[{"name":d["name"],"kind":d["kind"]}
                                  for d in images[path].get("dependencies",[])],
                "rpaths":images[path].get("rpaths",[])}

    validated_cache={}
    def lookup_record(path,selected):
        record=providers.get(path)
        if not isinstance(record,dict) or record.get("complete") is not True:
            raise Unverified(f"no complete export record for selected provider {path}")
        if selected["kind"]==identities.CACHE:
            old=validated_cache.get(path)
            if old is not None and old==selected:
                return record
            if (record.get("source_kind")!=identities.CACHE or "sha256" in record or
                not digest(record.get("export_trie_sha256")) or
                not digest(record.get("load_commands_sha256"))):
                raise Unverified(f"typed cache export record missing or impersonates a standalone file: {path}")
            actual=identities.from_cache_record(record,export_db.get("provenance"))
            if actual!=selected:
                raise ValueError(f"cache provenance differs from bound provider: {path}")
            if record.get("loader_metadata")!=declared_loader_metadata(path):
                raise Unverified(f"cached image load metadata differs from pinned graph: {path}")
            validated_cache[path]=selected
            return record
        if (record.get("source_kind")==identities.CACHE or "export_trie_sha256" in record or
            "load_commands_sha256" in record):
            raise Unverified(f"cached image cannot substitute a pinned standalone provider: {path}")
        if not digest(record.get("sha256")):
            raise Unverified(f"no full-image digest witness for export record {path}")
        if record["sha256"]!=selected["sha256"]:
            raise ValueError(f"export record hash differs from selected provider: {path}")
        return record

    standalone_targets={}
    without_target=set()
    checked=set()
    for edge in edges.values():
        selected=edge.get("provider_identity")
        if selected and selected["kind"]==identities.CACHE:
            try:
                lookup_record(edge["provider"],selected)
            except Unverified as e:
                gaps.append(str(e))
            except ValueError as e:
                errors.append(str(e))

        if not selected or selected["kind"]!=identities.FILE:
            continue
        path=edge["provider"]
        if path in checked:
            continue
        checked.add(path)
        record=providers.get(path)
        if not isinstance(record,dict) or "deployment_target" not in record:
            without_target.add(path)
            if require_standalone_targets:
                gaps.append(f"no measured standalone provider deployment target: {path}")
            continue
        try:
            record=lookup_record(path,selected)
            if require_standalone_targets and record.get("loader_metadata")!=declared_loader_metadata(path):
                raise Unverified(f"standalone deployment coverage needs matching measured loader metadata: {path}")
            target=record["deployment_target"]
            if target is None:
                without_target.add(path)
                raise Unverified(f"no declared standalone provider deployment target: {path}")
            need(isinstance(target,dict) and set(target)=={"platform","minimum"} and
                 all(type(v) is int and 0<v<=0xffffffff for v in target.values()),
                 f"invalid standalone provider deployment target record: {path}")
            standalone_targets[path]=target
            need(target["platform"]==1 and target["minimum"]<=macho.MAC12,
                 f"standalone provider does not declare a macOS 12.0-compatible deployment target: {path}")
        except Unverified as e:
            gaps.append(str(e))
        except ValueError as e:
            errors.append(str(e))

    def by_name(path,name,kind=None):
        commands=images[path].get("dependencies",[])
        hits=[i for i,command in enumerate(commands,1) if command["name"]==name and
              (kind is None or command["kind"]==kind)]
        if len(hits)!=1 or (path,hits[0]) not in edges:
            raise Unverified(f"re-export target {name!r} is unbound or has ambiguous ordinals in {path}")
        return edges[path,hits[0]]

    def resolve(path,identity,symbol,seen,budget):
        if (path,symbol) in seen:
            raise Unverified(f"bound re-export cycle: {path}: {symbol}")
        if len(seen)>=128 or not budget[0]:
            raise Unverified("bound re-export lookup exceeds traversal budget")
        budget[0]-=1
        rec=lookup_record(path,identity)
        exports,aliases,umbrellas=rec.get("exports"),rec.get("reexports",{}),rec.get("reexport_libraries",[])
        if not isinstance(exports,list) or not isinstance(aliases,dict) or not isinstance(umbrellas,list):
            raise Unverified(f"invalid export record structure: {path}")
        next_seen=seen+((path,symbol),)
        current={"provider":path,"provider_identity":identity,"symbol":symbol}
        if identity["kind"]==identities.FILE:
            current["sha256"]=identity["sha256"]

        def require_measured_reexport_loader():
            # Legacy standalone records can witness a direct export from
            # matching bytes, but not a traversal through an unmeasured
            # provider runpath or dependency declaration.
            if identity["kind"]==identities.FILE and rec.get("loader_metadata")!=declared_loader_metadata(path):
                raise Unverified(f"standalone re-export loader metadata missing or differs from pinned graph: {path}")

        def follow(edge,sym):
            if not edge.get("provider"):
                raise Unverified(f"weak or unresolved re-export target in {path}")
            found=resolve(edge["provider"],edge["provider_identity"],sym,next_seen,budget)
            if found is not None:
                found["path"].insert(0,current)
            return found

        if symbol in aliases:
            if symbol in exports:
                raise Unverified(f"direct and aliased export conflict: {path}: {symbol}")
            target=aliases[symbol]
            if not isinstance(target,dict) or not isinstance(target.get("library"),str):
                raise Unverified(f"invalid explicit re-export declaration: {path}")
            target_symbol=target.get("symbol",symbol)
            if not isinstance(target_symbol,str) or not target_symbol:
                raise Unverified(f"invalid explicit re-export symbol: {path}")
            require_measured_reexport_loader()
            return follow(by_name(path,target["library"]),target_symbol)
        if symbol in exports:
            return {**current,"path":[current]}
        # Do not declare a symbol missing by silently ignoring actual umbrella edges.
        declared_umbrella=[x["name"] for x in images[path].get("dependencies",[])
                           if x["kind"]=="reexport"]
        if umbrellas!=declared_umbrella:
            raise Unverified(f"export record and bound graph disagree on ordered umbrella loads: {path}")
        if umbrellas:
            require_measured_reexport_loader()
        for name in umbrellas:
            match=follow(by_name(path,name,"reexport"),symbol)
            if match is not None:
                return match
        return None

    for ordinal,symbol,weak in imports:
        if ordinal<=0:
            gaps.append(f"unsupported special ordinal {ordinal}: {symbol}")
            continue
        if ordinal>len(names):
            errors.append(f"invalid ordinal {ordinal}: {symbol}")
            continue
        selected=edges.get((root,ordinal))
        if not selected or selected.get("name")!=names[ordinal-1]:
            gaps.append(f"unmapped root ordinal {ordinal}: {symbol}")
            continue
        if selected.get("weak_missing") and weak:
            weak_missing.append({"ordinal":ordinal,"name":selected["name"],
                                 "symbol":symbol,"provider":None})
            continue
        if not selected.get("provider"):
            gaps.append(f"provider absent for root ordinal {ordinal}: {symbol}")
            continue
        path,identity=selected["provider"],selected["provider_identity"]
        try:
            terminal=resolve(path,identity,symbol,(),[50000])
        except Unverified as e:
            gaps.append(str(e))
            continue
        except ValueError as e:
            errors.append(str(e))
            continue
        witness={"ordinal":ordinal,"name":selected["name"],"symbol":symbol,"weak":weak,
                 "selected_provider":path,"selected_identity":identity}
        if identity["kind"]==identities.FILE:
            witness["selected_sha256"]=identity["sha256"]
        if terminal is not None:
            verified.append({**witness,"resolved_export":terminal})
        else:
            (weak_missing if weak else missing).append(witness)
    return {"status":"fail" if errors or missing else "unverified" if gaps else "pass_bound_import_slice",
            "encodings":encodings,"loader_status":g["status"],"verified_imports":verified,
            "missing_mandatory":missing,"missing_weak":weak_missing,"errors":sorted(set(errors)),
            "unverified_reasons":sorted(set(gaps)),
            "standalone_deployment_targets":standalone_targets,
            "unmeasured_standalone_deployment_targets":sorted(without_target),
            "scope":"independently pinned, declared executable-root loader graph and "
                    "full-image export records only; no runtime or whole Monterey ABI claim"}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    p.add_argument("--inventory",required=True,type=Path)
    p.add_argument("--inventory-sha256",required=True)
    p.add_argument("--exports",required=True,type=Path)
    p.add_argument("--exports-sha256",required=True)
    p.add_argument("--require-standalone-targets",action="store_true",
                   help="leave the slice unverified unless all selected standalone providers have measured targets")
    args=p.parse_args()
    try:
        with args.image.open("rb") as fp:
            image=fp.read(256*1024*1024+1)
        if len(image)>256*1024*1024:
            raise Unverified("executable exceeds byte budget")
        r=bound_audit(image,read_pinned(args.inventory,args.inventory_sha256),
                      read_pinned(args.exports,args.exports_sha256),
                      require_standalone_targets=args.require_standalone_targets)
    except (Unverified,graph.Unsupported,macho.Unsupported) as e:
        r={"status":"unverified","unverified_reasons":[str(e)]}
    except (ValueError,KeyError,TypeError,AttributeError,OSError,RecursionError) as e:
        r={"status":"fail","errors":[str(e)]}
    print(json.dumps(r,indent=2,sort_keys=True))
    return {"pass_bound_import_slice":0,"fail":1,"unverified":2}[r["status"]]

if __name__=="__main__":
    raise SystemExit(main())
