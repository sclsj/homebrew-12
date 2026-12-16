#!/usr/bin/env python3
"""Check real linker-produced weak bind ordinals through a re-exporting dylib."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

SYSTEM="/usr/lib/libSystem.B.dylib"
REQUIRED="_fixture_required"
OPTIONAL="_fixture_optional"

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def import_checker():
    spec=importlib.util.spec_from_file_location("monterey_imports",
        Path(__file__).resolve().parents[1]/"scripts/check-monterey-imports.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def verify(tool,consumer,umbrella,leaf,umbrella_name,leaf_name):
    need(umbrella_name.startswith("/") and leaf_name.startswith("/") and umbrella_name!=leaf_name,
         "fixture install names must be distinct absolute paths")
    walk=tool.chained_bind_walk(consumer)  # No unverified-format/classic fallback.
    need(walk["format"] in ("DYLD_CHAINED_PTR_64","DYLD_CHAINED_PTR_64_OFFSET"),
         "Apple linker emitted an unsupported chained fixup format")
    libs,imports,encodings,_=tool.parse(consumer)
    need(encodings==["chained"] and set(libs) in ({umbrella_name},{umbrella_name,SYSTEM}) and
         len(libs)==len(set(libs)),
         f"unexpected linked libraries/encoding: {libs}, {encodings}")
    ordinal=libs.index(umbrella_name)+1
    expected={(ordinal,REQUIRED,False),(ordinal,OPTIONAL,True)}
    need(set(imports)==expected and
         {tuple(walk["imports"][i]) for i in walk["referenced_import_rows"]}==expected,
         f"expected required and weak rows on umbrella ordinal {ordinal}; got {imports}")

    u=tool.linked_provider_record(umbrella)
    l=tool.linked_provider_record(leaf)
    need(u["install_name"]==umbrella_name and l["install_name"]==leaf_name and
         u["sha256"]==hashlib.sha256(umbrella).hexdigest() and
         l["sha256"]==hashlib.sha256(leaf).hexdigest(),
         "measured provider install names or SHA-256 do not match")
    need(u["reexport_libraries"]==[leaf_name],"linker omitted expected LC_REEXPORT_DYLIB edge")
    need({REQUIRED,OPTIONAL}<=set(l["exports"]) and
         not ({REQUIRED,OPTIONAL}&set(u["exports"])),
         "fixture symbol exports did not come solely from the measured leaf")
    database={"schema":1,"providers":{umbrella_name:u,leaf_name:l}}
    before=hashlib.sha256(consumer).hexdigest()

    def witness(report,symbol,weak):
        results=[x for x in report["verified_imports"] if x["symbol"]==symbol]
        need(len(results)==1,"missing or duplicate verified import: "+symbol)
        r=results[0]
        terminal=r.get("resolved_export",{})
        need(r["provider"]==umbrella_name and r["ordinal"]==ordinal and r["weak"] is weak and
             terminal.get("library")==leaf_name and terminal.get("symbol")==symbol and
             [x["library"] for x in terminal.get("path",[])]==[umbrella_name,leaf_name],
             "wrong source ordinal or terminal re-export provider: "+symbol)

    allowed={f"{walk['format']} chain traversal checked; rebase targets and runtime pointer semantics not certified"}
    if SYSTEM in libs:
        # No libSystem imports occur in this fixture. Do not pretend to have
        # a complete system export record simply to remove this expected gap.
        allowed.add(f"missing complete provider record: {SYSTEM}")
    good=tool.audit(consumer,database)
    need(good["status"]=="unverified" and not good["missing_mandatory"] and
         not good["missing_weak"] and set(good["unverified_reasons"])==allowed,
         "positive fixture has unexpected import errors or evidence gaps")
    witness(good,REQUIRED,False)
    witness(good,OPTIONAL,True)

    weak_missing=copy.deepcopy(database)
    weak_missing["providers"][leaf_name]["exports"].remove(OPTIONAL)
    weak=tool.audit(consumer,weak_missing)
    need(weak["status"]=="unverified" and not weak["missing_mandatory"] and
         weak["missing_weak"]==[f"{umbrella_name}: {OPTIONAL}"] and
         set(weak["unverified_reasons"])==allowed,
         "missing weak re-export was not distinctly classified")
    witness(weak,REQUIRED,False)

    required_missing=copy.deepcopy(database)
    required_missing["providers"][leaf_name]["exports"].remove(REQUIRED)
    required=tool.audit(consumer,required_missing)
    need(required["status"]=="fail" and required["missing_mandatory"]==[f"{umbrella_name}: {REQUIRED}"] and
         not required["missing_weak"],"missing required re-export did not fail on its original ordinal")
    witness(required,OPTIONAL,True)
    need(hashlib.sha256(consumer).hexdigest()==before,"fixture unexpectedly mutated consumer bytes")
    return {
        "status":"apple_linker_weak_reexport_checks_passed","pointer_format":walk["format"],
        "umbrella_ordinal":ordinal,"consumer_sha256":before,"umbrella_sha256":u["sha256"],
        "terminal_leaf_sha256":l["sha256"],"required_symbol":REQUIRED,"weak_symbol":OPTIONAL,
        "positive":"both imports found via the same measured umbrella to the measured leaf",
        "negative_weak":"removed only weak leaf export; optional absence, still structurally unverified",
        "negative_required":"removed only required leaf export; mandatory failure",
        "scope":"hosted Apple linker fixture; no Monterey cache/SDK or native runtime verdict",
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for x in ("consumer","umbrella","leaf"):
        p.add_argument(x,type=Path)
    p.add_argument("--umbrella-install-name",required=True)
    p.add_argument("--leaf-install-name",required=True)
    a=p.parse_args()
    tool=import_checker()
    try:
        r=verify(tool,a.consumer.read_bytes(),a.umbrella.read_bytes(),a.leaf.read_bytes(),
                 a.umbrella_install_name,a.leaf_install_name)
    except tool.Unsupported as e:
        print(json.dumps({"status":"unverified_and_gated","reason":str(e)}))
        return 2
    except (ValueError,OSError,KeyError,TypeError) as e:
        print(json.dumps({"status":"fail","reason":str(e)}))
        return 1
    print(json.dumps(r,indent=2,sort_keys=True))
    return 0

if __name__=="__main__":
    raise SystemExit(main())
