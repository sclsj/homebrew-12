#!/usr/bin/env python3
"""Verify real synthetic Apple-linker chained fixtures; never run the images."""
import argparse
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path

A="/__homebrew_monterey_fixture__/libAlpha.dylib"
B="/__homebrew_monterey_fixture__/libBeta.dylib"
ALPHA="_fixture_alpha_data"
BETA="_fixture_beta_data"
SYSTEM="/usr/lib/libSystem.B.dylib"
FORMATS={"DYLD_CHAINED_PTR_64","DYLD_CHAINED_PTR_64_OFFSET"}

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def import_checker():
    path=Path(__file__).resolve().parents[1]/"scripts/check-monterey-imports.py"
    spec=importlib.util.spec_from_file_location("monterey_imports",path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def verify(tool,consumer,alpha,beta):
    # This is deliberately performed before audit(), which permits limited
    # chained-import-table diagnostics for unsupported pointer formats.
    # The fixture must actually walk linker-produced chained pointers.
    walk=tool.chained_bind_walk(consumer)
    need(walk["format"] in FORMATS,"Apple linker emitted an unsupported chained pointer format")
    need(walk["word_count"]>=3 and walk["unverified_rebase_targets"]>=1,
         "expected two bind words and at least one structurally walked rebase")
    libraries,imports,encodings,_=tool.parse(consumer)
    need(encodings==["chained"],"linked consumer did not exclusively use chained imports")
    need(set(libraries) in ({A,B},{A,B,SYSTEM}) and len(libraries)==len(set(libraries)),
         "unexpected linked fixture provider set")
    expected={(libraries.index(A)+1,ALPHA,False),(libraries.index(B)+1,BETA,False)}
    need(set(imports)==expected,"unexpected import symbols/ordinals from real chained words")
    rows={tuple(walk["imports"][i]) for i in walk["referenced_import_rows"]}
    need(rows==expected,"actual chained import rows do not encode the expected dependency ordinals")

    db={"schema":1,"providers":{}}
    for name,blob,symbol in ((A,alpha,ALPHA),(B,beta,BETA)):
        record=tool.linked_provider_record(blob)
        need(record["install_name"]==name and record.get("sha256")==sha256(blob).hexdigest(),
             "fixture provider install name or image hash differs")
        need(symbol in record["exports"],"expected data symbol missing from actual provider export trie")
        db["providers"][name]=record
    need(ALPHA not in db["providers"][B]["exports"] and BETA not in db["providers"][A]["exports"],
         "linker fixture providers must export distinct required symbols")

    good=tool.audit(consumer,db)
    expected_verified={(A,ALPHA),(B,BETA)}
    need(good["status"]=="unverified" and
         {(x["provider"],x["symbol"]) for x in good["verified_imports"]}==expected_verified and
         not good["missing_mandatory"] and not good["missing_weak"],
         "positive fixture failed required static import verification")
    allowed_gaps={f"{walk['format']} chain traversal checked; rebase targets and runtime pointer semantics not certified"}
    if SYSTEM in libraries:
        # There are no imports to libSystem above. Do not invent a complete
        # OS provider record just to suppress this bounded proof gap.
        allowed_gaps.add(f"missing complete provider record: {SYSTEM}")
    need(set(good["unverified_reasons"])==allowed_gaps,
         "positive fixture contains unexpected parser or provider gaps")

    bad_db=copy.deepcopy(db)
    bad_db["providers"][A]["exports"].remove(ALPHA)
    bad_db["providers"][B]["exports"].append(ALPHA)
    bad=tool.audit(consumer,bad_db)
    need(bad["status"]=="fail" and bad["missing_mandatory"]==[f"{A}: {ALPHA}"] and
         {(x["provider"],x["symbol"]) for x in bad["verified_imports"]}=={(B,BETA)},
         "wrong-provider negative fixture passed or failed for an unrelated reason")
    return {
        "status":"real_apple_linker_chained_fixtures_passed","target":"arm64-apple-macos12.0",
        "pointer_format":walk["format"],"rebase_target_encoding":walk["rebase_target_encoding"],
        "linked_image_sha256":sha256(consumer).hexdigest(),
        "provider_sha256":{n:r["sha256"] for n,r in sorted(db["providers"].items())},
        "actual_import_ordinals":sorted(imports),"chain_word_count":walk["word_count"],
        "unverified_rebases":walk["unverified_rebase_targets"],
        "positive_import_check":"verified required fixture imports, runtime remains unverified",
        "negative_import_check":"relocated alpha symbol in DB still rejected on original ordinal",
        "scope":"hosted Apple linker only; no macOS 12 guest, launch or runtime compatibility claim",
    }

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("consumer",type=Path)
    p.add_argument("alpha",type=Path)
    p.add_argument("beta",type=Path)
    args=p.parse_args()
    tool=import_checker()
    try:
        r=verify(tool,args.consumer.read_bytes(),args.alpha.read_bytes(),args.beta.read_bytes())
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
