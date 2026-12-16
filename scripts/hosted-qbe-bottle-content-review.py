#!/usr/bin/env python3
"""Bind a no-retention QBE content review to successful modern same-run output."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tarfile

path=Path(__file__).resolve().parent
sys.path.insert(0,str(path))
def load(name):
    s=importlib.util.spec_from_file_location(name,path/(name+".py"))
    mod=importlib.util.module_from_spec(s);s.loader.exec_module(mod);return mod
old=load("check-qbe-fresh-inventory")
audit=load("check-qbe-retention-inventory")
m=old.modern
r=old.r


# Use exact internal guard outcomes only: never echo exception messages,
# JSON field names, paths, values, or member hashes into a public diagnostic.
RECEIPT_CODES={
    "duplicate-embedded-metadata-key":"r1",
    "wrong-embedded-metadata-shape":"r1",
    "unknown-original-receipt-keys":"r2",
    "unexpected-nonpublic-receipt-build-values":"r3",
    "unexpected-receipt-options-relocation-or-closure":"r4",
    "unexpected-receipt-source-provenance":"r5",
    "unexpected-receipt-source-version":"r6",
    "unexpected-private-or-unknown-receipt-host-values":"r7",
}


def receipt_code(error):
    return RECEIPT_CODES.get(str(error),"r8")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("work","cache","recipe"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    try:
        identity=old.scope(a.work)
        work=a.work.resolve()
        q=m.read(work/"fresh-proof.json")
        r.need(q["identity"]["run_id"]==identity["run"] and q["identity"]["run_attempt"]==identity["attempt"] and
               q["identity"]["head_sha"]==identity["head"] and q["fresh_modern_unchanged_batch_passed"] is True and
               q["retained"] is False and q["publication_admitted"] is False and
               q["ordinary_named_legacy_pour_verified"] is False,"not-the-fresh-current-modern-proof")
        loc,source_sha=r.assert_cache(a.cache,r.QBE)
        r.need(a.cache==(work/"cache").resolve(strict=True) and source_sha==r.QBE["archive_sha256"],
               "not-the-fresh-current-source-cache")
        source=r.regular(loc,r.QBE["archive_bytes"])
        exact_recipe=r.regular(a.recipe,16_384)
        r.verify_recipe(exact_recipe,r.QBE)
        raw=m.bounded_read(work/"results"/(m.STEM+".tar.gz"),4*1024**2)
        metadata=m.bounded_read(work/"results"/(m.STEM+".json"),1024**2)
        ad,md=r.sha(raw),r.sha(metadata)
        r.need(ad==q["archive_sha256"] and md==q["metadata_sha256"],"not-the-fresh-current-bottle-pair")
        obj=m.parse(metadata)
        r.need(m.label(obj,ad)=="relocatable-not-fixed","fixed-or-unreviewed-cellar")
        entry,=obj.values()
        b=entry["bottle"]; t=b["tags"]["arm64_monterey"]
        cellar=[x["cellar"] for x in (b,t) if "cellar" in x]
        r.need(cellar and all(v in {"any_skip_relocation",":any_skip_relocation"} for v in cellar),
               "not-literal-no-relocation")
    except (KeyError,ValueError,OSError,TypeError,AttributeError,EOFError):
        p.exit(1,"QBE content review refused: immutable-same-run-inputs-or-cellar-invalid\n")

    result={"result":"review-refused","recipe":"unassessed","receipt":"unassessed","sbom":"unassessed",
            "identity":identity,"archive_sha256":ad,"metadata_sha256":md,"source_sha256":source_sha,
            "receipt_stage":"r9","retention_admitted":False,"publication_admitted":False,"ordinary_legacy_verified":False}
    try:
        files=audit.archives_match(raw,exact_recipe,source)
        result["recipe"]="exact-stock"
        result["embedded_recipe_sha256"]=audit.h(files[audit.RECIPE_ROW])
    except (KeyError,ValueError,OSError,TypeError,EOFError,tarfile.TarError):
        print(json.dumps(result,sort_keys=True))
        return
    try:
        audit.receipt_attestation(files[audit.RECEIPT])
        result["receipt"]="approved-schema"
        result["receipt_stage"]="r0"
        result["embedded_receipt_sha256"]=audit.h(files[audit.RECEIPT])
    except (KeyError,ValueError,OSError,TypeError,AttributeError) as e:
        result["receipt"]="schema-refused"
        result["receipt_stage"]=receipt_code(e)
    try:
        audit.sbom_attestation(files[audit.SBOM])
        result["sbom"]="exact-stock"
        result["embedded_sbom_sha256"]=audit.h(files[audit.SBOM])
    except (KeyError,ValueError,OSError,TypeError,AttributeError):
        result["sbom"]="schema-refused"
    if result["receipt"]=="approved-schema" and result["sbom"]=="exact-stock":
        result["result"]="content-reviewed"
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
