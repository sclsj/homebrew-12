#!/usr/bin/env python3
"""Exact in-run Lout fixed legacy probe inputs/results, never retain or publish."""
import argparse
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tarfile
from types import SimpleNamespace

s=importlib.util.spec_from_file_location("inventory",Path(__file__).with_name("check-lout-fresh-fixed-inventory.py"))
inventory=importlib.util.module_from_spec(s);s.loader.exec_module(inventory)
r=inventory.readiness
source=r.source
need=inventory.need
VERSION="3.43.5"
BOTTLE=f"lout-{VERSION}.arm64_monterey.bottle.tar.gz"
LEGACY="55f399c10dc7e6cc07497bdfccdecc96329e3b57"
ROOT="http://127.0.0.1:8765"
URL=ROOT+"/"+BOTTLE
EXPECTED_COUNTS=dict(zip(inventory.FAMILIES,(1,3,2,312,287,0,3)))
EXPECTED_SUBTYPES=dict(zip(inventory.SUBTYPES,(1,0,1,1,0,0)))
ROLES={"standard":(True,True,True),"wrong-prefix":(False,True,False),
       "wrong-cellar":(True,False,False),"wrong-both":(False,False,False)}


def inspect_fresh(review, inv, run):
    need(inv["run"]==run and inv["scope"]=="fresh-fixed-lout-archive-inventory-only" and
         inv["state"]=="unclassified-family-review-required" and inv["path_type_mode_sha256"]==inventory.PRIOR_LAYOUT and
         inv["prior_layout_relation"]=="same-observed-layout" and inv["counts"]==EXPECTED_COUNTS and
         inv["unknown_subtype_counts"]==EXPECTED_SUBTYPES and inv["selector_or_legacy_pour_verified"] is False and
         inv["archive_retention_admitted"] is False and inv["publication_admitted"] is False,
         "fresh-layout-or-narrow-subtype-review-mismatch")
    need(review["status"]=="fixed-standard" and review["cellar"]==r.CELLAR and review["prefix"]==r.PREFIX and
         review["retained"] is False and review["publication_admitted"] is False and
         all(inv[n]==review[n] for n in ("source_sha256","recipe_sha256","copying_sha256","archive_sha256","metadata_sha256")) and
         all(r.SHA.fullmatch(inv[n]) for n in ("archive_sha256","metadata_sha256")) and
         inv["source_sha256"]==source.SOURCE_SHA and inv["recipe_sha256"]==source.RECIPE_SHA and
         inv["copying_sha256"]==source.NOTICE_SHA,"fresh-bottle-binding-mismatch")


def render(raw, sha):
    need(inventory.digest(raw)==source.RECIPE_SHA and r.SHA.fullmatch(sha),"not-original-reviewed-recipe")
    pattern=rb"\n  bottle do\n.*?\n  end\n"
    base,count=re.subn(pattern,b"\n",raw,count=1,flags=re.S)
    boundary=b"  deny_network_access!"
    need(count==raw.count(b"  bottle do\n")==1 and base.count(boundary)==1,"unexpected-original-bottle-structure")
    stanza=(f'  bottle do\n    root_url "{ROOT}"\n'
            f'    sha256 cellar: "{r.CELLAR}", {r.TARGET}: "{sha}"\n'
            '  end\n\n').encode()
    output=base.replace(boundary,stanza+boundary,1)
    need(output.count(stanza)==1 and output.replace(stanza,b"",1)==base,"more-than-fixed-bottle-stanza-changed")
    return output


def bound_run(work):
    run=inventory.same_run(SimpleNamespace(work=work,legacy=True))
    review=r.read(work/"readiness.json")
    inv=r.read(work/"inventory.json")
    inspect_fresh(review,inv,run)
    raw=inventory.exact_bytes(work/"results"/(r.STEM+".tar.gz"),review["archive_sha256"],inventory.MAX_BOTTLE)
    meta=inventory.exact_bytes(work/"results"/(r.STEM+".json"),review["metadata_sha256"],2*1024**2)
    need(r.label(r.parse(meta),review["archive_sha256"])=="fixed-standard","wrong-original-modern-fixed-metadata")
    return run,review,raw


def prepare(work, recipe, source_path):
    run,review,raw=bound_run(work)
    need(recipe.resolve()==Path("/opt/homebrew/Library/Taps/homebrew/homebrew-core/Formula/l/lout.rb") and
         not recipe.is_symlink(),"actual-physical-core-recipe-not-reviewed")
    need(source_path.resolve(strict=True)==source_path and source_path.parent==work.resolve()/"cache/downloads",
         "not-the-same-fresh-cached-official-source")
    src=source.source_archive(source_path)
    source.notice_in(src)
    original=r.bounded_read(recipe,16_384)
    rendered=render(original,review["archive_sha256"])
    leg=work/"legacy"
    need(not leg.exists() and not leg.is_symlink(),"legacy-proof-directory-not-fresh")
    (leg/"serve").mkdir(mode=0o700,parents=True)
    (leg/"original-lout.rb").write_bytes(original)
    (leg/"lout.rb").write_bytes(rendered)
    (leg/"serve"/BOTTLE).write_bytes(raw)
    return {"run":run,"bottle_sha256":review["archive_sha256"],"legacy_recipe_sha256":inventory.digest(rendered),
            "modern_metadata_sha256":review["metadata_sha256"],"publication_admitted":False}


def selector_rows(rows,sha):
    need(set(rows)==set(ROLES),"not-all-four-independent-legacy-selectors")
    for role,(std_prefix,std_cellar,eligible) in ROLES.items():
        point=rows[role]
        need(set(point)=={"formula","version","prefix","cellar","sha256","url","reported-cellar","compatible","eligible"} and
             point["formula"]=="lout" and point["version"]==VERSION and point["sha256"]==sha and point["url"]==URL and
             point["reported-cellar"]==r.CELLAR and point["compatible"] is eligible and point["eligible"] is eligible and
             (point["prefix"]==r.PREFIX,point["cellar"]==r.CELLAR)==(std_prefix,std_cellar),
             "legacy-location-observation-or-decision-differs")
    alt=rows["wrong-both"]
    need(alt["prefix"]!=rows["wrong-prefix"]["prefix"] and alt["cellar"]==rows["wrong-cellar"]["cellar"] and
         alt["cellar"]==alt["prefix"]+"/Cellar","alternate-location-controls-not-independent")


def metadata(document,sha):
    f,=document["formulae"]
    need(document.get("casks")==[] and f["name"]=="lout" and f.get("tap")=="homebrew/core" and f["versions"]["stable"]==VERSION and
         f["revision"]==0 and all(not f.get(k) for k in ("dependencies","build_dependencies","recommended_dependencies",
         "optional_dependencies","test_dependencies","uses_from_macos","requirements")),"wrong-qualified-legacy-formula-or-closure")
    stable=f["bottle"]["stable"]
    need(stable["root_url"]==ROOT and set(stable["files"])=={r.TARGET} and
         all(stable["files"][r.TARGET][k]==v for k,v in {"sha256":sha,"url":URL,"cellar":r.CELLAR}.items()),
         "wrong-selected-legacy-fixed-bottle")


def tested_context(work,recipe):
    run,review,raw=bound_run(work)
    leg=work/"legacy"
    original=r.bounded_read(leg/"original-lout.rb",16_384)
    expected=render(original,review["archive_sha256"])
    p=r.read(leg/"prepared.json")
    need(p=={"run":run,"bottle_sha256":review["archive_sha256"],"legacy_recipe_sha256":inventory.digest(expected),
            "modern_metadata_sha256":review["metadata_sha256"],"publication_admitted":False} and
         r.bounded_read(leg/"lout.rb",16_384)==r.bounded_read(recipe,16_384)==expected and
         inventory.exact_bytes(leg/"serve"/BOTTLE,p["bottle_sha256"],inventory.MAX_BOTTLE)==raw,
         "same-job-original-or-legacy-recipe-drift")
    selector_rows({k:r.read(leg/(k+".json")) for k in ROLES},p["bottle_sha256"])
    metadata(r.read(leg/"info.json"),p["bottle_sha256"])
    return run,review,p


def cached(work, cache, recipe):
    run,review,p=tested_context(work,recipe)
    leg=work/"legacy"
    key=hashlib.sha256(URL.encode()).hexdigest()
    target=cache/"downloads"/(key+"--"+BOTTLE)
    need(cache.resolve()==cache and cache.is_relative_to(work.resolve()) and not (cache/"downloads").is_symlink() and
         {f.name for f in target.parent.iterdir()}=={target.name},"not-only-the-exact-named-legacy-url-cache-bottle")
    inventory.exact_bytes(target,p["bottle_sha256"],inventory.MAX_BOTTLE)
    http=r.bounded_read(leg/"http.log",128_000)
    need(re.search(rb'"GET /'+re.escape(BOTTLE.encode())+rb' HTTP/1\.[01]" 200(?:\s|$)',http),
         "missing-actual-exact-loopback-get")
    return run,review,p


def installed_bytes(work,keg,review):
    raw=inventory.exact_bytes(work/"results"/(r.STEM+".tar.gz"),review["archive_sha256"],inventory.MAX_BOTTLE)
    plain=inventory.unpack_bytes(raw,inventory.MAX_EXPANDED)
    needed=("bin/lout","bin/prg2lout","lib/include/doc")
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as tar:
        for rel in needed:
            item=tar.getmember("lout/"+VERSION+"/"+rel)
            need(item.isfile() and 0<item.size<=inventory.MAX_MEMBER,"invalid-original-critical-file")
            with tar.extractfile(item) as fd:
                body=fd.read(item.size+1)
            disk=keg/rel
            need(disk.resolve(strict=True)==disk and
                 r.bounded_read(disk,inventory.MAX_MEMBER)==body and len(body)==item.size,
                 "fresh-installed-critical-file-differs-from-bottle")


def receipt(work,cache,recipe):
    run,review,p=cached(work,cache,recipe)
    keg=Path(r.CELLAR)/"lout"/VERSION
    receipt=keg/"INSTALL_RECEIPT.json"
    need(keg.resolve(strict=True)==keg,"nonstandard-fixed-installed-keg")
    installed_bytes(work,keg,review)
    rec=r.read(receipt)
    need(rec["poured_from_bottle"] is True and rec["runtime_dependencies"]==[] and rec.get("loaded_from_api") is False and
         rec.get("installed_on_request") is True and rec.get("installed_as_dependency") is False and
         rec["source"]["tap"]=="homebrew/core" and rec["source"]["versions"]["stable"]==VERSION,
         "not-the-exact-ordinary-named-fixed-pour")
    log=r.bounded_read(work/"legacy"/"install.log",256_000)
    need(("Pouring "+BOTTLE).encode() in log and not re.search(rb"(?im)^==> .*Building .*from source",log),
         "missing-normal-pour-or-possible-source-fallback")
    return run,review,p,inventory.digest(r.bounded_read(receipt,2*1024**2))


def finished(work,cache,recipe):
    run,review,p,receipt_sha=receipt(work,cache,recipe)
    leg=work/"legacy"
    native=r.bounded_read(leg/"native.log",65_536)
    want=p["legacy_recipe_sha256"].encode()
    need(not re.search(rb"(?m)^LOUT_NATIVE_NETWORK_FAIL=",native) and
         len(re.findall(rb"(?m)^LOUT_NATIVE_LOOPBACK_PERMISSION_DENIED\r?$",native))==1 and
         re.findall(rb"(?m)^LOUT_NATIVE_NETWORK_CANARY_COMPLETE ([a-f0-9]{64})\r?$",native)==[want],
         "native-proven-offline-test-not-bound-to-exact-fresh-recipe")
    test=r.bounded_read(leg/"test.log",256_000)
    # Same exact text as the proven Chibi named test. Accept only Ruby/Brew's
    # headline SGR wrappers in this isolated proof, no change to Entr.
    sgr=re.compile(rb"\x1b\[(?:(?:0|1|32|39)(?:;(?:0|1|32|39))*)?m")
    headings=[sgr.sub(b"",x) for x in re.split(rb"\r?\n",test)]
    need(sum(x in {b"==> Testing lout",b"==> Testing homebrew/core/lout"} for x in headings)==1,
         "original-named-fixed-lout-formula-test-not-observed")
    audit=r.read(leg/"keg-audit.json")
    need(audit["formula"]=="lout" and audit["files"] and audit["errors"]==[],
         "fresh-standard-legacy-audit-not-proven")
    return {"schema":1,"status":"fresh-standard-fixed-lout-legacy-pour-and-negative-selection-proof-only",
            "run":run,"legacy_brew_sha":LEGACY,"archive_sha256":p["bottle_sha256"],"metadata_sha256":p["modern_metadata_sha256"],
            "receipt_sha256":receipt_sha,"legacy_recipe_sha256":p["legacy_recipe_sha256"],
            "source_sha256":review["source_sha256"],"copying_sha256":review["copying_sha256"],
            "fixed_cellar":r.CELLAR,"selectors":{k:v[2] for k,v in ROLES.items()},"native_network_test_denial_proven":True,
            "publication_admitted":False,"retained":False,"monterey_abi_verified":False,"native_runtime_verified":False}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode",choices=("prepare","cached","receipt","finished"))
    ap.add_argument("--work",type=Path,required=True)
    ap.add_argument("--recipe",type=Path,required=True)
    ap.add_argument("--source",type=Path)
    ap.add_argument("--cache",type=Path)
    a=ap.parse_args()
    try:
        if a.mode=="prepare":
            print(json.dumps(prepare(a.work,a.recipe,a.source),sort_keys=True))
        elif a.mode=="finished":
            print(json.dumps(finished(a.work,a.cache,a.recipe),sort_keys=True))
        else:
            {"cached":cached,"receipt":receipt}[a.mode](a.work,a.cache,a.recipe)
    except ValueError as e:
        text=str(e)
        ap.exit(1, f"Lout fixed legacy proof refused: {text if re.fullmatch('[a-z-]{12,80}',text) else 'malformed-bounded-input'}\n")
    except (OSError,EOFError,TypeError,KeyError,AttributeError,tarfile.TarError):
        ap.exit(1,"Lout fixed legacy proof refused: unavailable-bounded-input\n")


if __name__=="__main__":
    main()
