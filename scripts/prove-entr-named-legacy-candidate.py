#!/usr/bin/env python3
"""Bound one fresh redistributable entr layout to its ordinary legacy test; never publish."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import tarfile

VERSION = "5.9"
FILENAME = "entr-5.9.arm64_monterey.bottle.tar.gz"
RECIPE = "Formula/e/entr.rb"
RECIPE_SHA = "5225302db41b665e4533f833b7a675e702c8abe00c5a6744d4695f0c2df2a8ea"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
SOURCE_SIZE = 22991
NOTICE_SIZE = 834
SOURCE = "0ef2ce7db728167844a91904944cd07c7ccc6fd3041b849cad861224d106a845"
NOTICE = "0c404a92df2531d97fed6d8be68cb44d99cf71d2a2d54910d92bf9fb9da3d8f0"
SOURCE_URL = "https://eradman.com/entrproject/code/entr-5.9.tar.gz"
LEGACY_BREW = "55f399c10dc7e6cc07497bdfccdecc96329e3b57"
LOOPBACK = "http://127.0.0.1:8765"
HEX = re.compile(r"[0-9a-f]{64}\Z")
SECRET = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:gh[pousr]_[A-Za-z0-9]{25,}|github_pat_[A-Za-z0-9_]{30,})|Authorization:[ \t]*Bearer[ \t]+[A-Za-z0-9._/+=-]{16,}", re.I)
ASSETS = {FILENAME,"manifest.json","SHA256SUMS"}
LAYOUT = {"assets/"+x for x in ASSETS} | {"core/"+RECIPE}
DOCS = {"LICENSE","README.md","NEWS"}
MAN = {"share/man/man1/entr.1","share/man/man1/entr.1.gz","man/man1/entr.1","man/man1/entr.1.gz"}
TRACKED = {"bin/entr","LICENSE",".brew/entr.rb","INSTALL_RECEIPT.json","sbom.spdx.json"}


def need(ok, code):
    if not ok:
        raise ValueError(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw(path, cap=1_000_000):
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as source:
        before = os.fstat(source.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= cap,
             "public-asset-input-not-bounded-regular")
        data=source.read(cap+1)
        after=os.fstat(source.fileno())
        need(len(data)==before.st_size and (before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
             (after.st_size,after.st_mtime_ns,after.st_ctime_ns),"local-input-changed")
    return data


def obj(data):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate-json-key")
            out[k]=v
        return out
    value=json.loads(data,object_pairs_hook=unique)
    need(isinstance(value,dict),"bad-json-object")
    return value


def tree(data, top, limit, *, bottle=False):
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
        plain=g.read(limit+1)
    need(len(plain)<=limit,"archive-inflation-limit")
    files,seen={},set()
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for m in z:
            n=m.name
            need(n not in seen and re.fullmatch(r"[A-Za-z0-9+._@/-]+",n) and
                 all(x not in ("", ".", "..") for x in n.split("/")) and
                 (n==top or n.startswith(top+"/") or (m.isdir() and top.startswith(n+"/"))),
                 "unsafe-archive-member")
            seen.add(n)
            need(not m.linkname and not m.issparse() and (m.isfile() or m.isdir()),"nonregular-archive-payload")
            if bottle:
                need(set(m.pax_headers) <= {"path","mtime","atime","ctime"},"unreviewed-bottle-pax-metadata")
                if m.isdir():
                    dirs={top,top.split("/",1)[0]} | {top+"/"+p for p in
                         (".brew","bin","share","share/man","share/man/man1","man","man/man1")}
                    need(n in dirs,"unreviewed-bottle-directory")
            if m.isfile():
                need(m.size<=limit,"oversized-archive-member")
                files[n.removeprefix(top+"/")]=z.extractfile(m).read()
        need(len(plain)-z.offset>=1024 and not any(plain[z.offset:]),"unexpected-data-after-tar")
    return files


def public_payload(archive, source, original_recipe, poured_binary):
    need(len(source)==SOURCE_SIZE and sha(source)==SOURCE,"source-proof-does-not-bind-actual-oss-source")
    upstream=tree(source,"entr-5.9",512000)
    need(sha(upstream["LICENSE"])==NOTICE and len(upstream["LICENSE"])==NOTICE_SIZE,"bad-upstream-isc-notice")
    files=tree(archive,"entr/5.9",8_000_000,bottle=True)
    allowed=TRACKED|DOCS|MAN
    need(TRACKED<=set(files)<=allowed and len(set(files)&MAN)==1,"bottle-has-unlisted-or-missing-public-files")
    for name in DOCS & files.keys():
        need(files[name]==upstream[name],"bottle-document-is-not-upstream-public-bytes")
    m,=set(files)&MAN
    man=files[m]
    if m.endswith(".gz"):
        with gzip.GzipFile(fileobj=io.BytesIO(man)) as f:
            man=f.read(65537)
    need(man==upstream["entr.1"],"bottle-manpage-is-not-upstream-public-bytes")
    need(sha(original_recipe)==RECIPE_SHA,"wrong-exact-original-formula")
    embedded,changes=re.subn(rb"  bottle do.+?end\n\n?",b"",original_recipe,flags=re.S)
    need(changes==1 and files[".brew/entr.rb"]==embedded,"wrong-brew-embedded-source-recipe")
    bin=files["bin/entr"]
    need(bin.startswith(b"\xcf\xfa\xed\xfe") and bin[4:8]==b"\x0c\x00\x00\x01" and
         sha(bin)==sha(poured_binary),"not-exact-standard-audited-arm64-entr")
    receipt=obj(files["INSTALL_RECEIPT.json"])
    need(receipt.get("runtime_dependencies")==[] and receipt.get("poured_from_bottle") is False,
         "bad-original-bottle-receipt")
    sbom=obj(files["sbom.spdx.json"])
    need(sbom.get("SPDXID")=="SPDXRef-DOCUMENT" and sbom.get("name")=="SBOM-SPDX-entr-5.9", "wrong-original-brew-sbom")
    upstream_package=[p for p in sbom.get("packages",[]) if p.get("SPDXID")=="SPDXRef-Archive-entr-src"]
    need(len(upstream_package)==1 and upstream_package[0].get("licenseConcluded")=="ISC"
         and upstream_package[0].get("downloadLocation")==SOURCE_URL
         and upstream_package[0].get("checksums")==[{"algorithm":"SHA256","checksumValue":SOURCE}],
         "wrong-original-brew-sbom-source")
    need(not any(SECRET.search(data) for data in files.values()),"unexpected-credential-pattern-in-bottle")
    return sha(bin)


def layout_inputs(layout, result, run):
    need(run>0 and result.get("status")=="ci-only-standard-local-candidate-verified-not-retained"
         and result.get("eligible_for_standard_local_export") is True
         and result.get("reported_cellar") in ("any","any_skip_relocation")
         and result.get("publication_authorized") is False,"wrong-fresh-standard-candidate-scope")
    need(layout.is_dir() and not layout.is_symlink(),"wrong-local-candidate-root")
    names=set()
    for p in layout.rglob("*"):
        if p.is_dir() and not p.is_symlink():
            need(p.relative_to(layout).as_posix() in {"assets","core","core/Formula","core/Formula/e"},
                 "unreviewed-layout-directory")
        else:
            names.add(p.relative_to(layout).as_posix())
    need(names==LAYOUT,"wrong-exact-public-layout-file-set")
    data={n:raw(layout/n,1_000_000) for n in LAYOUT}
    root=f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{run}"
    manifest=obj(data["assets/manifest.json"])
    need(all(manifest.get(k)==v for k,v in {
        "schema":1,"target":"arm64_monterey","core_revision":CORE,"status":"ci-only-candidate-layout",
        "release_root_url":root,"run_id":run,
    }.items()) and set(manifest["bottles"])=={"entr"},"wrong-exact-standard-ci-manifest")
    entry=manifest["bottles"]["entr"]
    digest=sha(data["assets/"+FILENAME])
    recipe_raw=data["core/"+RECIPE]
    need(digest==result["bottle_sha256"] and len(data["assets/"+FILENAME])==result["bottle_size"]
         and sha(data["assets/manifest.json"])==result["standard_local_manifest_sha256"]
         and entry=={"filename":FILENAME,"version":VERSION,"sha256":digest,"dependencies":{},
                     "source_recipe_sha256":RECIPE_SHA,"release_recipe_sha256":sha(recipe_raw)}
         and data["assets/SHA256SUMS"]==f"{digest}  {FILENAME}\n".encode(),"public-layout-bytes-differ-from-standard-proof")
    need(not any(SECRET.search(data[n]) for n in data if n!="assets/"+FILENAME),"unreviewed-text-in-public-layout")
    root_line=f'    root_url "{root}"\n'.encode()
    loop_line=f'    root_url "{LOOPBACK}"\n'.encode()
    need(recipe_raw.count(root_line)==1 and loop_line not in recipe_raw
         and re.findall(rb'(?m)^    root_url [^\r\n]+$',recipe_raw)==[root_line.rstrip(b"\n")],
         "not-one-exact-bottle-transport-root")
    loop=recipe_raw.replace(root_line,loop_line,1)
    need(loop.replace(loop_line,root_line,1)==recipe_raw,"non-transport-recipe-change")
    return data,loop,digest


def prepare(a):
    st=obj(raw(a.result))
    data,loop,archive_sha=layout_inputs(a.layout,st,a.run_id)
    binary=public_payload(data["assets/"+FILENAME],raw(a.source),raw(a.original_recipe,16384),raw(a.brew7_binary))
    # Only original tar/public docs and the reviewed package were inspected; the loop
    # recipe and served bottle are disposable local test material, not upload paths.
    need(a.loopback.is_dir() and not a.loopback.is_symlink() and not any(a.loopback.iterdir()),
         "loopback-stage-not-empty")
    serve=a.loopback/"serve"
    serve.mkdir(mode=0o700)
    (serve/FILENAME).write_bytes(data["assets/"+FILENAME])
    (a.loopback/"entr.rb").write_bytes(loop)
    return {"run_id":a.run_id,"bottle_sha256":archive_sha,"binary_sha256":binary,
            "layout":{k:sha(v) for k,v in data.items()},"loopback_recipe_sha256":sha(loop),
            "cellar":st["reported_cellar"],"original_metadata_sha256":st["brew_metadata_sha256"]}


def verify_info(info, prepared):
    need(len(info.get("formulae",[]))==1 and info.get("casks")==[],"not-one-named-formula")
    f=info["formulae"][0]
    need(f.get("name")=="entr" and f["versions"]["stable"]==VERSION and f.get("license")=="ISC"
         and all(f.get(k)==[] for k in ("dependencies","recommended_dependencies","build_dependencies")),
         "wrong-named-legacy-formula-or-dependencies")
    b=f["bottle"]["stable"]
    need(b.get("root_url")==LOOPBACK and set(b.get("files",{}))=={"arm64_monterey"},"wrong-legacy-bottle-selector")
    row=b["files"]["arm64_monterey"]
    need(row.get("sha256")==prepared["bottle_sha256"] and str(row.get("cellar")).lstrip(":")==prepared["cellar"]
         and row.get("url")==LOOPBACK+"/"+FILENAME,"wrong-legacy-bottle-choice")


def verify_named_pour(inputs, prepared):
    verify_info(inputs["info"],prepared)
    need(sha(inputs["loopback_recipe"])==prepared["loopback_recipe_sha256"],"installed-test-recipe-mismatch")
    need(sha(inputs["served"])==prepared["bottle_sha256"] and
         sha(inputs["cache_bottle"])==prepared["bottle_sha256"],"legacy-source-cache-bottle-bytes-differ")
    need(inputs["receipt"].get("poured_from_bottle") is True and inputs["receipt"].get("runtime_dependencies")==[],
         "not-an-ordinary-legacy-bottle-pour")
    need(sha(inputs["binary"])==prepared["binary_sha256"],"poured-legacy-binary-differs")
    need(re.search(rb'"GET /'+re.escape(FILENAME.encode())+rb' HTTP/1\.[01]" 200(?:\s|$)',inputs["http_log"]),
         "missing-exact-loopback-get-success")

def verify_named(inputs, prepared):
    verify_named_pour(inputs, prepared)
    need(has_exact_named_test_headline(inputs["test_log"]),"ordinary-original-legacy-test-not-observed")

def verify_native_test_proof(log, prepared):
    need(not re.search(rb"(?m)^ENTR_NATIVE_NETWORK_FAIL=",log) and
         len(re.findall(rb"(?m)^ENTR_NATIVE_LOOPBACK_PERMISSION_DENIED\r?$",log))==1 and
         re.findall(rb"(?m)^ENTR_NATIVE_NETWORK_CANARY_COMPLETE ([a-f0-9]{64})\r?$",log)
         == [prepared["loopback_recipe_sha256"].encode("ascii")],
         "native-loopback-denial-or-exact-test-recipe-not-proven")



# Entr headline only: ignore bounded SGR styling, not other controls or text.
STYLE = re.compile(rb"\x1b\[[0-9;]{0,24}m")
EXACT_LINE = re.compile(rb"(?:==> )?Testing (?:homebrew/core/)?entr")
SPACE_LINE = re.compile(rb"(?:==>[ 	]+)?Testing[ 	]+(?:homebrew/core/)?entr")
TITLE = re.compile(rb"Testing[ 	]+(?:homebrew/core/)?entr(?=$|[ 	])")
ENDS = {b"\r\n":"crlf", b"\r":"cr", b"\n":"lf"}


def has_exact_named_test_headline(raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > 1_000_000:
        return False
    for line in re.split(rb"\r\n|[\r\n]", raw):
        if EXACT_LINE.fullmatch(line):
            return True
        # Accept the observed color/wrapping shape only. The literal title is
        # still required, and unrelated output remains untouched.
        if b"Testing " in line and EXACT_LINE.fullmatch(STYLE.sub(b"", line)):
            return True
    return False


def test_marker_format(raw):
    if not isinstance(raw,bytes):
        return "unavailable:unassessed:unassessed"
    if not raw:
        return "empty:unassessed:unassessed"
    if len(raw)>1_000_000:
        return "oversize:unassessed:unassessed"
    boundaries=re.findall(rb"\r\n|[\r\n]",raw)
    endings={ENDS[x] for x in boundaries}
    line_end=("mixed" if len(endings)>1 else next(iter(endings)) if endings else "unterminated")
    if endings and not raw.endswith((b"\r",b"\n")):
        line_end += "-partial"
    shapes=set()
    other=False
    for line in re.split(rb"\r\n|[\r\n]",raw):
        visible=STYLE.sub(b"",line)
        if EXACT_LINE.fullmatch(line):
            shapes.add("exact")
        elif EXACT_LINE.fullmatch(visible):
            shapes.add("ansi-wrapped" if b"Testing " in line else "ansi-interleaved")
        elif SPACE_LINE.fullmatch(visible.strip(b" 	")):
            shapes.add("space-variant")
        elif TITLE.search(visible):
            if re.search(rb"Testing[ 	]+(?:homebrew/core/)?entr[ 	]*$",visible):
                shapes.add("prefixed")
            else:
                shapes.add("suffix-variant")
        elif re.search(rb"\bTesting[ 	]",visible):
            other=True
    shape="multiple" if len(shapes)>1 else next(iter(shapes)) if shapes else (
          "other-testing" if other else "opaque-control" if b"\x1b" in STYLE.sub(b"",raw) or b"\x00" in raw
          else "blank" if not raw.strip() else "no-match")
    return f"bounded:{shape}:{line_end}"


def checked_named_inputs(a):
    prepared=obj(raw(a.prepared))
    st=obj(raw(a.result))
    data,loop,digest=layout_inputs(a.layout,st,a.run_id)
    need(prepared["run_id"]==a.run_id and prepared["bottle_sha256"]==digest
         and prepared["layout"]=={k:sha(v) for k,v in data.items()}
         and prepared["loopback_recipe_sha256"]==sha(loop) and prepared["cellar"]==st["reported_cellar"]
         and prepared["original_metadata_sha256"]==st["brew_metadata_sha256"],"fresh-candidate-changed-before-proof")
    cache_paths=[p for p in (a.cache/"downloads").iterdir()
                 if p.name.endswith((FILENAME,"entr--5.9.arm64_monterey.bottle.tar.gz"))]
    need(len(cache_paths)==1,"wrong-legacy-bottle-cache-count")
    inputs={"info":obj(raw(a.info)),"receipt":obj(raw(a.receipt)), "loopback_recipe":raw(a.loopback_recipe,16384),
            "served":raw(a.served),"cache_bottle":raw(cache_paths[0]),"binary":raw(a.legacy_binary),
            "http_log":raw(a.http_log)}
    return data,digest,prepared,inputs


def pretest(a):
    _,_,prepared,inputs=checked_named_inputs(a)
    verify_named_pour(inputs,prepared)
    return {"status":"fresh-named-legacy-pour-admitted-for-original-test-only",
            "loopback_recipe_sha256":prepared["loopback_recipe_sha256"]}


def complete(a, stage=lambda _name: None, test_log_observed=lambda _raw: None):
    stage("candidate-inputs")
    data,digest,prepared,inputs=checked_named_inputs(a)
    stage("native-log")
    native=raw(a.native_network_proof,65536)
    stage("native-binding")
    verify_native_test_proof(native,prepared)
    stage("formula-log")
    test_log=raw(a.test_log)
    test_log_observed(test_log)
    stage("named-proof")
    verify_named(inputs|{"test_log":test_log},prepared)
    stage("retain-output")
    need(not a.retain.exists() and not a.retain.is_symlink(),"retained-output-path-must-be-fresh")
    for path,contents in data.items():
        dest=a.retain/path
        dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with dest.open("xb") as f:
            f.write(contents)
    return {"status":"fresh-reviewed-entr-standard-ci-candidate-retained-not-published","run_id":a.run_id,
            "legacy_brew_revision":LEGACY_BREW,"source_archive_sha256":SOURCE,"isc_notice_sha256":NOTICE,
            "bottle_sha256":digest,"original_brew_metadata_sha256":prepared["original_metadata_sha256"],
            "retained_exact_four_file_layout_sha256":prepared["layout"],
            "named_legacy_pour_scope":"disposable-hosted-arm64-macos-15-fake-monterey-12-standard-prefix",
            "named_legacy_install_and_original_formula_test_passed":True,
            "native_formula_test_network_denial_proven":True,"native_loopback_control_sha256":sha(native),
            "native_test_loopback_recipe_sha256":prepared["loopback_recipe_sha256"],
            "full_monterey_abi_verified":False,"native_monterey_verified":False,"publication_authorized":False}


def final_refusal(stage, error):
    if stage=="candidate-inputs":
        if isinstance(error, ValueError) and error.args==("fresh-candidate-changed-before-proof",):
            return "prepared-candidate-drift"
        return "candidate-input-refused"
    if stage=="named-proof":
        if isinstance(error, ValueError) and error.args==("ordinary-original-legacy-test-not-observed",):
            return "original-test-marker-absent"
        return "named-pour-recheck-refused"
    return {
        "native-log":"native-control-log-unavailable",
        "native-binding":"native-control-binding-refused",
        "formula-log":"original-formula-log-unavailable",
        "retain-output":"candidate-output-refused",
    }.get(stage,"final-helper-unclassified")


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    sub=cli.add_subparsers(dest="action",required=True)
    prep=sub.add_parser("prepare")
    before=sub.add_parser("pretest")
    end=sub.add_parser("complete")
    named=("layout","result","prepared","cache","info","receipt","loopback-recipe","served","legacy-binary","http-log")
    for p,names in ((prep,("layout","result","source","original-recipe","brew7-binary","loopback")),
                    (before,named),
                    (end,named+("test-log","native-network-proof","retain"))):
        p.add_argument("--run-id",required=True,type=int)
        for arg in names:
            p.add_argument("--"+arg,required=True,type=Path)
    a=cli.parse_args()
    if a.action=="complete":
        current="start"
        test_log=None
        def observed(data):
            nonlocal test_log
            test_log=data
        def stage(name):
            nonlocal current
            current=name
        try:
            print(json.dumps(complete(a,stage=stage,test_log_observed=observed),sort_keys=True))
        except Exception as e:
            # This command boundary only changes the failure text. Never print
            # source/log contents or a traceback, and never turn failure green.
            code=final_refusal(current,e)
            detail=""
            if code=="original-test-marker-absent":
                detail="entr-test-format="+test_marker_format(test_log)+"\n"
            cli.exit(1,"entr-final-refusal="+code+"\n"+detail)
        return
    try:
        fn={"prepare":prepare,"pretest":pretest}[a.action]
        print(json.dumps(fn(a),sort_keys=True))
    except ValueError as e:
        cli.exit(1,"entr named candidate gate refused: "+str(e)+"\n")
    except (OSError,KeyError,TypeError,EOFError,AttributeError,tarfile.TarError):
        cli.exit(1,"entr named candidate gate refused: malformed or unavailable scoped input\n")


if __name__=="__main__":
    main()
