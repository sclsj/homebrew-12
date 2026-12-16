#!/usr/bin/env python3
"""Fixed official ca-certificates all bottle, disposable Brew7 only."""
import argparse
import base64
from contextlib import contextmanager
from enum import Enum
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import tarfile
import urllib.error
import urllib.parse
import urllib.request

VERSION="2026-12-03"
BASENAME=f"ca-certificates--{VERSION}.all.bottle.tar.gz"
CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
BREW="b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE="6b5650a4921f053ea7ed595a72ba5b51c3de3988f412086909e246db9535051e"
SOURCE="e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12"
INDEX="5d8582d72223c74d488d07e5b952a04ef38a726d832700827951fd8d8ece7d5d"
MANIFEST="ed467f155b187fd6a5565131df6eda50f593cb59371ae20830c6e934ed52c95c"
BLOB="e1aab6afe1de59785c1f8ae904b26146abab439ff21954bc3bca35002c5b2eac"
BLOB_SIZE=103446
BASE="https://ghcr.io/v2/homebrew/core/ca-certificates"
BLOB_URL=f"{BASE}/blobs/sha256:{BLOB}"
MITIGATION={"bd153ed7b0434f6886b17bce8bbe84ed340c7132d702a8f4fa318f756ecbd6f3",
            "c619e4780ed8e0abeda24ad732567de4383a7ea941338f6d1a7d1b49ac792fe9",
            "8d417db2dd8bf5e3084d1e3f196d583849d81bdd4c00c70b9d39369e96b8c782"}
KEG=Path("Cellar/ca-certificates")/VERSION
ETC=Path("etc/ca-certificates/cert.pem")
PUBLIC="share/ca-certificates/cacert.pem"
POST="libexec/post-install"
EMBEDDED=".brew/ca-certificates.rb"
SBOM="sbom.spdx.json"
RECEIPT="INSTALL_RECEIPT.json"
FILES={
  PUBLIC:"6a0af4e5c9aeccc396500856e5cd1dcfa23f098c6cf8c76985b9d61ece61c337",
  POST:"da9391b40cabf30802bab7f27cfbdd4292bbc79155a4731e671526351ee24825",
  EMBEDDED:"4d89d5d385227dcb23a38aa2bacc744f9799d5f990bed31c86877e91b5172554",
  SBOM:"397b957472dfac3b279206ff495453a8ad319a5959accc42e76afbb69a92c57d",
}
SYSTEM_KEYCHAINS=(Path("/Library/Keychains/System.keychain"),
                   Path("/System/Library/Keychains/SystemRootCertificates.keychain"))
MAX=4*1024*1024


class Stage(Enum):
    BEFORE_SNAPSHOT="private-before-snapshot"
    CACHE="exact-cache-snapshot"
    KEG="installed-keg-layout"
    PUBLIC_READ="installed-public-cacert-file-read"
    PUBLIC_DIGEST="installed-public-cacert-archive-bytes"
    PUBLIC_MODE="installed-public-cacert-executable-mode"
    POST_READ="installed-post-install-script-file-read"
    POST_DIGEST="installed-post-install-script-archive-bytes"
    POST_MODE="installed-post-install-script-executable-mode"
    EMBEDDED_READ="installed-embedded-recipe-file-read"
    EMBEDDED_DIGEST="installed-embedded-recipe-archive-bytes"
    EMBEDDED_MODE="installed-embedded-recipe-executable-mode"
    SBOM="installed-sbom-profile"
    RECEIPT_STRUCTURE="receipt-file-or-structure"
    RECEIPT_MODE="receipt-file-mode"
    RECEIPT_POURED="receipt-poured-from-bottle-flag"
    RECEIPT_BUILT="receipt-built-as-bottle-flag"
    RECEIPT_CLOSURE="receipt-dependency-closure"
    RECEIPT_ARCH="receipt-architecture"
    RECEIPT_BREW="receipt-brew-origin-version"
    RECEIPT_REQUEST="receipt-installed-on-request-flag"
    RECEIPT_API="receipt-loaded-from-api-flag"
    RECEIPT_TAP="receipt-source-tap"
    RECEIPT_CORE="receipt-source-core-revision"
    RECEIPT_VERSION="receipt-source-stable-version"
    RECEIPT_RECIPE="receipt-source-recipe-path"
    SYSTEM="system-keychain-stat-witness"
    TREE="generated-private-bundle-tree"
    MODE="generated-private-bundle-mode-or-read"
    PUBLIC_PEM="public-pem-profile"
    MERGED_PEM="generated-private-pem-profile"
    PUBLIC_UNIQUE="public-expected-roots-and-uniqueness"
    MERGED_UNIQUE="generated-private-bundle-duplicate-certificates"
    PUBLIC_SUBSET="generated-private-bundle-missing-public-roots"
    DER="generated-private-certificate-der"
    SPKI="generated-private-certificate-spki"
    EXCLUDED="generated-private-excluded-spki"
    TEST_DRIFT="ordinary-test-private-witness-drift"
    NO_MATCH="no-matching-category"


class StageFailure(Exception):
    def __init__(self, stage):
        self.stage=stage


@contextmanager
def diagnose(stage):
    try:
        yield
    except StageFailure:
        raise
    except Exception:
        # Do not surface paths, exception text, certificate data or dynamic digests.
        raise StageFailure(stage) from None


def diagnose_failure(operation, stage):
    value=stage.value if isinstance(stage,Stage) else Stage.NO_MATCH.value
    print("::error title=Official CA verification::official-ca-"+operation+"-unverified-"+value)


def need(x,reason):
    if not x:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_obj(data):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate-json-key")
            out[k]=v
        return out
    result=json.loads(data,object_pairs_hook=unique)
    need(isinstance(result,dict),"not-a-json-object")
    return result


def stat_id(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def read(path,maxbytes=MAX):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=maxbytes,"not-bounded-regular")
        b=f.read(maxbytes+1)
        need(len(b)==a.st_size and stat_id(os.fstat(f.fileno()))==stat_id(a),"file-read-changed")
    return b,a


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None


def fetch_registry():
    # Only public anonymous GHCR pull; no repository PAT or GitHub Actions token.
    op=urllib.request.build_opener(NoRedirect())
    query=urllib.parse.urlencode({"service":"ghcr.io","scope":"repository:homebrew/core/ca-certificates:pull"})

    def get(url,headers,limit):
        with op.open(urllib.request.Request(url,headers=headers),timeout=16) as response:
            need(response.status==200,"unexpected-http-status")
            data=response.read(limit+1)
            need(0<len(data)<=limit,"http-read-budget")
            return data,response.headers.get_content_type()

    token,_=get("https://ghcr.io/token?"+query,{"Accept-Encoding":"identity"},65536)
    token=json_obj(token).get("token")
    need(isinstance(token,str) and re.fullmatch(r"[A-Za-z0-9_.+=/-]{16,8192}",token),"invalid-anonymous-token")
    base_headers={"Authorization":"Bearer "+token,"Accept-Encoding":"identity"}
    def newsum(d,kind):
        mimetype=f"application/vnd.oci.image.{kind}.v1+json"
        data,actual=get(f"{BASE}/manifests/sha256:{d}",{**base_headers,"Accept":mimetype},65536)
        need(actual==mimetype and sha(data)==d,"official-manifest-hash-or-type-mismatch")
        return data
    index=newsum(INDEX,"index")
    raw=newsum(MANIFEST,"manifest")
    try:
        blob,_=get(BLOB_URL,base_headers,BLOB_SIZE)
    except urllib.error.HTTPError as e:
        with e:
            need(e.code in (302,307),"unexpected-blob-status")
            loc=e.headers.get("Location")
        need(isinstance(loc,str) and 0<len(loc)<=8192,"bad-blob-redirect")
        u=urllib.parse.urlsplit(loc)
        need(u.scheme=="https" and u.hostname=="pkg-containers.githubusercontent.com" and
             u.port in (None,443) and u.username is None and u.password is None and not u.fragment,
             "unexpected-blob-storage")
        blob,_=get(loc,{"Accept-Encoding":"identity"},BLOB_SIZE)  # no bearer on redirected request
    verify_index(index)
    index_row=json_obj(index)["manifests"][0]
    need(index_row["size"]==len(raw),"index-child-size-mismatch")
    child=json_obj(raw)
    all_layer={"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:"+BLOB,
               "size":BLOB_SIZE,"annotations":{"org.opencontainers.image.title":BASENAME}}
    need(child["schemaVersion"]==2 and child["layers"]==[all_layer],"unexpected-pinned-layer")
    annotations=child["annotations"]
    need(annotations["org.opencontainers.image.ref.name"]==VERSION+".all" and
         annotations["sh.brew.bottle.digest"]==BLOB and
         annotations["sh.brew.tab"]==index_row["annotations"]["sh.brew.tab"],"authentic-tab-mismatch")
    verify_archive(blob)


def verify_index(raw):
    need(sha(raw)==INDEX,"wrong-oci-index")
    d=json_obj(raw)
    need(d["schemaVersion"]==2 and isinstance(d["manifests"],list) and len(d["manifests"])==1,"index-selection-mismatch")
    child=d["manifests"][0]
    a=child["annotations"]
    need(child["digest"]=="sha256:"+MANIFEST and child["mediaType"]=="application/vnd.oci.image.manifest.v1+json" and
         a["org.opencontainers.image.ref.name"]==VERSION+".all" and a["sh.brew.bottle.digest"]==BLOB,
         "unexpected-all-manifest")
    tab=json_obj(a["sh.brew.tab"])
    need(tab["runtime_dependencies"]==[] and tab["homebrew_version"]=="7.0.19-2-g1cb0bdd" and
         tab["changed_files"]==[],"unexpected-origin-tab-profile")
    return tab


def verify_archive(data):
    need(len(data)==BLOB_SIZE and sha(data)==BLOB,"wrong-official-blob")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:
        uncompressed=z.read(1024**2+1)
    need(len(uncompressed)<=1024**2,"bottle-tar-budget")
    prefix=f"ca-certificates/{VERSION}"
    qualified={f"{prefix}/{name}":digest for name,digest in FILES.items()}
    allowed_dirs={str(p) for name in qualified for p in PurePosixPath(name).parents if str(p)!="."}
    seen=set()
    got={}
    with tarfile.open(fileobj=io.BytesIO(uncompressed),mode="r:") as t:
        for f in t:
            need(f.name not in seen and len(seen)<20 and not f.sparse and
                 set(f.pax_headers)<={"mtime","atime","ctime","path"} and not f.linkname,
                 "unsupported-bottle-entry")
            seen.add(f.name)
            if f.isdir():
                need(f.name in allowed_dirs and f.mode & 0o7000==0 and f.size==0,"unexpected-bottle-directory")
                continue
            need(f.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and f.name in qualified and
                 0<f.size<=MAX and f.mode & 0o7000==0,"unexpected-bottle-file")
            with t.extractfile(f) as entry:
                b=entry.read(MAX+1)
            rel=f.name[len(prefix)+1:]
            need(sha(b)==qualified[f.name] and (f.mode&0o111)==(0o111 if rel==POST else 0),"public-file-hash-or-mode-mismatch")
            got[rel]=b
        need(not any(uncompressed[t.offset:]),"unexpected-trailing-archive-bytes")
    need(set(got)==set(FILES),"incomplete-bottle-files")
    return got


def cache_witness(cache):
    root=cache/"downloads"
    need(root==root.resolve(strict=True) and root.is_dir(),"private-cache-not-canonical")
    keys={}
    expected_blob=sha(BLOB_URL.encode())+"--"+BASENAME
    expected_index=sha(f"{BASE}/manifests/sha256:{INDEX}".encode())+"--"+f"ca-certificates-{VERSION}.bottle_manifest.json"
    with os.scandir(root) as files:
        for entry in files:
            need(len(keys)<4 and entry.name in (expected_blob,expected_index),"unexpected-cache-entry")
            data,st=read(Path(entry.path))
            digest=sha(data)
            need(digest not in keys,"duplicate-cache-object")
            if entry.name==expected_blob:
                verify_archive(data)
            else:
                verify_index(data)
            keys[digest]={"name":entry.name,"stat":stat_id(st)}
    need(set(keys)=={BLOB,INDEX},"fresh-brew-fetch-not-exact-official-cache")
    return {k:{"name":v["name"],"stat":list(v["stat"])} for k,v in keys.items()}


def system_stat_witness():
    out=[]
    for p in SYSTEM_KEYCHAINS:
        st=p.lstat()  # no keychain contents read by the verifier
        need(p.resolve(strict=True)==p and stat.S_ISREG(st.st_mode) and
             st.st_uid==0 and not os.access(p,os.W_OK),"system-keychain-not-readonly")
        out.append(list(stat_id(st)))
    return out


def canonical_tree(root,paths):
    observed=set()
    expected_dirs={str(PurePosixPath(p).parent) for p in paths if "/" in p}
    expected_dirs|={str(parent) for p in expected_dirs for parent in PurePosixPath(p).parents if str(parent)!="."}
    need(root==root.resolve(strict=True) and root.is_dir(),"unisolated-tree")
    for d,dirs,files in os.walk(root,followlinks=False):
        for name in dirs:
            p=Path(d)/name
            need(p.relative_to(root).as_posix() in expected_dirs and stat.S_ISDIR(p.lstat().st_mode),"linked-or-unknown-directory")
        for name in files:
            p=Path(d)/name
            k=p.relative_to(root).as_posix()
            need(k in paths and stat.S_ISREG(p.lstat().st_mode),"linked-or-unknown-file")
            observed.add(k)
    need(observed==paths,"unexpected-tree-shape")


def inspect_immutable_files(keg):
    # First original failing predicate, never print file data, digests, or mode.
    for rel,(read_stage,digest_stage,mode_stage) in (
        (PUBLIC,(Stage.PUBLIC_READ,Stage.PUBLIC_DIGEST,Stage.PUBLIC_MODE)),
        (POST,(Stage.POST_READ,Stage.POST_DIGEST,Stage.POST_MODE)),
        (EMBEDDED,(Stage.EMBEDDED_READ,Stage.EMBEDDED_DIGEST,Stage.EMBEDDED_MODE)),
    ):
        with diagnose(read_stage):
            b,s=read(keg/rel)
        with diagnose(digest_stage):
            need(sha(b)==FILES[rel],"installed-public-file-changed")
        with diagnose(mode_stage):
            need((s.st_mode&0o7111)==(0o111 if rel==POST else 0),"installed-public-file-changed")


def inspect_pour(prefix,brew_before,work):
    keg=prefix/KEG
    with diagnose(Stage.KEG):
        canonical_tree(keg,set(FILES)|{RECEIPT})
    inspect_immutable_files(keg)
    # Brew may regenerate SBOM metadata on pour. Its original share-only content
    # is authenticated in the archive; the installed metadata is not a trust input.
    with diagnose(Stage.SBOM):
        sbom, sbom_stat=read(keg/SBOM)
        need(sbom_stat.st_mode&0o7111==0 and json_obj(sbom).get("spdxVersion")=="SPDX-2.3","unexpected-sbom-profile")
    with diagnose(Stage.RECEIPT_STRUCTURE):
        raw_tab,receipt_stat=read(keg/RECEIPT)
        tab=json_obj(raw_tab)
        origin=tab["source"]
    with diagnose(Stage.RECEIPT_MODE):
        need(receipt_stat.st_mode&0o7111==0,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_POURED):
        need(tab["poured_from_bottle"] is True,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_BUILT):
        need(tab["built_as_bottle"] is True,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_CLOSURE):
        need(tab["runtime_dependencies"]==[],"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_ARCH):
        need(tab["arch"]=="arm64","unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_BREW):
        need(tab["homebrew_version"]=="7.0.19-2-g1cb0bdd","unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_REQUEST):
        need(tab["installed_on_request"] is True,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_API):
        need(tab["loaded_from_api"] is False,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_TAP):
        need(origin["tap"]=="homebrew/core","unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_CORE):
        need(origin["tap_git_head"]==CORE,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_VERSION):
        need(origin["versions"]["stable"]==VERSION,"unexpected-real-pour-receipt")
    with diagnose(Stage.RECEIPT_RECIPE):
        need(origin["path"]==str(prefix/"Library/Taps/homebrew/homebrew-core/Formula/c/ca-certificates.rb"),"unexpected-real-pour-receipt")
    with diagnose(Stage.SYSTEM):
        need(system_stat_witness()==brew_before["system_keychain_stats"],"system-keychain-stat-changed")
    with diagnose(Stage.TREE):
        canonical_tree(prefix/"etc/ca-certificates",{"cert.pem"})
    with diagnose(Stage.MODE):
        merged, mode=read(prefix/ETC)
        need(mode.st_mode&0o7777==0o644,"generated-certificate-output-mode-unknown")
    with diagnose(Stage.PUBLIC_PEM):
        public,_=read(keg/PUBLIC)
    compare_bundles(public,merged,work)
    # Keep host-specific results and all dynamic digests private for same-job drift only.
    return {"dynamic_bundle_sha256":sha(merged),"receipt_sha256":sha(raw_tab)}


PEM=re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----[ \t]*\r?\n?")


def der_certs(raw):
    out=[]
    end=0
    for m in PEM.finditer(raw):
        need(not raw[end:m.start()].strip() and len(out)<1024,"unsupported-pem-layout")
        der=base64.b64decode(b"".join(m[1].splitlines()),validate=True)
        need(0<len(der)<=32768,"unsupported-der-size")
        out.append(der)
        end=m.end()
    need(out and not raw[end:].strip(),"pem-malformed-or-empty")
    return out


def compare_bundles(public,merged,work):
    def openssl(args,data):
        p=subprocess.run(["/usr/bin/openssl",*args],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         cwd=work,env={"LC_ALL":"C","HOME":str(work),"PATH":"/usr/bin:/bin:/usr/sbin:/sbin"},
                         timeout=5,check=False)
        need(p.returncode==0 and 0<len(p.stdout)<=32768,"certificate-parser-failed")
        return p.stdout
    with diagnose(Stage.PUBLIC_PEM):
        public_fps=[sha(der) for der in der_certs(public)]
    with diagnose(Stage.MERGED_PEM):
        ders=der_certs(merged)
        got=[sha(der) for der in ders]
    with diagnose(Stage.PUBLIC_UNIQUE):
        need(len(public_fps)==113 and len(set(public_fps))==113,"public-anchor-preservation-or-uniqueness-failed")
    with diagnose(Stage.MERGED_UNIQUE):
        need(len(set(got))==len(got),"public-anchor-preservation-or-uniqueness-failed")
    with diagnose(Stage.PUBLIC_SUBSET):
        need(set(public_fps)<=set(got),"public-anchor-preservation-or-uniqueness-failed")
    for der in ders:
        with diagnose(Stage.DER):
            need(openssl(["x509","-inform","DER","-outform","DER"],der)==der,"noncanonical-certificate-der")
        with diagnose(Stage.SPKI):
            pub=openssl(["x509","-inform","DER","-pubkey","-noout"],der)
            spki=openssl(["pkey","-pubin","-outform","DER"],pub)
        with diagnose(Stage.EXCLUDED):
            need(sha(spki) not in MITIGATION,"excluded-spki-present")


def validate_paths(prefix,cache,work):
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    for p in (prefix,cache,work):
        need(p==p.resolve(strict=True) and p.is_dir() and p.is_relative_to(temp) and p!=temp,"runner-private-path-required")
    need(prefix!=cache and prefix!=work and not cache.is_relative_to(prefix) and work.is_relative_to(temp),
         "separate-run-prefix-and-cache-required")
    need(os.getuid()!=0,"no-root-qualification")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage",choices=("registry","before","after-install","after-test"))
    p.add_argument("paths",type=Path,nargs="*")
    a=p.parse_args()
    try:
        if a.stage=="registry":
            need(not a.paths,"invalid-registry-arguments")
            fetch_registry()
            print("official-ca-public-oci-and-bottle-pins-verified")
            return 0
        need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
             platform.system()=="Darwin" and platform.machine()=="arm64","hosted-apple-arm64-required")
        prefix,cache,work=a.paths
        validate_paths(prefix,cache,work)
        recipe=prefix/"Library/Taps/homebrew/homebrew-core/Formula/c/ca-certificates.rb"
        need(sha(read(recipe)[0])==RECIPE,"pinned-recipe-changed")
        before_path=work/"before.json"
        after_path=work/"after.json"
        if a.stage=="before":
            for rel in ("Cellar/ca-certificates","opt/ca-certificates","etc/ca-certificates"):
                loc=prefix/rel
                need(not loc.exists() and not loc.is_symlink(),"prefix-ca-not-empty")
            before_path.write_text(json.dumps({"cache":cache_witness(cache),"system_keychain_stats":system_stat_witness()}))
        else:
            with diagnose(Stage.BEFORE_SNAPSHOT):
                before=json_obj(read(before_path)[0])
            with diagnose(Stage.CACHE):
                need(cache_witness(cache)==before["cache"],"brew-cache-changed-or-refetched")
            observed=inspect_pour(prefix,before,work)
            if a.stage=="after-install":
                after_path.write_text(json.dumps(observed))
            else:
                with diagnose(Stage.TEST_DRIFT):
                    need(observed==json_obj(read(after_path)[0]),"test-modified-installed-trust-state")
                print(json.dumps({"status":"official-ca-all-bottle-hosted-proof-only",
                                  "modern_brew_commit":BREW,"core_commit":CORE,"recipe_sha256":RECIPE,
                                  "source_sha256":SOURCE,"oci_index_sha256":INDEX,"oci_manifest_sha256":MANIFEST,
                                  "bottle_blob_sha256":BLOB,"public_files_sha256":FILES,
                                  "normal_named_bottle_pour":True,"declared_default_post_install":True,
                                  "ordinary_recipe_test":True,"legacy_brew_4_4_17_qualified":False,"publication_admitted":False,
                                  "monterey_abi_verified":False,"monterey_runtime_verified":False},sort_keys=True))
    except StageFailure as exc:
        diagnose_failure(a.stage,exc.stage)
        return 2
    except Exception:
        diagnose_failure(a.stage,Stage.NO_MATCH)
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
