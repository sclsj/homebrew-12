#!/usr/bin/env python3
"""Private staged drop checks for one Homebrew packaging variant; never publishes."""
import argparse
import difflib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import struct
import tarfile

VERSION="8.8"
PACKAGE="html-xml-utils"
ROOT=f"{PACKAGE}/{VERSION}"
TAG="arm64_monterey"
STEM=f"{PACKAGE}--{VERSION}.{TAG}.bottle"
CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
UPSTREAM="98341c00c40c78a6a4acd01732acb4b461fcf19123f3b8e04aa727852c05b10d"
VARIANT="ec4f9217f115019acc107c5c8f1e698ec002562d3dca9c18837d4ad2132120a2"
EMBEDDED="108bbbb6e0b36f31618e256f6c129f8032cea792cfafea37e4ea2aa4b7917729"
SOURCE="950027e1780787ca88271570aae890e0ac9b906f764554c2dee263d4cf7b74b8"
COPYING="a7c75c8925341720cf259d8848f4e12397501d95ff3b1c3423894ed0b6cd93d0"
AB_HELPER="e602a3756c99b6d94b949e3d0c3e8361706a14fd6eb87bd7ce8f7dd996e54a2a"
HISTORY={"run_id":49896492099,"head_sha":"69a881e75697a87d3be68ad1b37c1279ff59ce75","result":"apple-iconv-variant-passed"}
DOC="share/doc/html-xml-utils/"
NOTICE=DOC+"MONTEREY-APPLE-ICONV-NOTICE.txt"
PATCH=DOC+"MONTEREY-APPLE-ICONV-RECIPE.patch"
RECEIPT="INSTALL_RECEIPT.json"
SBOM="sbom.spdx.json"
BIN=set(("asc2xml hxaddid hxcite hxclean hxcopy hxcount hxextract hxincl hxindex hxmkbib hxmultitoc hxname2id "
         "hxnormalize hxnsxml hxnum hxpipe hxprintlinks hxprune hxref hxremove hxselect hxtabletrans hxtoc "
         "hxuncdata hxunent hxunpipe hxunxmlns hxwls hxxmlns xml2asc").split())
SHA=re.compile(r"[0-9a-f]{64}")
SMALL=2*1024*1024
TAR_LIMIT=16*1024*1024

NOTICE_BYTES=b"""HTML/XML Utils 8.8: Apple system iconv package variation
Date of packaging change: 2026-12-16 (UTC)
Scope: Formula/h/html-xml-utils.rb, Homebrew Core packaging only.
The recipe adds -liconv to LDFLAGS on Darwin. This enables explicit
linkage to Apple's system libiconv; no third-party runtime formula is added.
The original W3C source archive and its COPYING notice are unchanged.
Upstream source: https://www.w3.org/Tools/HTML-XML-utils/html-xml-utils-8.8.tar.gz
Original packaging: https://github.com/Homebrew/homebrew-core/blob/a3533922a798949706845bbaf0a03f642ef1f7da/Formula/h/html-xml-utils.rb
The exact one-line packaging diff is MONTEREY-APPLE-ICONV-RECIPE.patch.
The complete W3C Software Notice and License appears in COPYING.
This private candidate is not an original upstream bottle or runtime/ABI certification.
"""


class Refusal(ValueError):
    def __init__(self,code):
        self.code=code


def need(x,code):
    if not x:
        raise Refusal(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file(path,cap=SMALL):
    need(path==path.resolve(strict=True),"input-path")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=cap,"input-type-or-size")
        data=f.read(cap+1)
        b=os.fstat(f.fileno())
        fields=lambda s:(s.st_dev,s.st_ino,s.st_nlink,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        need(len(data)==a.st_size and fields(a)==fields(b),"unstable-input")
    return data,stat.S_IMODE(a.st_mode)


def obj(raw):
    def collect(pairs):
        result={}
        for k,v in pairs:
            need(k not in result,"duplicate-json-field")
            result[k]=v
        return result
    data=json.loads(raw,object_pairs_hook=collect)
    need(isinstance(data,dict),"json-structure")
    return data


def verify_source(data):
    need(len(data)==434009 and sha(data)==SOURCE,"original-source-identity")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:
        tar=z.read(TAR_LIMIT+1)
    need(len(tar)<=TAR_LIMIT,"source-size")
    found=[]
    with tarfile.open(fileobj=io.BytesIO(tar),mode="r:") as a:
        for f in a:
            if f.name==f"{PACKAGE}-{VERSION}/COPYING":
                need(f.isfile() and not f.linkname and not f.sparse and f.size==2202,"original-w3c-notice")
                with a.extractfile(f) as entry:
                    found.append(entry.read(2203))
    need(len(found)==1 and sha(found[0])==COPYING,"original-w3c-notice")


def exact_provenance(original,variant):
    anchor=b'    ENV.append "CFLAGS", "-std=gnu89"\n'
    need(sha(original)==UPSTREAM and original.count(anchor)==1 and sha(variant)==VARIANT and
         original.replace(anchor,anchor+b'    ENV.append "LDFLAGS", "-liconv" if OS.mac?\n')==variant,
         "not-exact-one-line-variant")
    embedded,count=re.subn(rb"  bottle do.+?end\n\n?",b"",variant,flags=re.S)
    need(count==1 and sha(embedded)==EMBEDDED,"embedded-variant-identity")
    path="Formula/h/html-xml-utils.rb"
    patch="".join(difflib.unified_diff(original.decode().splitlines(keepends=True),
              variant.decode().splitlines(keepends=True),fromfile="a/"+path,tofile="b/"+path)).encode()
    return embedded,patch


def write_notices(keg,embedded,patch):
    need(keg.is_dir() and keg==keg.resolve(strict=True),"canonical-keg")
    need(file(keg/".brew/html-xml-utils.rb")[0]==embedded,"installed-embedded-variant")
    for n in ("COPYING",DOC+"COPYING"):
        b,m=file(keg/n,2202)
        need(len(b)==2202 and sha(b)==COPYING and m==0o644,"installed-w3c-notice")
    for n,data in ((NOTICE,NOTICE_BYTES),(PATCH,patch)):
        p=keg/n
        need(p.parent==p.parent.resolve(strict=True) and p.parent.is_dir(),"canonical-notice-directory")
        with os.fdopen(os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644),"wb") as f:
            f.write(data)
            os.fchmod(f.fileno(),0o644)


def safe_members(data):
    need(0<len(data)<=SMALL,"archive-size")
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as z:
        raw=z.read(TAR_LIMIT+1)
    need(len(raw)<=TAR_LIMIT,"archive-size")
    files={}
    dirs=set()
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
        for m in t:
            name=m.name
            components=name.split("/")
            need(m.name.isascii() and re.fullmatch(r"[A-Za-z0-9_.@+/\-]{1,240}",name) is not None and
                 all(x not in ("",".","..") for x in components) and
                 (name==ROOT or name.startswith(ROOT+"/")) and
                 not m.linkname and not m.sparse and
                 set(m.pax_headers)<={"mtime","atime","ctime","path"},"archive-path-type")
            rel=name[len(ROOT):].removeprefix("/")
            need(rel not in dirs and rel not in files and len(dirs)+len(files)<220,"archive-path-duplicate")
            if m.isdir():
                need(m.mode==0o755 and m.size==0,"archive-directory-profile")
                dirs.add(rel)
                continue
            need(m.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and 0<m.size<=SMALL and
                 m.mode in (0o444,0o644,0o555,0o755),"archive-file-profile")
            with t.extractfile(m) as f:
                b=f.read(SMALL+1)
            need(len(b)==m.size,"archive-member-size")
            files[rel]=(b,m.mode)
        need(not any(raw[t.offset:]),"archive-trailing-bytes")
    need("" in dirs,"archive-missing-root")
    required_dirs={str(p) for n in files for p in PurePosixPath(n).parents if p!=PurePosixPath(".")}
    need(required_dirs|{""}==dirs,"archive-directory-layout")
    return files


def native_bottle(meta,archive_digest,derived):
    d=obj(meta)
    need(set(d) in ({PACKAGE},{"homebrew/core/"+PACKAGE}),"stock-sidecar-name")
    e=next(iter(d.values()))
    f=e["formula"]
    bottle=e["bottle"]
    tags=bottle["tags"]
    need(f["name"]==PACKAGE and f["pkg_version"]==VERSION and f["tap_git_revision"]==derived and
         f["tap_git_path"]=="Formula/h/html-xml-utils.rb" and f["license"]=="W3C" and
         bottle["rebuild"]==0 and set(tags)=={TAG},"stock-sidecar-target")
    tag=tags[TAG]
    need(bottle["cellar"] in ("any_skip_relocation",":any_skip_relocation") and
         tag.get("cellar",bottle["cellar"]).lstrip(":")=="any_skip_relocation" and tag["sha256"]==archive_digest and
         tag["filename"]==f"{PACKAGE}-{VERSION}.{TAG}.bottle.tar.gz" and tag["local_filename"]==STEM+".tar.gz" and
         tag["tab"]["runtime_dependencies"]==[] and tag["tab"]["changed_files"]==[],
         "stock-sidecar-fixed-cellar-or-digest")


def archived_receipt(raw,derived):
    need(re.fullmatch(r"[0-9a-f]{40}",derived) is not None and derived!=CORE,"derived-core-head")
    r=obj(raw)
    src=r["source"]
    need(r["homebrew_version"]=="7.0.19" and r["arch"]=="arm64" and r["built_as_bottle"] is True and
         r["poured_from_bottle"] is False and r["loaded_from_api"] is False and
         r["runtime_dependencies"]==[] and r.get("changed_files")==[] and
         r.get("linkage_files")==[] and r.get("binary_relocation_files")==[] and
         src["tap_git_head"]==derived and src["tap"]=="homebrew/core" and src["spec"]=="stable" and
         src["versions"]["stable"]==VERSION,"archive-receipt-variant-closure")


def inspect_drop(raw,meta,embedded,patch,derived,provider):
    digest=sha(raw)
    native_bottle(meta,digest,derived)
    files=safe_members(raw)
    for n in ("COPYING",DOC+"COPYING"):
        b,m=files[n]
        need(len(b)==2202 and sha(b)==COPYING and m==0o644,"archive-w3c-notice")
    need(files[NOTICE]==(NOTICE_BYTES,0o644) and files[PATCH]==(patch,0o644),"archive-dated-variant-notice")
    need(files[".brew/html-xml-utils.rb"]==(embedded,0o644),"archive-embedded-variant")
    archived_receipt(files[RECEIPT][0],derived)
    need(obj(files[SBOM][0]).get("spdxVersion")=="SPDX-2.3","archive-sbom-profile")
    need({n.removeprefix("bin/") for n in files if n.startswith("bin/")}==BIN|{"hxcite-mkbib"},"archive-bin-set")
    for n,(b,m) in files.items():
        if n.startswith("bin/"):
            need(m&0o111==0o111,"archive-executable-mode")
        else:
            need(m&0o111==0,"archive-unexpected-executable")
            need(n in (RECEIPT,SBOM,"COPYING","AUTHORS","ChangeLog","NEWS","README","TODO",".brew/html-xml-utils.rb") or
                 re.fullmatch(r"share/(?:man/man1/[A-Za-z0-9-]+\.1(?:\.gz)?|doc/html-xml-utils/(?:COPYING|MONTEREY-APPLE-ICONV-(?:NOTICE\.txt|RECIPE\.patch)))",n)
                 is not None,"archive-unexpected-nonexecutable")
    need(files["bin/hxcite-mkbib"][0].startswith(b"#!"),"archive-script-profile")
    for n in sorted(BIN):
        syms=provider(files["bin/"+n][0])
        if n=="hxindex":
            need({b"_iconv",b"_iconv_open",b"_iconv_close"}<=syms,"archive-system-iconv-ordinal")
    return {"archive_sha256":digest,"metadata_sha256":sha(meta),
            "drop_scope":"private-modern-derived-recipe-only","upstream_recipe_sha256":UPSTREAM,
            "variant_recipe_sha256":VARIANT,"archive_embedded_variant_sha256":EMBEDDED,"source_sha256":SOURCE,
            "upstream_license_sha256":COPYING,"stock_outputs_byte_identical":False,
            "packaging_additions":[
                {"member_path":NOTICE,"mode":"0644","sha256":sha(NOTICE_BYTES),"date_utc":"2026-12-16",
                 "meaning":"dated disclosure of Homebrew linker recipe change; unchanged original W3C source"},
                {"member_path":PATCH,"mode":"0644","sha256":sha(patch),"date_utc":"2026-12-16",
                 "meaning":"single audited Apple system iconv linker flag diff to the Homebrew recipe"}],
            "derived_core_identity":derived,"prior_proof":HISTORY,"dependencies":{},
            "repour_verified":False,"release_eligible":False,"monterey_abi_verified":False,"monterey_runtime_verified":False}



def live_keg(keg):
    need(keg==keg.resolve(strict=True) and keg.is_dir(),"canonical-live-keg")
    paths={}
    count=0
    for root,dirs,names in os.walk(keg,followlinks=False):
        for n in dirs+names:
            p=Path(root)/n
            s=p.lstat()
            count+=1
            need(count<=220 and not stat.S_ISLNK(s.st_mode),"repour-tree-link-or-budget")
            if stat.S_ISDIR(s.st_mode):
                need(stat.S_IMODE(s.st_mode)==0o755,"repour-directory-mode")
                continue
            data,mode=file(p)
            small=p.relative_to(keg).as_posix()
            need(small not in paths,"repour-duplicate-input")
            paths[small]=(data,mode)
    return paths


def fresh_payload_snapshot(raw,keg):
    # The stock producer can generate/refresh these two control files. Each
    # archived control must already have passed the archive's dedicated checks;
    # all other freshly built bytes and modes must be identical to the archive.
    controls={RECEIPT,SBOM}
    left={n:v for n,v in safe_members(raw).items() if n not in controls}
    right={n:v for n,v in live_keg(keg).items() if n not in controls}
    need(left==right,"fresh-built-archive-payload-mismatch")


def repour_receipt(original,installed,stable_recipe,archive,begin,end):
    first,second=obj(original),obj(installed)
    need(first["poured_from_bottle"] is False and second["poured_from_bottle"] is True and
         second["built_as_bottle"] is True and second["runtime_dependencies"]==[] and
         first["source"]["path"]==str(stable_recipe),"repour-stock-receipt")
    # Only locally witnessed, typed, harmless fields written by the exact pinned
    # named stock pour. No broad JSON normalization or accepted version drift.
    recorded=second["time"]
    need(type(recorded) is int and 0<begin<=recorded<=end and end-begin<=900,"repour-stock-time")
    need(second["source"]["path"] in (str(archive),str(stable_recipe)),"repour-stock-recipe-origin")
    second["poured_from_bottle"]=first["poured_from_bottle"]
    second["time"]=first["time"]
    second["source"]["path"]=first["source"]["path"]
    need(first==second,"repour-receipt-unknown-change")


def repour_snapshot(raw,keg,stable_recipe,archive,begin,end,provider):
    a=safe_members(raw)
    b=live_keg(keg)
    need(a.keys()==b.keys(),"repour-changed-entry-set")
    for n,r in a.items():
        installed=b[n]
        if n==RECEIPT:
            need(installed[1]==r[1],"repour-receipt-mode")
            repour_receipt(r[0],installed[0],stable_recipe,archive,begin,end)
        elif n==SBOM:
            # No generic or historical package-specific exception here.
            need(installed==r,"repour-unknown-sbom-mutation")
        else:
            need(installed==r,"repour-immutable-bytes-or-mode")
    for n in sorted(BIN):
        syms=provider(b["bin/"+n][0])
        if n=="hxindex":
            need({b"_iconv",b"_iconv_open",b"_iconv_close"}<=syms,"repour-system-iconv-ordinal")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("upstream",type=Path)
    p.add_argument("variant",type=Path)
    p.add_argument("source",type=Path)
    modes=p.add_subparsers(dest="mode",required=True)
    w=modes.add_parser("prepare-notices")
    w.add_argument("keg",type=Path)
    d=modes.add_parser("inspect-drop")
    d.add_argument("archive",type=Path)
    d.add_argument("native_meta",type=Path)
    d.add_argument("derived_core")
    f=modes.add_parser("inspect-fresh-live")
    f.add_argument("archive",type=Path)
    f.add_argument("native_meta",type=Path)
    f.add_argument("derived_core")
    f.add_argument("keg",type=Path)
    r=modes.add_parser("inspect-repour")
    r.add_argument("archive",type=Path)
    r.add_argument("native_meta",type=Path)
    r.add_argument("derived_core")
    r.add_argument("keg",type=Path)
    r.add_argument("stable_recipe_path",type=Path)
    r.add_argument("pour_begin",type=int)
    r.add_argument("pour_end",type=int)
    a=p.parse_args()
    try:
        verify_source(file(a.source,434009)[0])
        embedded,patch=exact_provenance(file(a.upstream,10000)[0],file(a.variant,10000)[0])
        if a.mode=="prepare-notices":
            write_notices(a.keg,embedded,patch)
        else:
            script=Path(__file__).resolve().with_name("check-html-xml-utils88-apple-iconv-ab.py")
            need(sha(file(script)[0])==AB_HELPER,"prior-verified-checker-identity")
            provider=runpy.run_path(str(script))["dylib_ordinals_and_iconv"]
            need(a.archive.name==STEM+".tar.gz" and a.native_meta.name==STEM+".json","stock-filenames")
            raw=file(a.archive)[0]
            report=inspect_drop(raw,file(a.native_meta)[0],embedded,patch,a.derived_core,provider)
            if a.mode=="inspect-fresh-live":
                fresh_payload_snapshot(raw,a.keg)
            if a.mode=="inspect-repour":
                repour_snapshot(raw,a.keg,a.stable_recipe_path,a.archive,a.pour_begin,a.pour_end,provider)
                # Tests run through unchanged Brew outside this isolated byte checker.
                report["repour_verified"]=True
            print(json.dumps(report,sort_keys=True))
    except (ValueError,KeyError,TypeError,OSError,tarfile.TarError,struct.error) as e:
        print(e.code if isinstance(e,Refusal) else "candidate-unclassified-refusal")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
