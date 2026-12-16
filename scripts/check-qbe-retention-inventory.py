#!/usr/bin/env python3
"""QBE candidate prerequisite: verify exact package files, never export the tar."""
import gzip
import hashlib
import io
import json
import re
import tarfile
from pathlib import PurePosixPath

QBE_RECIPE_SHA="6a54c6fa39287645b7a183a73820cf9da59f6b5be1cc01012f66e1b8da94512c"
QBE_SOURCE_SHA="d587905d620dc5e1d2bfa7c2cc642b9b837aa89a3188c6e37b53d756cf66e320"
QBE_NOTICE_SHA="add7f24e6d31aab495e9741f0c10ece97fda25a33047c423bfcd7b1db330653a"
QBE_URL="https://c9x.me/compile/release/qbe-1.3.tar.xz"
RECIPE_ROW=".brew/qbe.rb"
RECEIPT="INSTALL_RECEIPT.json"
SBOM="sbom.spdx.json"
MODERN_BREW="b8443ca5951c6e793802490f83ebfab3c45aa338"
CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
ROOT=("qbe","1.3")
FILES={"bin/qbe",RECIPE_ROW,"LICENSE","README",RECEIPT,SBOM}
DIRS={"qbe","qbe/1.3","qbe/1.3/bin","qbe/1.3/.brew"}
SECRET=re.compile(rb"-----BEGIN [^\r\n]{0,40}PRIVATE KEY-----|github_pat_[A-Za-z0-9_]{30,}|gh[pousr]_[A-Za-z0-9]{25,}|Authorization:[ \t]*Bearer[ \t]+[A-Za-z0-9._/+=-]{16,}",re.I)
HOST_PATH=re.compile(rb"/(?:Users/|home/|private/|tmp/|var/folders/|Volumes/)|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",re.I)
GZIP_CAP=8*1024**2


def need(ok,label):
    if not ok:
        raise ValueError(label)


def h(b):
    return hashlib.sha256(b).hexdigest()


def embedded_recipe(recipe, expected=QBE_RECIPE_SHA):
    need(h(recipe)==expected,"wrong-exact-original-recipe")
    # The exact stock 7.0.19 FormulaInstaller transform on this pinned formula.
    chunks=re.findall(rb"  bottle do.+?end\n\n?",recipe,flags=re.S)
    need(len(chunks)==1 and chunks[0].startswith(b"  bottle do\n"),"wrong-original-bottle-stanza")
    out=recipe.replace(chunks[0],b"",1)
    need(out.startswith(b"class Qbe < Formula\n") and
         b"  deny_network_access!\n" in out and b"  test do\n" in out,"wrong-qbe-reviewed-recipe")
    return out


def object_json(data):
    def unique(rows):
        out={}
        for k,v in rows:
            need(k not in out,"duplicate-embedded-metadata-key")
            out[k]=v
        return out
    ans=json.loads(data,object_pairs_hook=unique)
    need(isinstance(ans,dict),"wrong-embedded-metadata-shape")
    return ans


def archives_match(raw,recipe,source):
    need(0<len(raw)<=4*1024**2 and h(source)==QBE_SOURCE_SHA,"wrong-source-or-archive-limit")
    with tarfile.open(fileobj=io.BytesIO(source),mode="r:xz") as upstream:
        marker={}
        for rel in ("README","LICENSE"):
            m=upstream.getmember("qbe-1.3/"+rel)
            need(m.isfile() and 0<m.size<32_768,"unbounded-notice-or-readme")
            with upstream.extractfile(m) as file:
                marker[rel]=file.read(m.size+1)
    need(h(marker["LICENSE"])==QBE_NOTICE_SHA,"wrong-exact-mit")
    return check_archive(raw,embedded_recipe(recipe),marker)


def check_archive(raw,expected_recipe,notices):
    need(0<len(raw)<=4*1024**2,"original-archive-limit")
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        plain=f.read(GZIP_CAP+1)
    need(0<len(plain)<=GZIP_CAP,"expanded-archive-limit")
    found={}
    entries=set()
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for m in z:
            p=PurePosixPath(m.name)
            need(str(p)==m.name and m.name not in entries and not m.pax_headers and not m.issparse() and
                 not m.linkname and not m.mode&0o7000,"noncanonical-original-bottle-member")
            entries.add(m.name)
            if m.isdir():
                need(m.name in DIRS and m.size==0,"unknown-bottle-directory")
                continue
            need(p.parts[:2]==ROOT and m.isfile() and 0<m.size<=2_097_152,"unknown-bottle-member-type")
            label=PurePosixPath(*p.parts[2:]).as_posix()
            need(label in FILES,"unexpected-bottle-member")
            with z.extractfile(m) as f:
                body=f.read(m.size+1)
            need(len(body)==m.size and not SECRET.search(body),"potential-private-bottle-content")
            need(not m.mode&0o111 or label=="bin/qbe","unexpected-executable")
            if label=="bin/qbe":
                need(body.startswith(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01") and m.mode&0o111 and
                     not HOST_PATH.search(body),"wrong-binary-or-host-path")
            if label==RECIPE_ROW:
                need(body==expected_recipe,"wrong-stock-embedded-recipe-rendering")
            if label in notices:
                need(body==notices[label],"copied-upstream-content-differs")
            if label in {RECEIPT,SBOM}:
                need(not HOST_PATH.search(body),"embedded-metadata-private-path-or-email")
            found[label]=body
        need(len(plain)-z.offset>=1024 and not any(plain[z.offset:]),"unexpected-bottle-tar-trailer")
    need(set(found)==FILES,"not-the-six-exact-bottle-files")
    return found


def sbom_attestation(body):
    d=object_json(body)
    allowed={"SPDXID","spdxVersion","name","creationInfo","dataLicense","documentNamespace",
             "documentDescribes","files","packages","relationships"}
    need(set(d)==allowed and d["SPDXID"]=="SPDXRef-DOCUMENT" and d["spdxVersion"]=="SPDX-2.3" and
         d["name"]=="SBOM-SPDX-qbe-1.3" and d["dataLicense"]=="CC0-1.0" and
         d["documentNamespace"]=="https://formulae.brew.sh/spdx/qbe-1.3.json","unexpected-stock-bottling-sbom")
    origin="SPDXRef-Archive-qbe-src"; file="SPDXRef-File-qbe"
    checksums=[{"algorithm":"SHA256","checksumValue":QBE_SOURCE_SHA}]
    info=d["creationInfo"]
    need(set(info)=={"created","creators"} and info["creators"]==["Tool: https://github.com/Homebrew/brew"] and
         re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",info["created"]),"unexpected-sbom-creation-identity")
    need(d["files"]==[{"SPDXID":file,"fileName":"qbe-1.3.tar.xz","checksums":checksums}] and
         d["relationships"]==[{"spdxElementId":file,"relationshipType":"PACKAGE_OF","relatedSpdxElement":origin}],
         "unexpected-sbom-file-or-dependency")
    need(isinstance(d["packages"],list) and len(d["packages"])==1,"unexpected-sbom-package-count")
    src,=d["packages"]
    need(set(src)=={"SPDXID","name","versionInfo","filesAnalyzed","licenseDeclared","builtDate","licenseConcluded",
                    "downloadLocation","copyrightText","externalRefs","checksums"} and src["SPDXID"]==origin and
         src["name"]=="qbe" and src["versionInfo"]=="1.3" and src["filesAnalyzed"] is False and
         src["licenseDeclared"]==src["copyrightText"]=="NOASSERTION" and src["licenseConcluded"]=="MIT" and
         src["builtDate"]==info["created"] and src["downloadLocation"]==QBE_URL and src["checksums"]==checksums and
         src["externalRefs"]==[{"referenceCategory":"PACKAGE-MANAGER","referenceLocator":"pkg:brew/homebrew/core/qbe@1.3",
                                "referenceType":"purl"}],"unexpected-sbom-source-or-license")
    need(d["documentDescribes"]==[origin],"unexpected-sbom-package-identifiers")


def verify_pair(raw,bottle_json,recipe,source):
    """Prerequisite only. Receipt exists inside archive; never emit it."""
    members=archives_match(raw,recipe,source)
    sbom_attestation(members[SBOM])
    rec=object_json(members[RECEIPT])
    obj=object_json(bottle_json)
    need(set(obj) in ({"qbe"},{"homebrew/core/qbe"}),"wrong-original-metadata-formula")
    item,=obj.values()
    f=item["formula"]; b=item["bottle"]
    tag=b["tags"]["arm64_monterey"]
    locations=[x["cellar"] for x in (tag,b) if "cellar" in x]
    need(f["name"]=="qbe" and f["pkg_version"]=="1.3" and f["tap_git_path"]=="Formula/q/qbe.rb" and
         f["tap_git_revision"]==CORE and set(b["tags"])=={"arm64_monterey"} and b["rebuild"]==0 and
         tag["sha256"]==h(raw) and locations and len(set(locations))==1 and
         locations[0] in {"any_skip_relocation",":any_skip_relocation"},"not-the-exact-fresh-original-no-relocation-bottle")
    need(rec["poured_from_bottle"] is False and rec["runtime_dependencies"]==[] and
         rec.get("loaded_from_api") is False and rec.get("time") is None and rec.get("arch")=="arm64" and
         rec["source"]["tap"]=="homebrew/core" and rec["source"]["versions"]["stable"]=="1.3",
         "unexpected-original-bottled-receipt")
    return {"state":"six-exact-members-and-stock-sbom-measured-receipt-review-still-required",
            "archive_sha256":h(raw),"metadata_sha256":h(bottle_json),
            "embedded_recipe_sha256":h(members[RECIPE_ROW]),
            "embedded_receipt_sha256":h(members[RECEIPT]),"embedded_sbom_sha256":h(members[SBOM]),
            "retention_admitted":False,"ordinary_legacy_pour_verified":False,"publication_admitted":False}


def receipt_attestation(body):
    """Validate all actual stock Tab values; don't export any raw metadata."""
    d=object_json(body)
    required={"homebrew_version","used_options","unused_options","built_as_bottle","poured_from_bottle",
              "loaded_from_api","loaded_from_internal_api","installed_on_request","changed_files","time",
              "source_modified_time","compiler","aliases","runtime_dependencies","source","arch","built_on"}
    optional={"stdlib","built_prefix","linkage_files","binary_relocation_files","relocated_files"}
    need(required<=set(d) and set(d)<=required|optional,"unknown-original-receipt-keys")
    need(re.fullmatch(r"7\.0\.19(?:-0-g(?:b8443ca[0-9a-f]{0,33}))?",d["homebrew_version"]) and
         d["built_as_bottle"] is True and d["poured_from_bottle"] is False and
         d["loaded_from_api"] is False and d["loaded_from_internal_api"] is False and
         d["installed_on_request"] is True and d["time"] is None and
         type(d["source_modified_time"]) is int and 1<=d["source_modified_time"]<=4_102_444_800 and
         d["arch"]=="arm64" and d["compiler"]=="clang" and d.get("stdlib") in {None,"libcxx"} and
         d.get("built_prefix") in {None,"/opt/homebrew"},"unexpected-nonpublic-receipt-build-values")
    need(all(d[k]==[] for k in ("used_options","unused_options","aliases","runtime_dependencies")) and
         all(d.get(k) in (None,[]) for k in ("changed_files","linkage_files","binary_relocation_files","relocated_files")),
         "unexpected-receipt-options-relocation-or-closure")
    s=d["source"]
    need(set(s)=={"tap","tap_git_head","spec","path","versions"} and s["tap"]=="homebrew/core" and
         s["tap_git_head"]==CORE and s["spec"]=="stable" and
         s["path"]=="/opt/homebrew/Library/Taps/homebrew/homebrew-core/Formula/q/qbe.rb",
         "unexpected-receipt-source-provenance")
    v=s["versions"]
    need(set(v)=={"stable","head","version_scheme","compatibility_version"} and v["stable"]=="1.3" and
         v["head"]=="HEAD" and v["version_scheme"]==0 and v["compatibility_version"] is None,
         "unexpected-receipt-source-version")
    b=d["built_on"]
    need(set(b)=={"os","os_version","cpu_family","xcode","clt","preferred_perl"} and
         b["os"] in {"Macintosh","Darwin","macOS","MacOS"} and
         re.fullmatch(r"(?:12|15)(?:\.[0-9]{1,2}){1,2}",b["os_version"]) and
         b["cpu_family"] in {"arm","arm64","dunno","unknown","firestorm","icestorm","avalanche","blizzard",
                            "everest","sawtooth","ibiza","palma","lobos","donan","brava","tahiti"} and
         all(b[k] is None or re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,2}){0,3}",b[k])
             for k in ("xcode","clt","preferred_perl")),"unexpected-private-or-unknown-receipt-host-values")
    return {"schema":"approved-schema","archive_time_removed":True,"public_build_metadata_only":True}
