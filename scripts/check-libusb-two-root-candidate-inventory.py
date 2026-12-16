#!/usr/bin/env python3
"""Future-candidate inspection only: no extraction, upload, retention or release."""
import argparse
import gzip
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import struct
import tarfile

path=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("proof",path/"check-libusb-two-root-mixed-proof.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
PRIVATE=re.compile(rb"-----BEGIN [^\r\n]{0,40}PRIVATE KEY-----|github_pat_[a-z0-9_]{30,}|gh[pousr]_[a-z0-9]{25,}|Authorization:[ \t]*Bearer|/(?:Users/|home/|private/|tmp/|var/folders/|Volumes/)",re.I)
SYSTEM={"/usr/lib/libSystem.B.dylib","/usr/lib/libc++.1.dylib"}
USB={"@@HOMEBREW_PREFIX@@/opt/libusb/lib/libusb-1.0.0.dylib",
     "@@HOMEBREW_CELLAR@@/libusb/1.0.30/lib/libusb-1.0.0.dylib",
     "/opt/homebrew/opt/libusb/lib/libusb-1.0.0.dylib",
     "/opt/homebrew/Cellar/libusb/1.0.30/lib/libusb-1.0.0.dylib"}
EXO_LOCAL={"liblabjackusb-2.7.0.dylib","@rpath/liblabjackusb-2.7.0.dylib","@loader_path/../../lib/liblabjackusb-2.7.0.dylib",
           "@@HOMEBREW_CELLAR@@/exodriver/2.7.0/lib/liblabjackusb-2.7.0.dylib",
           "/opt/homebrew/Cellar/exodriver/2.7.0/lib/liblabjackusb-2.7.0.dylib",
           "@@HOMEBREW_PREFIX@@/opt/exodriver/lib/liblabjackusb-2.7.0.dylib",
           "/opt/homebrew/opt/exodriver/lib/liblabjackusb-2.7.0.dylib"}
RECEIPT="INSTALL_RECEIPT.json"
SBOM="sbom.spdx.json"
DOCS={"README","README.md","COPYING","AUTHORS","NEWS","ChangeLog","INSTALL","INSTALL.Linux","INSTALL.MacOSX","CHANGELOG"}


def need(ok):
    if not ok:
        raise ValueError("unreviewed")


def unpack(raw,cap):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as f:
        b=f.read(cap+1)
    need(0<len(b)<=cap)
    return b


def no_private(body):
    need(not PRIVATE.search(body))


def exact_source_files(raw,name):
    r=m.ROOTS[name]; need(len(raw)==r["size"] and m.h(raw)==r["source"])
    picks=set(DOCS)|{"docs/dfu-programmer.1","liblabjackusb/labjackusb.h"}
    out={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:gz") as z:
        for mem in z:
            root,_,rel=mem.name.partition("/")
            if rel not in picks:
                continue
            need(root==name+"-"+r["version"] and rel not in out and mem.isfile() and 0<mem.size<=1_048_576)
            with z.extractfile(mem) as stream:
                b=stream.read(mem.size+1)
            need(len(b)==mem.size)
            out[rel]=b
    return out


def recipe_bytes(raw,name):
    need(m.h(raw)==m.ROOTS[name]["recipe"])
    body,n=re.subn(rb"  bottle do.+?end\n\n?",b"",raw,flags=re.S)
    need(n==1 and b"  deny_network_access!\n" in body and b"  test do\n" in body)
    return body


def pin_shape(raw,name,stock,orig):
    base=(name,m.ROOTS[name]["version"])
    expected_bin={"bin/dfu-programmer"} if name=="dfu-programmer" else {
       "lib/liblabjackusb-2.7.0.dylib","share/exodriver/testModbusFunctions"}
    known_dirs={"bin","share","share/man","share/man/man1","share/exodriver","lib","include",".brew"}
    meta={f".brew/{name}.rb",RECEIPT,SBOM}
    seen=set();files={};binary={};links={}
    plain=unpack(raw,32*1024**2)
    with tarfile.open(fileobj=io.BytesIO(plain),mode="r:") as z:
        for x in z:
            p=PurePosixPath(x.name)
            need(len(seen)<120 and x.name not in seen and str(p)==x.name and
                 (p.parts[:2]==base or x.isdir() and p.parts==base[:1]) and
                 all(re.fullmatch("[A-Za-z0-9._+-]{1,96}",a) and a not in {".",".."} for a in p.parts))
            seen.add(x.name)
            need(not x.issparse() and not x.pax_headers and not x.mode&0o7000 and 0<=x.size<=16*1024**2)
            label="/".join(p.parts[2:])
            if x.isdir():
                need((not label or label in known_dirs) and not x.linkname and x.size==0)
                continue
            if x.issym():
                need(name=="exodriver" and label=="lib/liblabjackusb.dylib" and x.size==0)
                links[label]=x.linkname
                continue
            need(x.isfile() and not x.linkname and label)
            with z.extractfile(x) as f:
                body=f.read(x.size+1)
            need(len(body)==x.size)
            no_private(body)
            if label in expected_bin:
                need(x.mode&0o111)
                binary[label]=body
            else:
                need(not x.mode&0o111)
                if label in meta:
                    if label==f".brew/{name}.rb": need(body==stock)
                elif label in DOCS:
                    need(body==orig.get(label))
                elif name=="dfu-programmer" and label in {"share/man/man1/dfu-programmer.1","share/man/man1/dfu-programmer.1.gz"}:
                    need((unpack(body,256*1024) if label.endswith(".gz") else body)==orig.get("docs/dfu-programmer.1"))
                elif name=="exodriver" and label=="include/labjackusb.h":
                    need(body==orig.get("liblabjackusb/labjackusb.h"))
                else:
                    raise ValueError("unreviewed")
            files[label]=body
        need(len(plain)-z.offset>=1024 and not any(plain[z.offset:]))
    need(meta<=files.keys() and binary.keys()==expected_bin and set(files).isdisjoint(links))
    if name=="dfu-programmer":
        need("COPYING" in files and len({"share/man/man1/dfu-programmer.1","share/man/man1/dfu-programmer.1.gz"}&files.keys())==1)
    else:
        need({"README","include/labjackusb.h"}<=files.keys() and set(links)=={"lib/liblabjackusb.dylib"})
    return files,binary,links


def macho(data):
    need(len(data)>=32 and data[:8]==b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01")
    _,_,_,filetype,number,length,_,_=struct.unpack_from("<8I",data)
    need(filetype in (2,6) and 0<number<=160 and 32+length<=len(data))
    pos=32; names=set(); identifiers=set()
    for i in range(number):
        need(pos+8<=32+length)
        cmd,size=struct.unpack_from("<2I",data,pos)
        need(size>=8 and size%8==0 and pos+size<=32+length)
        if cmd in {0xc,0xd,0x18,0x1f,0x20,0x23,0x80000018,0x8000001f,0x80000023}:
            need(size>=24)
            off=struct.unpack_from("<I",data,pos+8)[0]
            need(24<=off<size and b"\0" in data[pos+off:pos+size])
            label=data[pos+off:pos+size].split(b"\0",1)[0].decode("ascii",errors="strict")
            need(label and len(label)<300)
            (identifiers if cmd==0xd else names).add(label)
        pos+=size
    need(pos==32+length)
    return filetype,names,identifiers


def linkage(name,binary,links):
    if name=="exodriver":
        need(links=={"lib/liblabjackusb.dylib":"liblabjackusb-2.7.0.dylib"})
    else:
        need(links=={})
    for rel,data in binary.items():
        filetype,lib,ident=macho(data)
        if rel.endswith("testModbusFunctions"):
            need(filetype==2 and bool(lib&EXO_LOCAL) and lib<=SYSTEM|EXO_LOCAL|USB and not ident)
        elif rel.endswith(".dylib"):
            need(filetype==6 and len(ident)==1 and ident<=EXO_LOCAL and bool(lib&USB) and lib<=USB|SYSTEM)
        else:
            need(filetype==2 and bool(lib&USB) and lib<=USB|SYSTEM and not ident)


def tab(body,name,files):
    d=m.parse(body); r=m.ROOTS[name]
    req={"homebrew_version","used_options","unused_options","built_as_bottle","poured_from_bottle",
         "loaded_from_api","loaded_from_internal_api","installed_on_request","changed_files","time",
         "source_modified_time","compiler","aliases","runtime_dependencies","source","arch","built_on"}
    extra={"stdlib","built_prefix","linkage_files","binary_relocation_files","relocated_files"}
    need(req<=d.keys() and d.keys()<=req|extra and re.fullmatch(r"7\.0\.19(?:-0-gb8443ca[0-9a-f]{0,33})?",d["homebrew_version"]))
    need(d["built_as_bottle"] is True and d["poured_from_bottle"] is False and d["loaded_from_api"] is False and
         d["loaded_from_internal_api"] is False and d["installed_on_request"] is True and d["time"] is None and
         d["arch"]=="arm64" and d["compiler"]=="clang" and d.get("built_prefix") in {None,"/opt/homebrew"} and
         d.get("stdlib") in {None,"libcxx"} and type(d["source_modified_time"]) is int and 0<d["source_modified_time"]<4_102_444_800)
    need(all(d[k]==[] for k in ("used_options","unused_options","aliases")))
    for k in ("changed_files","linkage_files","binary_relocation_files","relocated_files"):
        v=d.get(k)
        need(v is None or isinstance(v,list) and len(v)<=len(files) and set(v)<=files.keys())
    src=d["source"]
    need(set(src)=={"path","tap","tap_git_head","spec","versions"} and src["path"]==
         "/opt/homebrew/Library/Taps/homebrew/homebrew-core/"+r["path"] and
         src["tap"]=="homebrew/core" and src["tap_git_head"]==m.CORE and src["spec"]=="stable")
    versions=src["versions"]
    need(set(versions)=={"head","stable","version_scheme","compatibility_version"} and versions["head"]=="HEAD" and
         versions["stable"]==r["version"] and versions["version_scheme"]==0 and versions["compatibility_version"] is None)
    dep,=d["runtime_dependencies"]
    need(set(dep)<={"full_name","version","revision","bottle_rebuild","pkg_version","declared_directly","compatibility_version"} and
         dep["full_name"] in {"libusb","homebrew/core/libusb"} and dep["version"]==dep["pkg_version"]=="1.0.30" and
         dep["revision"]==0 and dep["declared_directly"] is True and dep.get("compatibility_version") is None and
         dep.get("bottle_rebuild",0)==0)
    host=d["built_on"]
    need(set(host)=={"os","os_version","cpu_family","xcode","clt","preferred_perl"} and
         host["os"] in {"Macintosh","Darwin","macOS","MacOS"} and re.fullmatch(r"(?:12|15)(?:\.\d{1,2}){1,2}",host["os_version"]) and
         host["cpu_family"] in {"arm","arm64","dunno","unknown","firestorm","icestorm","avalanche","blizzard",
                                "everest","sawtooth","ibiza","palma","lobos","donan","brava","tahiti"} and
         all(host[k] is None or re.fullmatch(r"\d{1,2}(?:\.\d{1,2}){0,3}",host[k])
             for k in ("xcode","clt","preferred_perl")))


def sbom(body,name):
    r=m.ROOTS[name]; d=m.parse(body); ver=r["version"]
    pkg=f"SPDXRef-Archive-{name}-src"; member=f"SPDXRef-File-{name}"
    checksum=[{"algorithm":"SHA256","checksumValue":r["source"]}]
    need(set(d)=={"SPDXID","spdxVersion","name","creationInfo","dataLicense","documentNamespace","documentDescribes",
                  "files","packages","relationships"} and d["SPDXID"]=="SPDXRef-DOCUMENT" and
         d["spdxVersion"]=="SPDX-2.3" and d["dataLicense"]=="CC0-1.0" and d["name"]==f"SBOM-SPDX-{name}-{ver}" and
         d["documentNamespace"]==f"https://formulae.brew.sh/spdx/{name}-{ver}.json")
    t=d["creationInfo"]
    need(set(t)=={"created","creators"} and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z",t["created"]) and
         t["creators"]==["Tool: https://github.com/Homebrew/brew"])
    need(d["files"]==[{"SPDXID":member,"fileName":r["url"].rsplit("/",1)[1],"checksums":checksum}] and
         d["documentDescribes"]==[pkg] and
         d["relationships"]==[{"spdxElementId":member,"relationshipType":"PACKAGE_OF","relatedSpdxElement":pkg}])
    entry,=d["packages"]
    links=[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl",
            "referenceLocator":f"pkg:brew/homebrew/core/{name}@{ver}"}]
    gh={"dfu-programmer":"dfu-programmer/dfu-programmer","exodriver":"labjack/exodriver"}[name]
    ext=entry["externalRefs"]
    if ext!=links:
        need(ext==links+[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl",
                          "referenceLocator":f"pkg:github/{gh}@v{ver}"}])
    need(entry=={"SPDXID":pkg,"name":name,"versionInfo":ver,"filesAnalyzed":False,"licenseDeclared":"NOASSERTION",
                 "builtDate":t["created"],"licenseConcluded":"MIT" if name=="exodriver" else "GPL-2.0-or-later",
                 "downloadLocation":r["url"],"copyrightText":"NOASSERTION","externalRefs":ext,"checksums":checksum})


def metadata(raw,name,digest):
    d=m.parse(raw);r=m.ROOTS[name]
    need(set(d) in ({name},{"homebrew/core/"+name}))
    entry,=d.values(); f,b=entry["formula"],entry["bottle"]
    need(f["name"]==name and f["pkg_version"]==r["version"] and f["tap_git_path"]==r["path"] and
         f["tap_git_revision"]==m.CORE and type(b["rebuild"]) is int and b["rebuild"]==0 and set(b["tags"])=={m.TARGET})
    tag=b["tags"][m.TARGET]
    need(tag["sha256"]==digest and tag["local_filename"]==f"{name}--{r['version']}.{m.TARGET}.bottle.tar.gz")
    cellars=[x["cellar"] for x in (b,tag) if "cellar" in x]
    need(cellars and len(set(cellars))==1)
    return {"any":"1",":any":"1","any_skip_relocation":"2",":any_skip_relocation":"2","/opt/homebrew/Cellar":"3"}.get(cellars[0],"4")


CHECK_ERRORS=(ValueError,OSError,TypeError,KeyError,AttributeError,EOFError,tarfile.TarError,struct.error)


def evaluate(raw,meta,name,stock,source):
    try:
        label=metadata(meta,name,m.h(raw))
    except CHECK_ERRORS:
        label="5"
    try:
        files,binary,links=pin_shape(raw,name,stock,source)
    except CHECK_ERRORS:
        return label+"7000"
    bins=[]
    for fn,args in ((linkage,(name,binary,links)),(tab,(files[RECEIPT],name,files)),(sbom,(files[SBOM],name))):
        try:
            fn(*args)
            bins.append("1")
        except CHECK_ERRORS:
            bins.append("7")
    return label+"1"+"".join(bins)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("work","core","cache"): p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    try:
        env=os.environ
        need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and
             env.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and env.get("GITHUB_REF")==
             "refs/heads/dot/monterey-libusb-two-root-candidate-inventory" and int(env["GITHUB_RUN_ID"])>49881762912 and
             int(env["GITHUB_RUN_ATTEMPT"])>0 and env["GITHUB_SHA"]==env["GITHUB_WORKFLOW_SHA"] and
             env.get("GITHUB_WORKFLOW_REF")=="sclsj/homebrew-12/.github/workflows/monterey-libusb-two-root-candidate-inventory.yml@"+env.get("GITHUB_REF","") and
             re.fullmatch(r"[a-f0-9]{40}",env["GITHUB_SHA"]))
        work=a.work.resolve(strict=True)
        need(work==Path(env["RUNNER_TEMP"]).resolve()/f"libusb-original-stage-{env['GITHUB_RUN_ID']}-{env['GITHUB_RUN_ATTEMPT']}")
        need(a.cache==(work/"build-cache").resolve(strict=True))
        m.recipe_pins(a.core)
        prior=m.file_json(work/"mixed-proof.json")
        need(prior["status"]=="fresh-exact-libusb-two-root-modern-build-use-proof-only" and
             prior["retained"] is False and prior["staged_libusb_archive_sha256"]==m.LIBUSB)
        values={}
        for name,r in m.ROOTS.items():
            source=next((f for f in (a.cache/"downloads").iterdir() if
                         not f.is_symlink() and f.stat().st_size==r["size"] and m.h(m.bounded(f,r["size"]))==r["source"]),None)
            need(source is not None)
            original=exact_source_files(m.bounded(source,r["size"]),name)
            stem=f"{name}--{r['version']}.{m.TARGET}.bottle"
            raw=m.bounded(work/"results"/(stem+".tar.gz"),16*1024**2)
            meta=m.bounded(work/"results"/(stem+".json"),512*1024)
            pin=prior["fresh"][name]
            need(m.h(raw)==pin["archive_sha256"] and m.h(meta)==pin["original_metadata_sha256"])
            code=evaluate(raw,meta,name,recipe_bytes(m.bounded(a.core/r["path"],16384),name),original)
            values[name]=code
        print(json.dumps({"schema":1,"decision":"reviewed" if all(re.fullmatch(r"[12]1111",x) for x in values.values()) else "refused",
                          "dfu":values["dfu-programmer"],"exo":values["exodriver"],"retention_admitted":False,
                          "legacy_verified":False,"publication_admitted":False,"run":int(env["GITHUB_RUN_ID"]),
                          "attempt":int(env["GITHUB_RUN_ATTEMPT"]),"head":env["GITHUB_SHA"]},sort_keys=True))
    except (CHECK_ERRORS+(StopIteration,)):
        p.exit(1,"Exact candidate inventory refused: scope-or-bounded-same-run-inputs\n")

if __name__=="__main__":
    main()
