#!/usr/bin/env python3
"""One exact read-only hosted Autoconf prerequisites proof (no Autoconf build)."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import tarfile

PREVIEW="bb05db999315b27a21cf246cff73a56960156ef7"
CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
BREW="b8443ca5951c6e793802490f83ebfab3c45aa338"
ROOT="https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-49811567623"
M4="m4-1.4.21.arm64_monterey.bottle.tar.gz"
MANIFEST="7b077ce6e57de4eec9391d1e47e6d54b8be586dc1eae8485dc03ee4931135117"
BLOB="8b32149bd8e3e17ebbb890a6caebefbae46f9447c599b7a792ff3fd6af5224f8"
BIN="b93a0252f6828f4eb3b1e4ed16600f43980a245b3e485e353ad1b7673b565171"
M4_RECIPE="6e5e1526f21f01f1a1f581bb53e21bfd14d325d05872fb10b43bd30e22d89431"
AUTO_RECIPE="d9a29d7a033dc46e643a383e1bff8ec5444101ca162d5b51974a1c10c72a4df7"
SOURCE="259ddfa3bddc799cfb81489cc0f17dfdf1bd6d1505dda53c0f45ff60d6a4f9a7"
LICENSES={
    "COPYING":"edaef632cbb643e4e7a221717a6c441a4c1a7c918e6e4d56debc3d8739b233f6",
    "COPYING.EXCEPTION":"1f1cde9fb68b9b3cff18c420894bec5bd4defacd700b7d13df54a887301e5350",
}
TARGET="arm64_monterey"
KEG=Path("Cellar/m4/1.4.21")
M4_PATH=Path("Library/Taps/homebrew/homebrew-core/Formula/m/m4.rb")
RECEIPT="INSTALL_RECEIPT.json"
SBOM="sbom.spdx.json"
STATIC=set(".brew/m4.rb AUTHORS COPYING ChangeLog NEWS README TODO bin/m4 share/info/m4.info share/info/m4.info-1 share/info/m4.info-2 share/man/man1/m4.1".split())
LOADS={b"/usr/lib/libSystem.B.dylib",b"/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
       b"/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices"}


def need(condition):
    if not condition:
        raise ValueError("proof-guard-failed")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def stamp(s):
    return [s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]


def file(path,cap=4*1024*1024,one_link=True):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and (s.st_nlink==1 or not one_link) and 0<s.st_size<=cap)
        b=f.read(cap+1)
        need(len(b)==s.st_size and stamp(s)==stamp(os.fstat(f.fileno())))
        return b,s


def exact(path,size,digest):
    b,_=file(path,cap=size)
    need(len(b)==size and sha(b)==digest)
    return b


def obj(data):
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result)
            result[k]=v
        return result
    d=json.loads(data,object_pairs_hook=unique)
    need(isinstance(d,dict))
    return d


def manifest(data):
    need(sha(data)==MANIFEST)
    d=obj(data)
    need(d["schema"]==1 and d["run_id"]==49811567623 and d["target"]==TARGET and
         d["core_revision"]==CORE and d["release_root_url"]==ROOT and d["status"]=="ci-only-candidate-layout")
    need(d["bottles"]["m4"]=={"dependencies":{},"filename":M4,"release_recipe_sha256":M4_RECIPE,
         "sha256":BLOB,"source_recipe_sha256":"f46698c7e3e72ae1341f0eb82adb62285aff35f53925e1dbc2a0ea931ea1092b","version":"1.4.21"})


def metadata(data):
    entries=obj(data)["formulae"]
    need(isinstance(entries,list) and len(entries)==1)
    r=entries[0]
    b=r["bottle"]["stable"]
    target=b["files"][TARGET]
    need(r["full_name"] in ("m4","homebrew/core/m4") and r["name"]=="m4" and r["tap"]=="homebrew/core" and
         r["versions"]["stable"]=="1.4.21" and r["revision"]==0 and r["keg_only"] is True)
    for k in ("dependencies","recommended_dependencies","optional_dependencies","build_dependencies","uses_from_macos"):
        need(r[k]==[])
    need(b["root_url"]==ROOT and target["sha256"]==BLOB and target["url"]==ROOT+"/"+M4 and
         target["cellar"]==":any_skip_relocation")


def macho(data):
    need(len(data)>=32)
    magic,cpu,sub,filetype,ncmd,cmdsz,flags,reserved=struct.unpack_from("<8I",data)
    need((magic,cpu,sub,filetype)==(0xfeedfacf,0x0100000c,0,2) and
         0<ncmd<=64 and 0<cmdsz<=16384 and 32+cmdsz<=len(data))
    p=32
    minimum=[]
    libs=[]
    for _ in range(ncmd):
        need(p+8<=32+cmdsz)
        c,s=struct.unpack_from("<II",data,p)
        need(s>=8 and s%8==0 and p+s<=32+cmdsz)
        if c==0x32:  # LC_BUILD_VERSION, macOS platform, one accepted build command
            need(s>=24)
            _,_,typ,minos,_,tools=struct.unpack_from("<6I",data,p)
            need(typ==1 and s==24+8*tools)
            minimum.append(minos)
        if c in (0x24,0x25,0x2f,0x30,0x8000001c): # alternate min-version commands or runtime search paths
            need(False)
        if c&0x7fffffff in (0xc,0xd,0x18,0x1f,0x20,0x23):
            need(c==0xc and s>=24)
            off=struct.unpack_from("<I",data,p+8)[0]
            need(24<=off<s)
            path,sep,padding=data[p+off:p+s].partition(b"\0")
            need(bool(sep) and not any(padding))
            libs.append(path)
        p+=s
    need(p==32+cmdsz and minimum==[0x000c0000] and len(libs)==len(LOADS) and set(libs)==LOADS)


def archive(data):
    need(len(data)==284104 and sha(data)==BLOB)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
        raw=g.read(2*1024*1024+1)
    need(len(raw)<=2*1024*1024)
    root="m4/1.4.21"
    required=STATIC|{RECEIPT,SBOM}
    dirs={root,root+"/bin",root+"/.brew",root+"/share",root+"/share/man",root+"/share/man/man1",root+"/share/info"}
    found={}
    seen=set()
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
        for m in t:
            need(m.name not in seen and len(seen)<30 and not m.linkname and not m.sparse)
            seen.add(m.name)
            if m.isdir():
                need(m.name in dirs and m.mode==0o755 and m.size==0)
                continue
            need(m.isfile() and m.name.startswith(root+"/") and 0<m.size<=1024*1024)
            n=m.name[len(root)+1:]
            need(n in required and m.mode==(0o555 if n=="bin/m4" else 0o644))
            with t.extractfile(m) as f:
                b=f.read(1024*1024+1)
            need(len(b)==m.size)
            found[n]=(b,m.mode)
        need(not any(raw[t.offset:]))
    need(found.keys()==required and seen==dirs|{root+"/"+n for n in required})
    origin=obj(found[RECEIPT][0])
    need(origin["built_as_bottle"] is True and origin["poured_from_bottle"] is False and
         origin["arch"]=="arm64" and origin["homebrew_version"]=="7.0.19" and origin["runtime_dependencies"]==[] and
         origin["source"]["tap"]=="homebrew/core" and origin["source"]["tap_git_head"]==CORE)
    b=found["bin/m4"][0]
    need(len(b)==296528 and sha(b)==BIN)
    macho(b)
    return found


def verify_source(path):
    data=exact(path,2183815,SOURCE)
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as g:
        raw=g.read(16*1024*1024+1)
    need(len(raw)<=16*1024*1024)
    expected={"autoconf-2.73/"+n:d for n,d in LICENSES.items()}
    found={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
        for m in t:
            if m.name not in expected:
                continue
            need(m.name not in found and m.isfile() and not m.linkname and 0<m.size<=100000)
            with t.extractfile(m) as f:
                found[m.name]=sha(f.read(100001))
    need(found==expected)


def cache(cache_dir):
    root=cache_dir/"downloads"
    need(root==root.resolve(strict=True) and root.is_dir())
    expected=root/(sha((ROOT+"/"+M4).encode())+"--"+M4)
    need(list(root.iterdir())==[expected])
    blob,s=file(expected,cap=284104)
    need(len(blob)==284104 and sha(blob)==BLOB)
    return stamp(s),blob


def missing(p):
    need(not p.exists() and not p.is_symlink())


def install_state(prefix,original):
    rack=prefix/"Cellar/m4"
    opt=prefix/"opt/m4"
    keg=prefix/KEG
    need(keg==keg.resolve(strict=True) and keg.is_dir() and list(rack.iterdir())==[keg] and
         opt.is_symlink() and opt.resolve(strict=True)==keg and
         (prefix/"Cellar")== (prefix/"Cellar").resolve(strict=True))
    need({p.name for p in (prefix/"Cellar").iterdir()}=={"m4"})
    got={}
    expected_dirs={str(Path(n).parent) for n in original if "/" in n}|{"share","share/man"}
    for base,dirs,files in os.walk(keg,followlinks=False):
        for name in dirs:
            d=Path(base)/name
            need(d.relative_to(keg).as_posix() in expected_dirs and stat.S_ISDIR(d.lstat().st_mode))
        for name in files:
            p=Path(base)/name
            rel=p.relative_to(keg).as_posix()
            need(rel in original and rel not in got)
            b,s=file(p)
            need(stat.S_IMODE(s.st_mode)==original[rel][1])
            if rel in STATIC:
                need(b==original[rel][0])
            if rel==SBOM:
                need(obj(b)["spdxVersion"]=="SPDX-2.3")
            if rel==RECEIPT:
                r=obj(b)
                need(r["homebrew_version"]=="7.0.19" and r["arch"]=="arm64" and
                     r["built_as_bottle"] is True and r["poured_from_bottle"] is True and
                     r["loaded_from_api"] is False and r["loaded_from_internal_api"] is False and
                     r["installed_on_request"] is True and r["runtime_dependencies"]==[] and
                     r["changed_files"]==[] and r["linkage_files"]==[] and r["binary_relocation_files"]==[])
                o=r["source"]
                need(o["tap"]=="homebrew/core" and o["tap_git_head"]==PREVIEW and o["spec"]=="stable" and
                     o["versions"]["stable"]=="1.4.21" and o["path"]==str(prefix/M4_PATH))
            got[rel]=sha(b)
    need(got.keys()==original.keys())
    return got


def run(tool,args):
    child=subprocess.run([tool,*args],capture_output=True,timeout=12,check=False)
    need(child.returncode==0 and len(child.stdout)<=1024 and len(child.stderr)<=16384)
    return child.stdout


def apple_path(raw):
    need(isinstance(raw,str) and re.fullmatch(r"/usr/bin/perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?",raw))
    p=Path(raw)
    st=p.lstat()
    q=p.resolve(strict=True)
    need(q.parent==Path("/usr/bin") and re.fullmatch(r"perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?",q.name))
    need(st.st_uid==0 and (os.statvfs(q).f_flag&os.ST_RDONLY)!=0 and not os.access(q,os.W_OK))
    b,bstat=file(q,cap=32*1024*1024,one_link=False)
    need(bstat.st_uid==0 and bstat.st_mode&0o7111==0o111 and bstat.st_mode&0o022==0)
    run("/usr/bin/codesign",["--verify","--strict","-R","=anchor apple",str(q)])
    run("/usr/bin/lipo",["-verify_arch","arm64",str(q)])
    return {"sha256":sha(b),"stat":stamp(bstat)}


def perl():
    start=apple_path("/usr/bin/perl")
    out=run("/usr/bin/arch",["-arm64","/usr/bin/perl","-e",
             r'''die if $] < 5.006; print "$^X\n", sprintf("%vd", $^V), "\n";'''])
    m=re.fullmatch(rb"(/usr/bin/perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?)\n(5\.[0-9]{1,2}\.[0-9]{1,2})\n",out)
    need(m is not None)
    effective=apple_path(m[1].decode("ascii"))
    need(apple_path("/usr/bin/perl")==start)
    return {"system":start,"effective":effective,"version":m[2].decode("ascii")}


def phase(name,prefix,cache_dir,work):
    signed=work/"perl.json"
    before=work/"before.json"
    witnessed=work/"poured.json"
    if name=="inputs":
        manifest(exact(work/"public-manifest.json",2398,MANIFEST))
        archive(exact(work/"public-m4.tar.gz",284104,BLOB))
        verify_source(work/"public-autoconf.tar.gz")
        need(sha(file(work/"exact-original-autoconf.rb")[0])==AUTO_RECIPE and
             sha(file(prefix/M4_PATH)[0])==M4_RECIPE)
    elif name=="perl-before":
        signed.write_text(json.dumps(perl()))
    elif name=="before":
        metadata(file(work/"metadata.json")[0])
        for rel in ("Cellar/m4","opt/m4","Cellar/autoconf","opt/autoconf"):
            missing(prefix/rel)
        st,blob=cache(cache_dir)
        need(blob==exact(work/"public-m4.tar.gz",284104,BLOB))
        before.write_text(json.dumps({"cache":st}))
    elif name in ("after","final"):
        st,blob=cache(cache_dir)
        need(st==obj(file(before)[0])["cache"] and blob==exact(work/"public-m4.tar.gz",284104,BLOB))
        for rel in ("Cellar/autoconf","opt/autoconf"):
            missing(prefix/rel)
        current=install_state(prefix,archive(blob))
        if name=="after":
            witnessed.write_text(json.dumps(current))
        else:
            need(current==obj(file(witnessed)[0]))
            witness=perl()
            need(witness==obj(file(signed)[0]))
            print(json.dumps({"status":"exact-autoconf273-prerequisites-hosted-only",
                 "brew_commit":BREW,"original_core_commit":CORE,"tested_preview":PREVIEW,
                 "m4_release_manifest_sha256":MANIFEST,"m4_archive_sha256":BLOB,"m4_binary_sha256":BIN,
                 "autoconf_source_sha256":SOURCE,"autoconf_recipe_sha256":AUTO_RECIPE,
                 "autoconf_license_sha256":LICENSES,"apple_perl_entry_sha256":witness["system"]["sha256"],
                 "apple_perl_effective_sha256":witness["effective"]["sha256"],"apple_perl_version":witness["version"],
                 "autoconf_built":False,"publication_admitted":False,"monterey_runtime_verified":False},sort_keys=True))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase",choices=("inputs","perl-before","before","after","final"))
    for name in ("prefix","cache","work"):
        parser.add_argument(name,type=Path)
    a=parser.parse_args()
    try:
        need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
             platform.system()=="Darwin" and platform.machine()=="arm64" and os.getuid()!=0)
        temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        need(a.work==a.work.resolve(strict=True) and a.work.is_relative_to(temp) and a.work!=temp and
             a.work.lstat().st_uid==os.getuid() and stat.S_IMODE(a.work.lstat().st_mode)==0o700)
        need(a.prefix==a.work/"brew" and a.cache==a.work/"m4-cache" and a.prefix==a.prefix.resolve(strict=True) and
             a.cache==a.cache.resolve(strict=True))
        phase(a.phase,a.prefix,a.cache,a.work)
    except Exception:
        print("autoconf273-prerequisite-"+a.phase+"-unverified")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
