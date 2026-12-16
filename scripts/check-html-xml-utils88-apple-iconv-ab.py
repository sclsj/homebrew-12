#!/usr/bin/env python3
"""Clean A/B proof helper for html-xml-utils 8.8; no package release evidence."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import re
import runpy
import shlex
import stat
import struct

ORIGINAL="98341c00c40c78a6a4acd01732acb4b461fcf19123f3b8e04aa727852c05b10d"
VARIANT="ec4f9217f115019acc107c5c8f1e698ec002562d3dca9c18837d4ad2132120a2"
CLASSIFIER="a125b9be3986dd05ce07382e92b433244d04331e6fc79f2a30dfd234138b5f89"
FORMULA=Path("brew/Library/Taps/homebrew/homebrew-core/Formula/h/html-xml-utils.rb")
KEG=Path("brew/Cellar/html-xml-utils/8.8")
ARM64=0x0100000c
SYSTEM={b"/usr/lib/libSystem.B.dylib",b"/usr/lib/libcurl.4.dylib",b"/usr/lib/libiconv.2.dylib"}
ICONV=b"/usr/lib/libiconv.2.dylib"


def need(ok):
    if not ok:
        raise ValueError("unverified")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(path,limit=4*1024*1024):
    need(path==path.resolve(strict=True))
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=limit)
        b=f.read(limit+1)
        s=os.fstat(f.fileno())
        need(len(b)==a.st_size and (a.st_dev,a.st_ino,a.st_mtime_ns,a.st_ctime_ns)==
             (s.st_dev,s.st_ino,s.st_mtime_ns,s.st_ctime_ns))
        return b


def transform(raw):
    need(sha(raw)==ORIGINAL)
    anchor=b'    ENV.append "CFLAGS", "-std=gnu89"\n'
    need(raw.count(anchor)==1)
    changed=raw.replace(anchor,anchor+b'    ENV.append "LDFLAGS", "-liconv" if OS.mac?\n')
    need(sha(changed)==VARIANT)
    return changed


def clean_config(log,config_vars):
    d=config_vars(log)
    need(d["curl_config"] in ("none","apple-absolute") and d["libcurl"]=="plain-link-switch" and
         d["libiconv"] in ("empty","plain-link-switch") and d["libs"]=="available-no-gnu-idn")
    # Check actual configure outcome, not merely no --with-... option.
    for name in ("libidn2","libidn"):
        pair=r"^configure:\d+: checking if "+name+r" should be used\r?\nconfigure:\d+: result: (yes|no)\s*$"
        need(re.findall(pair,log,re.M)==["no"])
    need(not re.search(r"^#define HAVE_LIBIDN2?\s+[1-9]",log,re.M))
    need(not re.findall(r"^LIBCURL_CPPFLAGS='[^'\r\n]*/opt/homebrew[^'\r\n]*'$",log,re.M))
    return d


def compare_config(a,b,cases,config_vars):
    aa,bb=clean_config(a,config_vars),clean_config(b,config_vars)
    for k in ("curl_config","libcurl","libs"):
        need(aa[k]==bb[k])
    # Established public provider inputs cannot change along with the candidate.
    def get(log,key,where):
        rows=re.findall(r"^"+key+r"='([^'\r\n]{0,4096})'$",log,re.M)
        need(len(rows)==1)
        return shlex.split(rows[0].replace(str(where),"/__same_case__"))
    for k in ("CC","CFLAGS","CPPFLAGS","LIBCURL","LIBCURL_CPPFLAGS","LIBS"):
        need(get(a,k,cases[0])==get(b,k,cases[1]))
    ld1,ld2=get(a,"LDFLAGS",cases[0]),get(b,"LDFLAGS",cases[1])
    need("-liconv" not in ld1 and ld2==ld1+["-liconv"])


def baseline(make_log,configure_log,classifier):
    d=clean_config(configure_log,classifier["config_vars"])
    one=classifier["classify_make"](make_log)
    need(one=={"link_result":"one-arm64-undefined-block","family":"iconv-public-spelling","target":"parser-consumer"} and
         d["libiconv"]=="empty")


def header_address(d,p,length):
    need(0<=p<=len(d) and 0<=length<=len(d)-p)
    return d[p:p+length]


def dylib_ordinals_and_iconv(d):
    """Tiny fixed thin-executable proof of direct Apple iconv provider, not full ABI."""
    magic,cpu,sub,kind,n,nbytes,flags,_=struct.unpack("<8I",header_address(d,0,32))
    need((magic,cpu,sub&0xffffff,kind)==(0xfeedfacf,ARM64,0,2) and flags&0x80 and
         0<n<=128 and nbytes<=32768)
    cmds=header_address(d,32,nbytes)
    p=0
    libs=[]
    build=[]
    table=None
    for _ in range(n):
        cmd,l=struct.unpack("<II",header_address(cmds,p,8))
        need(l>=8 and l%8==0)
        this=header_address(cmds,p,l)
        p+=l
        if cmd&0x7fffffff in (0xc,0xd,0x18,0x1f,0x20,0x23):
            need(cmd==0xc and l>=24)
            off,=struct.unpack("<I",header_address(this,8,4))
            need(24<=off<l)
            library,sep,_=this[off:].partition(b"\0")
            need(bool(sep) and library in SYSTEM and library not in libs)
            libs.append(library)
        elif cmd==0x32:
            need(l>=24)
            plat,minimum=struct.unpack("<II",header_address(this,8,8))
            build.append((plat,minimum))
        elif cmd==0x8000001c:
            need(False)
        elif cmd==0x2:
            need(l==24 and table is None)
            table=struct.unpack("<4I",header_address(this,8,16))
    need(p==len(cmds) and build==[(1,0x000c0000)] and b"/usr/lib/libSystem.B.dylib" in libs and table is not None)
    symoff,nsyms,stroff,strsz=table
    need(nsyms<=100000 and strsz<=2*1024*1024)
    syms=header_address(d,symoff,nsyms*16)
    strs=header_address(d,stroff,strsz)
    selected=set()
    for i in range(nsyms):
        at,typ,_,desc,_=struct.unpack_from("<IBBHQ",syms,i*16)
        if typ&0xe0 or typ&0x0f!=1:
            continue
        need(at<strsz)
        name,sep,_=strs[at:at+4096].partition(b"\0")
        need(bool(sep))
        if name not in (b"_iconv",b"_iconv_open",b"_iconv_close",
                        b"_libiconv",b"_libiconv_open",b"_libiconv_close"):
            continue
        ordinal=desc>>8
        need(1<=ordinal<=len(libs) and libs[ordinal-1]==ICONV)
        selected.add(name)
    return selected


def binary_set(case):
    root=case/KEG/"bin"
    need(root==root.resolve(strict=True) and root.is_dir())
    script="hxcite-mkbib"
    binary_names=set(("asc2xml hxaddid hxcite hxclean hxcopy hxcount hxextract hxincl hxindex hxmkbib hxmultitoc "
                      "hxname2id hxnormalize hxnsxml hxnum hxpipe hxprintlinks hxprune hxref hxremove hxselect "
                      "hxtabletrans hxtoc hxuncdata hxunent hxunpipe hxunxmlns hxwls hxxmlns xml2asc").split())
    need({p.name for p in root.iterdir()}==binary_names|{script})
    need((root/script).lstat().st_mode&0o111==0o111 and read(root/script,128*1024).startswith(b"#!"))
    witnessed={}
    for name in sorted(binary_names):
        p=root/name
        need(p.lstat().st_mode&0o111==0o111)
        raw=read(p,2*1024*1024)
        names=dylib_ordinals_and_iconv(raw)
        witnessed[name]=(sha(raw), sorted(n.decode("ascii") for n in names))
    # Exact source hxindex.c calls all three directly to build wchar_t sort keys.
    need({"_iconv","_iconv_open","_iconv_close"}<=set(witnessed["hxindex"][1]))
    return witnessed


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=("patch","baseline-needs-variant","baseline-original-clean-success","provider-proof"))
    p.add_argument("case",type=Path)
    a=p.parse_args()
    try:
        work=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        case=a.case
        need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.getuid()!=0 and
             os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted" and
             case.is_relative_to(work) and case==case.resolve(strict=True) and case!=work and
             case.lstat().st_uid==os.getuid() and stat.S_IMODE(case.lstat().st_mode)==0o700)
        recipe=case/FORMULA
        raw=read(recipe,256*1024)
        if a.phase=="patch":
            recipe.write_bytes(transform(raw))
            need(sha(read(recipe,256*1024))==VARIANT)
        else:
            p=Path(__file__).with_name("classify-html-xml-utils88-linker.py").resolve(strict=True)
            need(sha(read(p))==CLASSIFIER)
            classifier=runpy.run_path(str(p))
            log=read(case/"logs/html-xml-utils/config.log").decode("utf-8")
            if a.phase=="baseline-original-clean-success":
                need(sha(raw)==ORIGINAL)
                clean_config(log,classifier["config_vars"])
            elif a.phase=="baseline-needs-variant":
                need(sha(raw)==ORIGINAL)
                baseline(read(case/"logs/html-xml-utils/02.make.log").decode("utf-8"),log,classifier)
            else:
                need(sha(raw)==VARIANT)
                earlier=case.parent/"a"
                proven=read(earlier/"logs/html-xml-utils/config.log").decode("utf-8")
                baseline(read(earlier/"logs/html-xml-utils/02.make.log").decode("utf-8"),proven,classifier)
                compare_config(proven,log,(earlier,case),classifier["config_vars"])
                binary_set(case)
    except Exception:
        print("html-xml-utils88-"+a.phase+"-unverified")
        return 2
    print("html-xml-utils88-"+a.phase+"-verified")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
