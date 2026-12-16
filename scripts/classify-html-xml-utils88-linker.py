#!/usr/bin/env python3
"""New isolated HTML/XML Utils build diagnosis; static enums, never raw CI logs."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat

MAX=4*1024*1024
HEADER=re.compile(r"^Undefined symbols for architecture arm64:$")
ENDING=re.compile(r"^ld: symbol\(s\) not found for architecture arm64$")
SYMBOL=re.compile(r'^\s*"([A-Za-z_][A-Za-z0-9_]{0,120})", referenced from:')
MAKE=re.compile(r"^g?make(?:\[\d+\])?: \*\*\* \[(?:[A-Za-z0-9_.\-]+:\d+:\s+)?([A-Za-z][A-Za-z0-9_-]{0,48})\] Error [1-9][0-9]*$")
PARSED=set("hxaddid hxclean hxcopy hxcount hxextract hxincl hxindex hxmultitoc hxname2id hxnormalize hxnsxml hxnum hxpipe hxprintlinks hxprune hxref hxremove hxselect hxtabletrans hxtoc hxunxmlns hxwls hxxmlns".split())
OTHER=set("hxcite hxmkbib hxuncdata hxunent hxunpipe".split())
DEFS=("HAVE_LIBCURL","HAVE_ICONV","HAVE_FOPENCOOKIE","HAVE_LIBINTL_H","HAVE_LIBIDN","HAVE_LIBIDN2")


def stable_file(path,work,max_size=MAX):
    if path!=path.resolve(strict=True) or not path.is_relative_to(work):
        raise ValueError("unapproved-file")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as f:
        a=os.fstat(f.fileno())
        if not stat.S_ISREG(a.st_mode) or a.st_nlink!=1 or not 0<a.st_size<=max_size:
            raise ValueError("unapproved-file")
        data=f.read(max_size+1)
        b=os.fstat(f.fileno())
        if len(data)!=a.st_size or (a.st_dev,a.st_ino,a.st_mtime_ns,a.st_ctime_ns)!=(b.st_dev,b.st_ino,b.st_mtime_ns,b.st_ctime_ns):
            raise ValueError("unapproved-file")
        return data.decode("utf-8",errors="strict")


def family(symbol):
    if symbol.startswith("_curl_"):
        return "curl"
    if symbol in ("_iconv","_iconv_open","_iconv_close"):
        return "iconv-public-spelling"
    if symbol in ("_libiconv","_libiconv_open","_libiconv_close"):
        return "libiconv-prefixed-spelling"
    if symbol.startswith(("_libintl_","_gettext","_dgettext","_dcgettext","_ngettext")):
        return "gettext"
    if symbol.startswith(("_idn2_", "_idna_", "_stringprep_")):
        return "idn"
    if symbol=="_fopencookie":
        return "stdio-fopencookie"
    if symbol in ("_funopen","_funopen2"):
        return "stdio-funopen"
    if symbol.startswith(("_yy","_sel_")):
        return "scanner-or-parser"
    if symbol in ("_tsearch","_tfind","_twalk","_rpl_malloc","_rpl_realloc","_rpl_strerror","_optreset",
                  "_getopt","_getopt_long","_strndup","_malloc","_realloc"):
        return "libc-or-config-replacement"
    if symbol in ("_lookup_element","_lookup_entity","_openurl","_URL_to_ascii","_cexport"):
        return "generated-or-project-helper"
    if symbol.startswith(("___isPlatformVersionAtLeast","___aarch64_","___chkstk_darwin","___clang_",
                          "___stack_chk","_llvm_")):
        return "compiler-runtime"
    return "unclassified-symbol"


def target_family(name):
    if name=="cexport":
        return "cexport-generator"
    if name in ("xml2asc","asc2xml"):
        return "xml-conversion"
    if name in PARSED:
        return "parser-consumer"
    if name in OTHER:
        return "other-tool"
    return None


def classify_make(input_text):
    # Do not ascribe nearby CCLD lines to the first link in parallel make.
    lines=input_text.splitlines()
    starts=[i for i,l in enumerate(lines) if HEADER.fullmatch(l)]
    ends=[i for i,l in enumerate(lines) if ENDING.fullmatch(l)]
    if len(starts)>1 or len(ends)>1:
        return {"link_result":"multiple-parallel-link-blocks","family":"unverified","target":"unverified"}
    if not ends:
        return {"link_result":"no-arm64-linker-block","family":"unverified","target":"unverified"}
    target_names=[]
    for l in lines:
        m=MAKE.fullmatch(l)
        if m and target_family(m[1]) is not None:
            target_names.append(m[1])
    target="unverified"
    # Duplicate or inconsistent targets cannot be associated to the same block.
    if len(target_names)==1:
        target=target_family(target_names[0])
    if not starts or not 0<ends[0]-starts[0]<=240:
        return {"link_result":"arm64-undefined-header-not-proven","family":"unverified","target":target}
    groups={family(m[1]) for l in lines[starts[0]+1:ends[0]] if (m:=SYMBOL.match(l))}
    label=next(iter(groups)) if len(groups)==1 else ("mixed-families" if groups else "unverified")
    return {"link_result":"one-arm64-undefined-block","family":label,"target":target}


def flag_map(text):
    result={}
    for key in DEFS:
        rows=re.findall(r"^(?:#define "+key+r"\s+([01])|/\* #undef "+key+r" \*/)\s*$",text,re.M)
        result[key.lower()]="defined" if rows==["1"] else ("not-defined" if rows in ([""],["0"]) else "unverified")
    return result


def config_vars(data):
    # Autoconf writes shell-quoted substitutions. Read values, never eval
    # config.log or execute any command it contains.
    def get_var(name):
        rows=re.findall(r"^"+name+r"='([^'\r\n]{0,1024})'$",data,re.M)
        try:
            return shlex.split(rows[0]) if len(rows)==1 else None
        except ValueError:
            return None
    mc=get_var("_libcurl_config")
    curl="unverified"
    if mc==[]:
        curl="none"
    elif mc==["/usr/bin/curl-config"]:
        curl="apple-absolute"
    elif mc is not None and len(mc)==1 and mc[0].startswith("/"):
        curl="other-absolute"
    def lib(name,plain):
        val=get_var(name)
        if val is None:
            return "unverified"
        if not val:
            return "empty"
        if val==[plain]:
            return "plain-link-switch"
        if any(v.startswith(("/opt/homebrew/","-L/opt/homebrew/","-I/opt/homebrew/","-Wl,-rpath,/opt/homebrew/"))
               for v in val):
            return "contains-homebrew-path"
        return "other-flags"
    return {"curl_config":curl,"libcurl":lib("LIBCURL","-lcurl"),"libiconv":lib("LIBICONV","-liconv"),
            "libs":"contains-gnu-idn" if any(x in ("-lidn","-lidn2") for x in get_var("LIBS") or []) else
            ("available-no-gnu-idn" if get_var("LIBS") is not None else "unverified")}


def result(work,brew_status):
    logs=work/"logs/html-xml-utils"
    try:
        make=stable_file(logs/"02.make.log",work)
    except (OSError,ValueError):
        make=""
    data=classify_make(make)
    data["build_result"]="original-build-success" if brew_status==0 else "original-build-nonzero"
    try:
        data.update(config_vars(stable_file(logs/"config.log",work)))
    except (OSError,ValueError):
        data.update(config_vars(""))
    root=work/"tmp"
    possibilities=[]
    # Normal Brew --keep-tmp, bounded directories; no recursive crawl of home.
    if root==root.resolve(strict=True) and root.is_dir():
        children=list(root.iterdir())
        if len(children)<=32:
            for p in children:
                if p.is_symlink() or not p.is_dir():
                    continue
                for q in (p/"config.h",p/"html-xml-utils-8.8/config.h"):
                    if q.is_file() and not q.is_symlink() and q==q.resolve(strict=True):
                        possibilities.append(q)
    try:
        data.update(flag_map(stable_file(possibilities[0],work) if len(possibilities)==1 else ""))
    except (OSError,ValueError):
        data.update(flag_map(""))
    return data


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work",type=Path)
    parser.add_argument("original_status",type=int)
    a=parser.parse_args()
    try:
        temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        p=a.work
        if (os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or
                platform.system()!="Darwin" or platform.machine()!="arm64" or os.getuid()==0 or
                p==temp or not p.is_relative_to(temp) or p!=p.resolve(strict=True) or
                p.lstat().st_uid!=os.getuid() or stat.S_IMODE(p.lstat().st_mode)!=0o700 or
                not 0<=a.original_status<=255):
            raise ValueError
        data=result(p,a.original_status)
    except Exception:
        print("html-xml-utils-hosted-diagnostic-unverified")
        return 2
    print(json.dumps(data,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
