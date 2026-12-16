#!/usr/bin/env python3
"""Classify only the two source-derived Xcode app names; never execute them."""
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import stat
import sys
import types
from contextlib import ExitStack

BRANCH="refs/heads/dot/monterey-libedit-app-topology"
PATH=Path(__file__).resolve()
OLD_SHA="cb7a18771ed9e7c055b13f6f9cc69bf536be07c1a5326aecafc8479fb1aecba3"
ROOT=Path("/Applications/Xcode_16.4.app/Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9")
PARTS=("Resources","Python.app","Contents","MacOS")
NAMES=("Python","Python3")
FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
MAX_PLIST=128*1024


class Refused(Exception):
    pass


def need(ok,reason):
    if not ok:
        raise Refused(reason)


def stamp(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns


def helper():
    path=PATH.with_name("probe-libedit-direct-provider-witness.py")
    with os.fdopen(os.open(path,FLAGS),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<a.st_size<25000,"reviewed-code-not-exact")
        data=f.read(25000)
        need(stamp(a)==stamp(os.fstat(f.fileno())) and hashlib.sha256(data).hexdigest()==OLD_SHA,
             "reviewed-code-not-exact")
    m=types.ModuleType("exact_pinned_libedit_toolchain")
    m.__file__=str(path)
    exec(compile(data,str(path),"exec"),m.__dict__)
    return m,m.helper()


def kind(at, name):
    try:
        st=os.stat(name,dir_fd=at,follow_symlinks=False)
    except FileNotFoundError:
        return "missing",None
    except OSError:
        return "unavailable",None
    m=st.st_mode
    return ("symlink" if stat.S_ISLNK(m) else "directory" if stat.S_ISDIR(m) else
            "regular" if stat.S_ISREG(m) else "other"),st


def open_read(at,name,flags,stack):
    fd=os.open(name,flags,dir_fd=at)
    stack.callback(os.close,fd)
    return fd


def read_info(fd):
    k,st=kind(fd,"Info.plist")
    if k!="regular":
        return k
    if not 0<st.st_size<=MAX_PLIST:
        return "unavailable"
    try:
        with os.fdopen(os.open("Info.plist",FLAGS,dir_fd=fd),"rb") as f:
            if stamp(os.fstat(f.fileno()))!=stamp(st):
                return "unavailable"
            raw=f.read(MAX_PLIST+1)
            k,after=kind(fd,"Info.plist")
            if (len(raw)!=st.st_size or k!="regular" or stamp(after)!=stamp(st)
                    or stamp(os.fstat(f.fileno()))!=stamp(st)):
                return "unavailable"
        data=plistlib.loads(raw)
        if not isinstance(data,dict) or "CFBundleExecutable" not in data:
            return "no-field"
        val=data["CFBundleExecutable"]
        return val if isinstance(val,str) and val in NAMES else "other-value"
    except (OSError,ValueError,TypeError,OverflowError,plistlib.InvalidFileException):
        return "unavailable"
    except Exception:
        # plistlib XML parse failures can have version-specific exception classes.
        return "unavailable"


def candidate(fd,path,name,h):
    k,st=kind(fd,name)
    if k!="regular":
        return k
    mode="exec" if st.st_mode & 0o111 else "noexec"
    namepath=path/name
    try:
        with os.fdopen(os.open(name,FLAGS,dir_fd=fd),"rb") as f:
            if (namepath.resolve(strict=True)!=namepath or stamp(os.fstat(f.fileno()))!=stamp(st)
                    or stamp(namepath.lstat())!=stamp(st)):
                return "regular-changed"
            verified=True
            try:
                h.require_apple_signature(namepath,"static-apple-signature-not-proven")
            except h.Refused:
                verified=False
            k,after=kind(fd,name)
            if (k!="regular" or stamp(after)!=stamp(st) or
                    stamp(os.fstat(f.fileno()))!=stamp(st) or stamp(namepath.lstat())!=stamp(st) or
                    namepath.resolve(strict=True)!=namepath):
                return "regular-changed"
        return "regular-apple-"+mode if verified else "regular-apple-not-proven-"+mode
    except (OSError,ValueError,RuntimeError):
        return "regular-changed"


def topology(h):
    initial=ROOT.lstat()
    need(stat.S_ISDIR(initial.st_mode) and ROOT.resolve(strict=True)==ROOT,"framework-root-not-exact")
    result={"resources":"uninspected","app":"uninspected","contents":"uninspected",
            "macos":"uninspected","plist":"uninspected","python":"uninspected","python3":"uninspected"}
    with ExitStack() as stack:
        fd=open_read(None,str(ROOT),FLAGS|os.O_DIRECTORY,stack)
        need(stamp(os.fstat(fd))==stamp(initial)==stamp(ROOT.lstat()),"framework-root-not-exact")
        base=ROOT
        for field,name in zip(("resources","app","contents","macos"),PARTS):
            info,st=kind(fd,name)
            result[field]=info
            if info!="directory":
                return result
            try:
                fd=open_read(fd,name,FLAGS|os.O_DIRECTORY,stack)
                base=base/name
                if (stamp(os.fstat(fd))!=stamp(st) or
                        base.resolve(strict=True)!=base or stamp(base.lstat())!=stamp(st)):
                    result[field]="unavailable"
                    return result
            except (OSError,ValueError,RuntimeError):
                result[field]="unavailable"
                return result
            if field=="contents":
                result["plist"]=read_info(fd)
        for name in NAMES:
            result[name.lower()]=candidate(fd,base,name,h)
    return result


def run():
    e=os.environ
    need(e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and e.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and e.get("GITHUB_REF")==BRANCH
         and re.fullmatch(r"[a-f0-9]{40}",e.get("GITHUB_SHA",""))
         and platform.system()=="Darwin" and platform.machine()=="arm64"
         and platform.mac_ver()[0].startswith("15."),"host-not-exact")
    try:
        p,h=helper()
    except Exception:
        raise Refused("reviewed-code-not-exact") from None
    try:
        p.clean_shell(h,sys.stdin.buffer.read(65537),e)
        _,framework,_=p.exact_toolchain(h)
    except (p.Refused,h.Refused,OSError,ValueError):
        raise Refused("toolchain-not-exact") from None
    need(framework==ROOT/"Python3","framework-root-not-exact")
    try:
        return {"status":"static-topology-observed",**topology(h)}
    except (OSError,RuntimeError,ValueError):
        raise Refused("framework-root-not-exact") from None


def main():
    try:
        print(json.dumps(run(),sort_keys=True))
        return 0
    except Refused as exc:
        value=str(exc)
        print(json.dumps({"status":value if value in {"host-not-exact","reviewed-code-not-exact",
                            "toolchain-not-exact","framework-root-not-exact"} else "framework-root-not-exact"}))
        return 1


if __name__=="__main__":
    raise SystemExit(main())
