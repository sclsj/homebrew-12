#!/usr/bin/env python3
"""No-build fixed Apple provider observation in the independently pinned Xcode app process."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import types

BRANCH="refs/heads/dot/monterey-libedit-pinned-app-provider"
PATH=Path(__file__).resolve()
MAIN_HELPER_SHA="9f90d6eb80804650635f48e258b2050bede5609f14584933051f7c3ccf5f27ba"
APP_SHA="af6437511753f01fee16cfab68d092dfb207a68e78b8b330bb5408488d0465e2"
APP=Path("/Applications/Xcode_16.4.app/Contents/Developer/Library/Frameworks/"
         "Python3.framework/Versions/3.9/Resources/Python.app/Contents/MacOS/Python")
FRAMEWORK=APP.parents[4]/"Python3"
APPLE="/usr/lib/libncurses.5.4.dylib"
PASS="pinned-app-fixed-apple-provider-observed"
TERM=b"0000000\nfixed-xcode-python-app-main\nfixed-apple-provider-only\n"
# No child transcript or unknown exception may cross the process boundary.
CHILD=("main-identity-before-provider-refused","fixed-provider-refused","fixed-provider-census-refused",
       "fixed-provider-symbol-refused","fixed-provider-macho-refused",
       "main-identity-after-provider-refused","child-unavailable")
OUTER={"host-not-exact","reviewed-source-not-exact","toolchain-not-exact","app-file-not-exact",
       "app-hash-not-exact","app-signature-not-apple","app-disk-uuid-unproven",
       "app-launch-refused","app-child-output-not-exact","postlaunch-toolchain-drift"}

class Refused(Exception):
    pass

def need(ok,reason):
    if not ok:
        raise Refused(reason)

def helpers():
    q=PATH.with_name("probe-libedit-main-exec.py")
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    try:
        with os.fdopen(os.open(q,flags),"rb") as f:
            first=os.fstat(f.fileno())
            need(stat.S_ISREG(first.st_mode) and 0<first.st_size<25000,"reviewed-source-not-exact")
            b=f.read(25000)
            last=os.fstat(f.fileno())
        identity=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        need(identity(first)==identity(last) and hashlib.sha256(b).hexdigest()==MAIN_HELPER_SHA,
             "reviewed-source-not-exact")
        m=types.ModuleType("exact_xcode_main_executable_helper")
        m.__file__=str(q)
        exec(compile(b,str(q),"exec"),m.__dict__)
        # These two imports likewise execute only previously hashed exact bytes.
        p=m.old()
        h=p.helper()
    except Exception:
        raise Refused("reviewed-source-not-exact") from None
    need(m.APP==APP and m.FRAMEWORK==FRAMEWORK and p.APPLE==APPLE,"reviewed-source-not-exact")
    return m,p,h

def pinned_app(m,h):
    try:
        a=m.candidate_sample(h)
    except (m.Refused,h.Refused,OSError,ValueError):
        raise Refused("app-file-not-exact") from None
    need(a[0]==APP_SHA,"app-hash-not-exact")
    return a

def qualify(p,h):
    e=os.environ
    need(e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and e.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and e.get("GITHUB_REF")==BRANCH
         and re.fullmatch(r"[a-f0-9]{40}",e.get("GITHUB_SHA",""))
         and platform.system()=="Darwin" and platform.machine()=="arm64"
         and platform.mac_ver()[0].startswith("15."),"host-not-exact")
    try:
        p.clean_shell(h,sys.stdin.buffer.read(65537),e)
        launcher,framework,toolchain=p.exact_toolchain(h)
    except (p.Refused,h.Refused,OSError,ValueError):
        raise Refused("toolchain-not-exact") from None
    need(framework==FRAMEWORK and launcher!=APP,"toolchain-not-exact")
    return launcher,toolchain

def provider_snapshot_gate(original,rows,launcher,*,require_apple):
    # Run every existing provider, namespace and competitor check unchanged.
    original(rows,APP,FRAMEWORK,require_apple=require_apple)
    # The old gate's broad in-framework path rule could permit a second launcher
    # image. Refuse the selected launcher and its literal entry in each census.
    forbidden={str(launcher),str(launcher.parent/"python3")}
    need(not any(path in forbidden for path,_ in rows),"fixed-provider-census-refused")

def provider_probe(p,launcher):
    original=p.live_probe
    def guarded(rows,python,framework,*,require_apple):
        need(python==APP and framework==FRAMEWORK,"fixed-provider-census-refused")
        provider_snapshot_gate(p.image_gate,rows,launcher,require_apple=require_apple)
    # Same reviewed function code, private immutable globals copy; neither the
    # original helper's module globals nor the original image gate is edited.
    probe=types.FunctionType(original.__code__,original.__globals__|{"image_gate":guarded},
                            original.__name__,original.__defaults__,original.__closure__)
    return probe(APP,FRAMEWORK)

def proof_child(m,p,h,launcher,uuid):
    need(re.fullmatch(r"[a-f0-9]{32}",uuid) and any(bytes.fromhex(uuid)),
         "main-identity-before-provider-refused")
    try:
        a=pinned_app(m,h)
        # Unmodified exact original launcher check, then the previously observed
        # APP row-0/address, NSGet path, unique framework, no launcher and UUID.
        m.child(p,h,launcher,APP_SHA,uuid)
    except (Refused,m.Refused,h.Refused,OSError,ValueError):
        raise Refused("main-identity-before-provider-refused") from None
    try:
        # This is the only semantic substitution: the already independently
        # qualified exact APP is the one main image expected by the existing
        # census. Neither the front launcher nor any alias is a second option.
        need(provider_probe(p,launcher) is True,"fixed-provider-refused")
    except p.Refused as e:
        reason=str(e)
        category=("fixed-provider-census-refused" if reason.startswith("provider-census-")
                  or reason.startswith(("provider-base-","provider-post-"))
                  else "fixed-provider-symbol-refused" if reason.startswith("provider-symbol-")
                  else "fixed-provider-macho-refused" if reason.startswith("provider-macho-")
                  else "fixed-provider-refused")
        raise Refused(category) from None
    try:
        m.observe(p,launcher,bytes.fromhex(uuid))
        need(pinned_app(m,h)==a and not h.launch_blockers(os.environ.keys()),
             "main-identity-after-provider-refused")
    except (Refused,m.Refused,h.Refused,OSError,ValueError):
        raise Refused("main-identity-after-provider-refused") from None
    print("fixed-apple-provider-only")

def check_child(r):
    if r.returncode:
        j=r.returncode-30
        raise Refused(CHILD[j] if 0<=j<len(CHILD) else "app-launch-refused")
    need(r.stdout==TERM,"app-child-output-not-exact")

def run(m,p,h):
    launcher,toolchain=qualify(p,h)
    a=pinned_app(m,h)
    try:
        h.require_apple_signature(APP,"app-signature-not-apple")
    except h.Refused:
        raise Refused("app-signature-not-apple") from None
    try:
        report=h.fail_call(["/usr/bin/otool","-arch","arm64","-l",str(APP)],
                           "app-disk-uuid-unproven",capture=True)
        need(report is not None and 0<len(report)<=1024**2,"app-disk-uuid-unproven")
        uuid=m.disk_uuid(report).hex()
    except (m.Refused,h.Refused):
        raise Refused("app-disk-uuid-unproven") from None
    need(pinned_app(m,h)==a,"app-file-not-exact")
    argv=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in h.CLEAN.items()],str(launcher),
          "-I","-S","-B",str(PATH),"--child",str(launcher),uuid]
    try:
        r=subprocess.run(argv,env=h.CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=30)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("app-launch-refused") from None
    check_child(r)
    files,samples,sdk,digest,stamp=toolchain
    try:
        need(pinned_app(m,h)==a and
             all(h.ordinary(k,256*1024**2,"postlaunch-toolchain-drift")==samples[n] for n,k in files.items())
             and h.sdk_checked(h.XCODE)==(sdk,digest,stamp),"postlaunch-toolchain-drift")
    except h.Refused:
        raise Refused("postlaunch-toolchain-drift") from None
    return {"status":PASS,"scope":"macos-fifteen-hosted-no-build",
            "python_app_sha256":APP_SHA,"direct_mask":"0000000",
            "libedit_built_or_loaded":False,"curses_function_executed":False,
            "monterey_abi_verified":False,"native_monterey_verified":False,"publication_admitted":False}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--child",nargs=2)
    opts=ap.parse_args()
    try:
        m,p,h=helpers()
        if opts.child is not None:
            launcher,uuid=opts.child
            proof_child(m,p,h,Path(launcher),uuid)
        else:
            print(json.dumps(run(m,p,h),sort_keys=True))
        return 0
    except Refused as ex:
        reason=str(ex)
    except (OSError,ValueError,AttributeError,TypeError,RuntimeError,subprocess.SubprocessError):
        reason="child-unavailable"
    if opts.child is not None:
        return 30+CHILD.index(reason if reason in CHILD else "child-unavailable")
    print(json.dumps({"status":reason if reason in set(CHILD)|OUTER else "child-unavailable"},sort_keys=True))
    return 1

if __name__=="__main__":
    raise SystemExit(main())
