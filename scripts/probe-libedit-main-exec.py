#!/usr/bin/env python3
"""No-build/no-provider-load diagnosis of a single signed Xcode Python.app executable."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
import types

BRANCH="refs/heads/dot/monterey-libedit-main-exec-diagnostic"
PATH=Path(__file__).resolve()
OLD_SHA="cb7a18771ed9e7c055b13f6f9cc69bf536be07c1a5326aecafc8479fb1aecba3"
XCODE=Path("/Applications/Xcode_16.4.app")
FRAMEWORK=XCODE/"Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/Python3"
# Static hosted observation 49865786835 at 2ef46087381b191091f91b315255500e4854521f:
# canonical bundle dirs, CFBundleExecutable=Python, Python Apple-signed regular
# executable, Python3 missing. This chooses the sole path, not its live identity.
APP=FRAMEWORK.parent/"Resources/Python.app/Contents/MacOS/Python"
CHILD=("main-launcher-handshake-refused","main-api-unavailable","main-nsget-path-not-exact",
       "main-dyld-index-address-not-exact","main-dyld-framework-not-exact",
       "main-loaded-uuid-not-exact","main-census-not-stable","main-child-refused")
OUTER={"main-host-not-exact","main-reviewed-source-not-exact","main-pinned-toolchain-not-exact",
       "main-app-file-not-exact","main-app-signature-not-apple","main-app-arm-uuid-unproven",
       "main-launch-failed","main-launch-result-not-exact","main-postlaunch-file-drift"}
PASS="xcode-python-app-main-executable-observed"
TERM=b"0000000\nfixed-xcode-python-app-main\n"
LIMIT=64*1024**2


class Refused(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def old():
    path=PATH.with_name("probe-libedit-direct-provider-witness.py")
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<a.st_size<25000,"main-reviewed-source-not-exact")
        data=f.read(25000)
        b=os.fstat(f.fileno())
    need((a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)==
         (b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns,b.st_ctime_ns)
         and hashlib.sha256(data).hexdigest()==OLD_SHA,"main-reviewed-source-not-exact")
    m=types.ModuleType("exact_reviewed_provider_preflight")
    m.__file__=str(path)
    exec(compile(data,str(path),"exec"),m.__dict__)
    return m


def qualify(p,h):
    e=os.environ
    need(e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and e.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and e.get("GITHUB_REF")==BRANCH
         and re.fullmatch(r"[a-f0-9]{40}",e.get("GITHUB_SHA",""))
         and platform.system()=="Darwin" and platform.machine()=="arm64"
         and platform.mac_ver()[0].startswith("15."),"main-host-not-exact")
    try:
        p.clean_shell(h,sys.stdin.buffer.read(65537),e)
        python,framework,samples=p.exact_toolchain(h)
    except (p.Refused,h.Refused,OSError,ValueError):
        raise Refused("main-pinned-toolchain-not-exact") from None
    need(h.XCODE==XCODE and framework==FRAMEWORK,"main-pinned-toolchain-not-exact")
    return python,samples


def candidate_sample(h):
    try:
        need(APP.resolve(strict=True)==APP and os.access(APP,os.X_OK),"main-app-file-not-exact")
        return h.ordinary(APP,LIMIT,"main-app-file-not-exact")
    except (h.Refused,OSError,ValueError,RuntimeError):
        raise Refused("main-app-file-not-exact") from None


def disk_uuid(text):
    pat=rb"(?m)^[ \t]+cmd LC_UUID\n[ \t]+cmdsize 24\n[ \t]+uuid ([0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})[ \t]*$"
    hits=re.findall(pat,text)
    need(len(hits)==1,"main-app-arm-uuid-unproven")
    value=bytes.fromhex(hits[0].decode("ascii").replace("-",""))
    need(any(value),"main-app-arm-uuid-unproven")
    return value


def live_uuid(header,load_bytes):
    need(len(header)==32,"main-loaded-uuid-not-exact")
    magic,cpu,_,kind,n,area,_,_=struct.unpack("<8I",header)
    need((magic,cpu,kind)==(0xfeedfacf,0x0100000c,2) and 0<area<=1024**2
         and 0<n<=area//8,"main-loaded-uuid-not-exact")
    b=load_bytes(area)
    need(len(b)==area,"main-loaded-uuid-not-exact")
    pos=0
    ids=[]
    for _ in range(n):
        need(pos+8<=area,"main-loaded-uuid-not-exact")
        cmd,sz=struct.unpack_from("<2I",b,pos)
        need(8<=sz and sz%8==0 and pos+sz<=area,"main-loaded-uuid-not-exact")
        if cmd==0x1b:
            need(sz==24,"main-loaded-uuid-not-exact")
            ids.append(b[pos+8:pos+24])
        pos+=sz
    need(pos==area and len(ids)==1 and any(ids[0]),"main-loaded-uuid-not-exact")
    return ids[0]


def bind_rows(rows,exe_path,launcher):
    need(exe_path==str(APP),"main-nsget-path-not-exact")
    paths=[v[0] for v in rows]
    addrs=[v[1] for v in rows]
    need(bool(rows) and paths[0]==str(APP) and paths.count(str(APP))==1
         and len(set(paths))==len(paths) and len(set(addrs))==len(addrs) and all(a>0 for a in addrs)
         and str(launcher) not in paths,"main-dyld-index-address-not-exact")
    need(paths.count(str(FRAMEWORK))==1,"main-dyld-framework-not-exact")
    return addrs[0]


def observe(p,launcher,expected_uuid):
    try:
        import ctypes as c
        # Handle of the current process, not a named dlopen and not a provider load.
        lib=c.CDLL(None)
        ns=lib._NSGetExecutablePath
        ns.argtypes=[c.POINTER(c.c_char),c.POINTER(c.c_uint32)]
        ns.restype=c.c_int
        count=lib._dyld_image_count
        count.argtypes=[]; count.restype=c.c_uint32
        path=lib._dyld_get_image_name
        path.argtypes=[c.c_uint32]; path.restype=c.c_char_p
        image=lib._dyld_get_image_header
        image.argtypes=[c.c_uint32]; image.restype=c.c_void_p
    except (ImportError,OSError,AttributeError,TypeError,ValueError):
        raise Refused("main-api-unavailable") from None

    def current_executable():
        n=c.c_uint32(8192)
        buf=c.create_string_buffer(n.value)
        need(ns(buf,c.byref(n))==0,"main-nsget-path-not-exact")
        try:
            return p.canonical_image(buf.value)
        except p.Refused:
            raise Refused("main-nsget-path-not-exact") from None

    def snapshot():
        n=count()
        need(0<n<=p.MAX_IMAGES,"main-census-not-stable")
        try:
            rows=tuple((p.canonical_image(path(i)),int(image(i) or 0)) for i in range(n))
        except p.Refused:
            raise Refused("main-census-not-stable") from None
        need(count()==n,"main-census-not-stable")
        return rows

    current=current_executable()
    rows=snapshot()
    address=bind_rows(rows,current,launcher)
    actual=live_uuid(c.string_at(address,32),lambda n:c.string_at(address+32,n))
    need(actual==expected_uuid,"main-loaded-uuid-not-exact")
    need(snapshot()==rows and current_executable()==current,"main-census-not-stable")


def child(p,h,launcher,sha,wanted_uuid):
    need(not h.launch_blockers(os.environ.keys()),"main-launcher-handshake-refused")
    try:
        h.child(launcher)  # unchanged original zero / sys.executable check
        chosen,framework=h.select_direct(h.XCODE)
        need(chosen==launcher and framework==FRAMEWORK,"main-launcher-handshake-refused")
    except h.Refused:
        raise Refused("main-launcher-handshake-refused") from None
    need(re.fullmatch(r"[a-f0-9]{64}",sha) and re.fullmatch(r"[a-f0-9]{32}",wanted_uuid),
         "main-child-refused")
    a=candidate_sample(h)
    need(a[0]==sha,"main-child-refused")
    observe(p,launcher,bytes.fromhex(wanted_uuid))
    need(candidate_sample(h)==a,"main-child-refused")
    need(not h.launch_blockers(os.environ.keys()),"main-launcher-handshake-refused")
    print("fixed-xcode-python-app-main")


def run(p,h):
    launcher,samples=qualify(p,h)
    a=candidate_sample(h)
    try:
        h.require_apple_signature(APP,"main-app-signature-not-apple")
    except h.Refused:
        raise Refused("main-app-signature-not-apple") from None
    try:
        report=h.fail_call(["/usr/bin/otool","-arch","arm64","-l",str(APP)],
                           "main-app-arm-uuid-unproven",capture=True)
        need(report is not None and 0<len(report)<=1024**2,"main-app-arm-uuid-unproven")
        uuid=disk_uuid(report)
    except h.Refused:
        raise Refused("main-app-arm-uuid-unproven") from None
    need(candidate_sample(h)==a,"main-postlaunch-file-drift")
    argv=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in h.CLEAN.items()],str(launcher),
          "-I","-S","-B",str(PATH),"--child",str(launcher),a[0],uuid.hex()]
    try:
        r=subprocess.run(argv,env=h.CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=30)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("main-launch-failed") from None
    if r.returncode:
        j=r.returncode-30
        raise Refused(CHILD[j] if 0<=j<len(CHILD) else "main-launch-failed")
    need(r.stdout==TERM,"main-launch-result-not-exact")
    files,pins,sdk,digest,stamp=samples
    try:
        need(candidate_sample(h)==a and
             all(h.ordinary(f,256*1024**2,"main-postlaunch-file-drift")==pins[k] for k,f in files.items())
             and h.sdk_checked(h.XCODE)==(sdk,digest,stamp),"main-postlaunch-file-drift")
    except h.Refused:
        raise Refused("main-postlaunch-file-drift") from None
    return {"status":PASS,"app_main_executable_sha256":a[0]}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--child",nargs=3)
    opts=ap.parse_args()
    try:
        try:
            p=old()
            h=p.helper()
        except Exception:
            raise Refused("main-reviewed-source-not-exact") from None
        if opts.child is not None:
            launcher,sha,uuid=opts.child
            child(p,h,Path(launcher),sha,uuid)
        else:
            print(json.dumps(run(p,h),sort_keys=True))
        return 0
    except Refused as ex:
        reason=str(ex)
    except (OSError,ValueError,AttributeError,TypeError,RuntimeError,struct.error):
        reason="main-child-refused"
    if opts.child is not None:
        return 30+CHILD.index(reason if reason in CHILD else "main-child-refused")
    print(json.dumps({"status":reason if reason in set(CHILD)|OUTER else "main-launch-failed"},sort_keys=True))
    return 1


if __name__=="__main__":
    raise SystemExit(main())
