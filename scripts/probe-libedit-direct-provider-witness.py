#!/usr/bin/env python3
"""No-build fixed Apple curses provider preflight in the already-pinned direct Python process."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import struct
import subprocess
import sys
import types

BRANCH = "refs/heads/dot/monterey-libedit-direct-provider-witness"
HELPER_SHA = "72ba8c8f03344d61a67634304db89e2ba65053248d01cdc42bd069a87d9e1d11"
TOOLCHAIN = {
    "python_sha256": "5c5950c62eee5fd227a67e4bdfcde81c9add59799bba0949635f3d5ba9661c26",
    "python_framework_sha256": "8bc2b550b2a7da2e4efa23e34a3939fc1ed835ce356281749d3fb0f7ba506e30",
    "clang_sha256": "4c458256bcdf913774de1bb4a37768244d3b41f32ad55afb2dfec3432f46f4fe",
    "sdk_settings_sha256_not_full_sdk": "58a133735f0a55a624a1703067059f6e78925e51725ec6e1f966072e142c9c42",
}
APPLE = "/usr/lib/libncurses.5.4.dylib"
CURSES = re.compile(r"lib(?:ncursesw?|cursesw?|tinfo|termcap)(?=[.0-9_-]|$)")
EDIT = re.compile(r"libedit(?=[.0-9_-]|$)")
PATH = Path(__file__).resolve()
STATUS = {"host-wrong", "outer-environment-refused", "reviewed-helper-mismatch",
          "apple-toolchain-not-exact", "clean-direct-child-not-proven", "provider-preflight-refused",
          "provider-image-unavailable"}
MAX_IMAGES, MAX_LOADS = 1024, 1024**2
TERMINAL = b"0000000\nfixed-apple-provider-only\n"


class Refused(Exception):
    pass


def need(ok, code):
    if not ok:
        raise Refused(code)


def helper():
    p=PATH.with_name("probe-libedit-direct-toolchain.py")
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    with os.fdopen(os.open(p,flags),"rb") as f:
        before=os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size < 25000,"reviewed-helper-mismatch")
        data=f.read(25000)
        after=os.fstat(f.fileno())
    need((before.st_size,before.st_ino,before.st_mtime_ns,before.st_ctime_ns)==
         (after.st_size,after.st_ino,after.st_mtime_ns,after.st_ctime_ns)
         and hashlib.sha256(data).hexdigest()==HELPER_SHA,"reviewed-helper-mismatch")
    module=types.ModuleType("fixed_libedit_direct_toolchain")
    module.__file__=str(p)
    # Execute the reviewed exact bytes, not a second path read.
    exec(compile(data,str(p),"exec"),module.__dict__)
    return module


def exact_toolchain(h):
    try:
        root=h.select_xcode(h.XCODE)
        python,framework=h.select_direct(root)
        clang=h.within(root/h.CLANG, root,"compiler-not-apple-signed")
        need(os.access(clang,os.X_OK),"apple-toolchain-not-exact")
        sdk, digest, sdk_stamp=h.sdk_checked(root)
        files={"python_sha256":python,"python_framework_sha256":framework,"clang_sha256":clang}
        samples={k:h.ordinary(p,256*1024**2,"toolchain-identity-drift") for k,p in files.items()}
        measured={k:v[0] for k,v in samples.items()}|{"sdk_settings_sha256_not_full_sdk":digest}
        # Refuse drift before using this interpreter or executing any probe through it.
        need(measured==TOOLCHAIN,"apple-toolchain-not-exact")
        for p in files.values():
            h.require_apple_signature(p,"toolchain-identity-drift")
        h.inspect_load_surface(python,framework)
        for k,p in files.items():
            need(h.ordinary(p,256*1024**2,"toolchain-identity-drift")==samples[k],"apple-toolchain-not-exact")
        need(h.sdk_checked(root)==(sdk,digest,sdk_stamp),"apple-toolchain-not-exact")
        return python,framework,(files,samples,sdk,digest,sdk_stamp)
    except h.Refused:
        raise Refused("apple-toolchain-not-exact") from None


def host(e, sys_name, machine, version):
    return (e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted"
            and e.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and e.get("GITHUB_REF")==BRANCH
            and sys_name=="Darwin" and machine=="arm64" and version.startswith("15.")
            and bool(re.fullmatch(r"[a-f0-9]{40}",e.get("GITHUB_SHA",""))))


def clean_shell(h, data, environ):
    need(0 < len(data) <= 65536,"outer-environment-refused")
    try:
        names=data.decode("ascii",errors="strict").splitlines()
    except UnicodeError:
        raise Refused("outer-environment-refused") from None
    need(bool(names) and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}",k) for k in names)
         and not h.launch_blockers(names),"outer-environment-refused")
    # The stock supervisor shim may itself add SDKROOT; it is not the
    # tested process and that shim-injected value is never used or forwarded.
    need(not(h.launch_blockers(environ.keys())-{"SDKROOT"}),"outer-environment-refused")


def canonical_image(raw):
    try:
        name=raw.decode("ascii","strict")
    except (AttributeError,UnicodeError):
        raise Refused("provider-image-unavailable") from None
    path=PurePosixPath(name)
    need(0 < len(name) < 8192 and name.startswith("/") and str(path)==name and ".." not in path.parts
         and all(32<=ord(x)<=126 for x in name),"provider-image-unavailable")
    return name


def image_gate(rows, python, framework, *, require_apple):
    need(0 < len(rows) <= MAX_IMAGES and len(set(rows)) == len(rows),"provider-image-unavailable")
    paths=[path for path,addr in rows]
    need(len(set(paths))==len(paths) and len({a for _p,a in rows})==len(paths)
         and all(a>0 for _p,a in rows),"provider-image-unavailable")
    need(paths.count(str(python))==1 and paths.count(str(framework))==1,"provider-preflight-refused")
    curses=[]
    for name in paths:
        p=PurePosixPath(name)
        safe=(name.startswith(("/usr/lib/","/System/Library/"))
              or name==str(python) or p.is_relative_to(PurePosixPath(str(framework.parent))))
        need(safe and not EDIT.match(p.name),"provider-preflight-refused")
        if CURSES.match(p.name):
            curses.append(name)
        if p.name=="Python3":
            need(name==str(framework),"provider-preflight-refused")
    need(curses in ([APPLE], []),"provider-preflight-refused")
    if require_apple:
        need(curses==[APPLE],"provider-preflight-refused")


def live_probe(python,framework):
    # Import _ctypes before the baseline; the actual provider assertion and all
    # image observations occur inside this same selected direct Python process.
    import ctypes as c
    system=c.CDLL("/usr/lib/libSystem.B.dylib",mode=os.RTLD_NOW|os.RTLD_LOCAL)
    count=system._dyld_image_count
    count.argtypes=[]
    count.restype=c.c_uint32
    image_name=system._dyld_get_image_name
    image_name.argtypes=[c.c_uint32]
    image_name.restype=c.c_char_p
    header=system._dyld_get_image_header
    header.argtypes=[c.c_uint32]
    header.restype=c.c_void_p

    def snapshot():
        n=count()
        need(0 < n <= MAX_IMAGES,"provider-image-unavailable")
        rows=tuple((canonical_image(image_name(i)), int(header(i) or 0)) for i in range(n))
        need(count()==n,"provider-image-unavailable")
        return rows

    before=snapshot()
    image_gate(before,python,framework,require_apple=False)
    curses=c.CDLL(APPLE,mode=os.RTLD_NOW|os.RTLD_LOCAL)
    add=c.cast(curses.tgetent,c.c_void_p)
    need(add.value is not None,"provider-image-unavailable")

    class DlInfo(c.Structure):
        _fields_=[("name",c.c_char_p),("base",c.c_void_p),("symbol",c.c_char_p),("symbol_address",c.c_void_p)]

    dladdr=system.dladdr
    dladdr.argtypes=[c.c_void_p,c.POINTER(DlInfo)]
    dladdr.restype=c.c_int
    info=DlInfo()
    need(dladdr(add,c.byref(info))==1 and info.base and canonical_image(info.name)==APPLE,
         "provider-preflight-refused")
    after=snapshot()
    image_gate(after,python,framework,require_apple=True)
    need(set(before)<=set(after) and (APPLE,info.base) in after,"provider-preflight-refused")
    # Bound the provider's actual loaded ARM64 Mach-O UUID without reading an
    # off-disk library (the Apple provider may be dyld-cache-only).
    header_bytes=c.string_at(info.base,32)
    magic,cpu,_,kind,n,area,_,_=struct.unpack("<8I",header_bytes)
    need((magic,cpu,kind)==(0xfeedfacf,0x0100000c,6) and 0<area<=MAX_LOADS and 0<n<=area//8,
         "provider-image-unavailable")
    b=c.string_at(info.base+32,area)
    pos=0
    ids=[]
    for _ in range(n):
        need(pos+8 <= len(b),"provider-image-unavailable")
        cmd,size=struct.unpack_from("<2I",b,pos)
        need(size >= 8 and size%8 == 0 and pos+size <= len(b),"provider-image-unavailable")
        if cmd == 0x1b:
            need(size==24,"provider-image-unavailable")
            ids.append(b[pos+8:pos+24])
        pos+=size
    need(pos==area and len(ids)==1 and any(ids[0]),"provider-image-unavailable")
    need(after==snapshot(),"provider-image-unavailable")
    return True


def child(h,arg):
    python,framework=map(Path,arg)
    # Same selected direct Python process for handshake, strict no-overrides,
    # Apple-provider identity and all loaded-image checks.
    need(not h.launch_blockers(os.environ.keys()),"clean-direct-child-not-proven")
    try:
        h.child(python)  # prints the original exact-zero handshake
        need(Path(sys.executable).resolve(strict=True)==python, "clean-direct-child-not-proven")
        _,fw=h.select_direct(h.XCODE)
        need(fw==framework,"clean-direct-child-not-proven")
        live_probe(python,framework)
        need(not h.launch_blockers(os.environ.keys()),"clean-direct-child-not-proven")
    except h.Refused:
        raise Refused("clean-direct-child-not-proven") from None
    print("fixed-apple-provider-only")


def preflight(h):
    need(host(os.environ,platform.system(),platform.machine(),platform.mac_ver()[0]),"host-wrong")
    clean_shell(h,sys.stdin.buffer.read(65537),os.environ)
    python,framework,samples=exact_toolchain(h)
    argv=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in h.CLEAN.items()],str(python),
          "-I","-S","-B",str(PATH),"--direct-child",str(python),str(framework)]
    try:
        r=subprocess.run(argv,env=h.CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,timeout=30)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("clean-direct-child-not-proven") from None
    if r.returncode==75:
        raise Refused("provider-preflight-refused")
    if r.returncode==76:
        raise Refused("provider-image-unavailable")
    need(r.returncode==0 and r.stdout==TERMINAL,"clean-direct-child-not-proven")
    files,pins,sdk,digest,stamp=samples
    try:
        need(all(h.ordinary(p,256*1024**2,"toolchain-identity-drift")==pins[k] for k,p in files.items())
             and h.sdk_checked(h.XCODE)==(sdk,digest,stamp),"apple-toolchain-not-exact")
    except h.Refused:
        raise Refused("apple-toolchain-not-exact") from None
    return {"status":"fixed-apple-provider-direct-same-process-no-build",
            "scope":"hosted-macos15-launcher-and-system-apple-curses-provider-only",
            "direct_mask":"0000000","toolchain_exact":True,
            "python_sha256":TOOLCHAIN["python_sha256"],
            "python_framework_sha256":TOOLCHAIN["python_framework_sha256"],
            "clang_sha256":TOOLCHAIN["clang_sha256"],
            "sdk_settings_sha256_not_full_sdk":TOOLCHAIN["sdk_settings_sha256_not_full_sdk"],
            "libedit_built_or_loaded":False,"monterey_abi_verified":False,
            "native_monterey_verified":False,"publication_admitted":False}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--direct-child",nargs=2)
    a=p.parse_args()
    try:
        h=helper()
        if a.direct_child is not None:
            child(h,a.direct_child)
        else:
            print(json.dumps(preflight(h),sort_keys=True))
        return 0
    except Refused as err:
        reason=str(err)
        if reason not in STATUS:
            reason="provider-preflight-refused"
        if a.direct_child is not None:
            return {"provider-preflight-refused":75, "provider-image-unavailable":76}.get(reason,74)
        print(json.dumps({"status":reason},sort_keys=True))
        return 1
    except (OSError,ValueError,AttributeError,TypeError,RuntimeError,struct.error):
        if a.direct_child is None:
            print(json.dumps({"status":"provider-image-unavailable"},sort_keys=True))
            return 1
        return 76


if __name__=="__main__":
    raise SystemExit(main())
