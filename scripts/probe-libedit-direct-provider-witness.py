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
# Only fixed labels cross the sterile child boundary, via bounded exit codes.
CHILD_FAILURES = (
    "direct-handshake-refused", "direct-post-environment-refused",
    "provider-census-unavailable",
    "provider-census-out-of-scope-image", "provider-census-libedit-present",
    "provider-census-competing-python", "provider-census-curses-not-exclusive",
    "provider-census-fixed-image-missing", "provider-load-refused",
    "provider-symbol-unavailable", "provider-symbol-address-owner",
    "provider-symbol-path-mismatch", "provider-census-transition-mismatch",
    "provider-macho-header-invalid", "provider-macho-load-command-invalid",
    "provider-macho-uuid-invalid", "provider-census-final-drift",
    "provider-image-unavailable", "provider-preflight-refused",
)
# Deterministic diagnostic-only pairs. Never forward dyld paths or stat fields.
CENSUS_PHASES = ("base","post")
PIN_STATES = ("exact","alias","inode","ambiguous","missing")
PIN_FAILURES = tuple(
    f"provider-{phase}-exe-{exe}-fw-{fw}"
    for phase in CENSUS_PHASES for exe in PIN_STATES for fw in PIN_STATES
    if (exe,fw)!=("exact","exact")
) + tuple(
    f"provider-{phase}-duplicate-{which}"
    for phase in CENSUS_PHASES for which in ("exe","fw","both")
)
CHILD_FAILURES += PIN_FAILURES
CHILD_EXIT_START = 20
CHILD_EXIT = {name: CHILD_EXIT_START + i for i, name in enumerate(CHILD_FAILURES)}
PREFLIGHT_STATUS = set(CHILD_FAILURES) | {
    "host-wrong", "outer-environment-refused",
    "reviewed-helper-mismatch", "prelaunch-toolchain-not-exact",
    "postlaunch-toolchain-not-exact", "direct-launch-refused",
    "direct-launch-no-result", "direct-launch-result-invalid",
}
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
        need(os.access(clang,os.X_OK),"prelaunch-toolchain-not-exact")
        sdk, digest, sdk_stamp=h.sdk_checked(root)
        files={"python_sha256":python,"python_framework_sha256":framework,"clang_sha256":clang}
        samples={k:h.ordinary(p,256*1024**2,"toolchain-identity-drift") for k,p in files.items()}
        measured={k:v[0] for k,v in samples.items()}|{"sdk_settings_sha256_not_full_sdk":digest}
        # Refuse drift before using this interpreter or executing any probe through it.
        need(measured==TOOLCHAIN,"prelaunch-toolchain-not-exact")
        for p in files.values():
            h.require_apple_signature(p,"toolchain-identity-drift")
        h.inspect_load_surface(python,framework)
        for k,p in files.items():
            need(h.ordinary(p,256*1024**2,"toolchain-identity-drift")==samples[k],"prelaunch-toolchain-not-exact")
        need(h.sdk_checked(root)==(sdk,digest,sdk_stamp),"prelaunch-toolchain-not-exact")
        return python,framework,(files,samples,sdk,digest,sdk_stamp)
    except h.Refused:
        raise Refused("prelaunch-toolchain-not-exact") from None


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
        raise Refused("provider-census-unavailable") from None
    path=PurePosixPath(name)
    need(0 < len(name) < 8192 and name.startswith("/") and str(path)==name and ".." not in path.parts
         and all(32<=ord(x)<=126 for x in name),"provider-census-unavailable")
    return name


def inode_stamp(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def diagnose_alias(observed, expected):
    # Diagnostic only, after strict equality has failed. Never make an image
    # eligible because it shares an inode. Do not resolve outside Xcode app
    # path candidates or read file contents.
    observed,expected=Path(observed),Path(expected)
    if (len(observed.parts)<4 or observed.parts[:2]!=("/","Applications")
            or not re.fullmatch(r"Xcode(?:[-_.][A-Za-z0-9_.-]+)?[.]app",observed.parts[2])):
        return None
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    try:
        root=Path(*expected.parts[:3])  # Reviewed selected Xcode app, not an input alias root.
        fixed=expected.resolve(strict=True)
        resolved=observed.resolve(strict=True)
        if fixed!=expected or not resolved.is_relative_to(root):
            return None
        with os.fdopen(os.open(expected,flags),"rb") as target, os.fdopen(os.open(resolved,flags),"rb") as other:
            a,b=os.fstat(target.fileno()),os.fstat(other.fileno())
            if (not stat.S_ISREG(a.st_mode) or not stat.S_ISREG(b.st_mode) or a.st_ino<=0
                    or inode_stamp(a)!=inode_stamp(b)):
                return None
            stamp=inode_stamp(a)
            if (observed.resolve(strict=True)!=resolved or expected.resolve(strict=True)!=fixed
                    or any(inode_stamp(v)!=stamp for v in (os.stat(observed),os.stat(expected),
                        os.fstat(target.fileno()),os.fstat(other.fileno())))):
                return None
            return "alias" if resolved==fixed else "inode"
    except (OSError,ValueError,RuntimeError):
        return None


def pin_state(paths, expected):
    if str(expected) in paths:
        return "exact"
    proven=[kind for name in paths if (kind:=diagnose_alias(name,expected)) is not None]
    if len(proven)>1:
        return "ambiguous"
    return proven[0] if proven else "missing"


def image_gate(rows, python, framework, *, require_apple):
    need(0 < len(rows) <= MAX_IMAGES,"provider-census-unavailable")
    paths=[path for path,addr in rows]
    phase="post" if require_apple else "base"
    exe_count,fw_count=paths.count(str(python)),paths.count(str(framework))
    # Pinned duplicates used to stop at the general duplicate row/path check;
    # they still stop, now with a fixed target label.
    if exe_count>1 or fw_count>1:
        which="both" if exe_count>1 and fw_count>1 else "exe" if exe_count>1 else "fw"
        raise Refused(f"provider-{phase}-duplicate-{which}")
    need(len(set(rows))==len(rows) and len(set(paths))==len(paths)
         and len({a for _p,a in rows})==len(paths)
         and all(a>0 for _p,a in rows),"provider-census-unavailable")
    if (exe_count,fw_count)!=(1,1):
        exe,fw=pin_state(paths,python),pin_state(paths,framework)
        raise Refused(f"provider-{phase}-exe-{exe}-fw-{fw}")
    curses=[]
    for name in paths:
        p=PurePosixPath(name)
        safe=(name.startswith(("/usr/lib/","/System/Library/"))
              or name==str(python) or p.is_relative_to(PurePosixPath(str(framework.parent))))
        need(safe,"provider-census-out-of-scope-image")
        need(not EDIT.match(p.name),"provider-census-libedit-present")
        if CURSES.match(p.name):
            curses.append(name)
        if p.name=="Python3":
            need(name==str(framework),"provider-census-competing-python")
    need(curses in ([APPLE], []),"provider-census-curses-not-exclusive")
    if require_apple:
        need(curses==[APPLE],"provider-census-fixed-image-missing")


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
        need(0 < n <= MAX_IMAGES,"provider-census-unavailable")
        rows=tuple((canonical_image(image_name(i)), int(header(i) or 0)) for i in range(n))
        need(count()==n,"provider-census-unavailable")
        return rows

    before=snapshot()
    image_gate(before,python,framework,require_apple=False)
    try:
        curses=c.CDLL(APPLE,mode=os.RTLD_NOW|os.RTLD_LOCAL)
    except OSError:
        raise Refused("provider-load-refused") from None
    try:
        add=c.cast(curses.tgetent,c.c_void_p)
    except (AttributeError,TypeError,ValueError):
        raise Refused("provider-symbol-unavailable") from None
    need(add.value is not None,"provider-symbol-unavailable")

    class DlInfo(c.Structure):
        _fields_=[("name",c.c_char_p),("base",c.c_void_p),("symbol",c.c_char_p),("symbol_address",c.c_void_p)]

    dladdr=system.dladdr
    dladdr.argtypes=[c.c_void_p,c.POINTER(DlInfo)]
    dladdr.restype=c.c_int
    info=DlInfo()
    need(dladdr(add,c.byref(info))==1 and info.base,"provider-symbol-address-owner")
    try:
        provider_path=canonical_image(info.name)
    except Refused:
        raise Refused("provider-symbol-path-mismatch") from None
    need(provider_path==APPLE,"provider-symbol-path-mismatch")
    after=snapshot()
    image_gate(after,python,framework,require_apple=True)
    need(set(before)<=set(after) and (APPLE,info.base) in after,"provider-census-transition-mismatch")
    # Bound the provider's actual loaded ARM64 Mach-O UUID without reading an
    # off-disk library (the Apple provider may be dyld-cache-only).
    header_bytes=c.string_at(info.base,32)
    magic,cpu,_,kind,n,area,_,_=struct.unpack("<8I",header_bytes)
    need((magic,cpu,kind)==(0xfeedfacf,0x0100000c,6) and 0<area<=MAX_LOADS and 0<n<=area//8,
         "provider-macho-header-invalid")
    b=c.string_at(info.base+32,area)
    pos=0
    ids=[]
    for _ in range(n):
        need(pos+8 <= len(b),"provider-macho-load-command-invalid")
        cmd,size=struct.unpack_from("<2I",b,pos)
        need(size >= 8 and size%8 == 0 and pos+size <= len(b),"provider-macho-load-command-invalid")
        if cmd == 0x1b:
            need(size==24,"provider-macho-uuid-invalid")
            ids.append(b[pos+8:pos+24])
        pos+=size
    need(pos==area and len(ids)==1 and any(ids[0]),"provider-macho-uuid-invalid")
    need(after==snapshot(),"provider-census-final-drift")
    return True


def child(h,arg):
    python,framework=map(Path,arg)
    # Same selected direct Python process for handshake, strict no-overrides,
    # Apple-provider identity and all loaded-image checks.
    need(not h.launch_blockers(os.environ.keys()),"direct-handshake-refused")
    try:
        h.child(python)  # prints the original exact-zero handshake
        need(Path(sys.executable).resolve(strict=True)==python, "direct-handshake-refused")
        _,fw=h.select_direct(h.XCODE)
        need(fw==framework,"direct-handshake-refused")
        live_probe(python,framework)
        need(not h.launch_blockers(os.environ.keys()),"direct-post-environment-refused")
    except h.Refused:
        raise Refused("direct-handshake-refused") from None
    print("fixed-apple-provider-only")


def check_child_result(r):
    if r.returncode != 0:
        index=r.returncode-CHILD_EXIT_START
        reason=CHILD_FAILURES[index] if 0 <= index < len(CHILD_FAILURES) else "direct-launch-no-result"
        raise Refused(reason)
    need(r.stdout==TERMINAL,"direct-launch-result-invalid")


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
        raise Refused("direct-launch-refused") from None
    check_child_result(r)
    files,pins,sdk,digest,stamp=samples
    try:
        need(all(h.ordinary(p,256*1024**2,"toolchain-identity-drift")==pins[k] for k,p in files.items())
             and h.sdk_checked(h.XCODE)==(sdk,digest,stamp),"postlaunch-toolchain-not-exact")
    except h.Refused:
        raise Refused("postlaunch-toolchain-not-exact") from None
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
        if reason not in PREFLIGHT_STATUS:
            reason="provider-preflight-refused"
        if a.direct_child is not None:
            return CHILD_EXIT.get(reason,CHILD_EXIT["provider-preflight-refused"])
        print(json.dumps({"status":reason},sort_keys=True))
        return 1
    except (OSError,ValueError,AttributeError,TypeError,RuntimeError,struct.error):
        if a.direct_child is None:
            print(json.dumps({"status":"provider-image-unavailable"},sort_keys=True))
            return 1
        return CHILD_EXIT["provider-image-unavailable"]


if __name__=="__main__":
    raise SystemExit(main())
