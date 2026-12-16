#!/usr/bin/env python3
"""Measure a single Apple-signed direct Python path on hosted ARM64, no witness or build."""
import argparse
import hashlib
import json
import os
import platform
import plistlib
import re
import stat
import subprocess
import sys
from pathlib import Path

XCODE = Path("/Applications/Xcode_16.4.app")
BUILD = "16F6"
SDK_NAME = "macosx15.5"
FRAMEWORK = "Contents/Developer/Library/Frameworks/Python3.framework"
SDK = "Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX15.5.sdk"
CLANG = "Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"
REV = re.compile(r"[0-9a-f]{40}")
SHA = re.compile(r"[0-9a-f]{64}")
FRAMEWORK_VERSION = re.compile(r"3\.[0-9]{1,2}")
CLEAN = {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C","LC_ALL":"C","TERM":"dumb","MACOSX_DEPLOYMENT_TARGET":"12.0"}
STATUS = {
    "not-hosted-reviewed-arm64", "unsafe-outer-environment", "xcode-not-reviewed-build",
    "direct-python-framework-unavailable", "interpreter-not-apple-signed",
    "python-framework-not-apple-signed", "compiler-not-apple-signed", "sdk-not-reviewed",
    "toolchain-identity-drift", "unreviewed-python-load-surface", "direct-python-not-exact-zero", "direct-python-launch-failed",
    "direct-python-exact-zero", "toolchain-probe-unavailable",
}
# Restricted binary helpers only. No xcrun-based dispatch of the tested process.
SYSTEM_ENV = "/usr/bin/env"


class Refused(Exception):
    pass


def require(ok, status):
    if not ok:
        raise Refused(status)


def forbidden_keys(keys):
    """Mirror the exact unchanged witness policy; do not mutate the mapping."""
    return {k for k in keys if k.startswith("DYLD_") or k in {"DEVELOPER_DIR","SDKROOT"}}


def launch_blockers(keys):
    return forbidden_keys(keys) | {k for k in keys if k.startswith("PYTHON")}


def is_host(e, system, machine, release):
    return (e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted" and
            e.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and
            e.get("GITHUB_REF")=="refs/heads/dot/monterey-libedit-direct-toolchain-preflight" and
            system=="Darwin" and machine=="arm64" and release.startswith("15.") and
            bool(REV.fullmatch(e.get("GITHUB_SHA",""))))


def fail_call(argv, status, *, capture=False, explicit_env=None):
    try:
        return subprocess.run(argv, env=explicit_env or CLEAN, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=20, check=True).stdout
    except (OSError, ValueError, subprocess.SubprocessError):
        raise Refused(status) from None


def within(path, root, status):
    try:
        q=path.resolve(strict=True)
        require(q.is_relative_to(root), status)
        return q
    except (OSError, RuntimeError, ValueError):
        raise Refused(status) from None


def ordinary(path, limit, status, *, keep=False):
    try:
        with os.fdopen(os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            before=os.fstat(f.fileno())
            require(stat.S_ISREG(before.st_mode) and 0<before.st_size<=limit,status)
            def sig(v):
                return v.st_dev,v.st_ino,v.st_size,v.st_mtime_ns,v.st_ctime_ns
            sha=hashlib.sha256()
            data=bytearray()
            read=0
            for buf in iter(lambda:f.read(1024**2),b""):
                read+=len(buf)
                require(read<=limit,status)
                sha.update(buf)
                if keep:
                    data.extend(buf)
            require(read==before.st_size and sig(before)==sig(os.fstat(f.fileno()))==sig(path.stat()),status)
            return sha.hexdigest(),bytes(data),sig(before)
    except (OSError, ValueError):
        raise Refused(status) from None


def select_xcode(root):
    require(root.is_dir() and not root.is_symlink() and root.resolve()==root, "xcode-not-reviewed-build")
    ver = within(root/"Contents/version.plist",root,"xcode-not-reviewed-build")
    _,raw,_=ordinary(ver,1024**2,"xcode-not-reviewed-build",keep=True)
    try:
        info=plistlib.loads(raw)
        require(info["ProductBuildVersion"]==BUILD,"xcode-not-reviewed-build")
    except (KeyError,ValueError,TypeError,plistlib.InvalidFileException):
        raise Refused("xcode-not-reviewed-build") from None
    return root


def select_direct(root):
    fail="direct-python-framework-unavailable"
    framework=within(root/FRAMEWORK, root,fail)
    resolved=within(framework/"Versions/Current",framework,fail)
    require(resolved.parent==framework/"Versions" and FRAMEWORK_VERSION.fullmatch(resolved.name),fail)
    interpreter=within(resolved/"bin/python3",resolved,fail)
    framework_library=within(resolved/"Python3",resolved,fail)
    require(interpreter.parent==resolved/"bin" and interpreter.name in {"python3","python"+resolved.name} and
            framework_library==resolved/"Python3" and os.access(interpreter,os.X_OK),fail)
    return interpreter,framework_library


def sdk_checked(root):
    canonical=within(root/SDK,root,"sdk-not-reviewed")
    reqpath=within(canonical/"SDKSettings.json",canonical,"sdk-not-reviewed")
    sha,raw,pin=ordinary(reqpath,2*1024**2,"sdk-not-reviewed",keep=True)
    try:
        doc=json.loads(raw)
        require(doc["CanonicalName"]==SDK_NAME and doc["Version"]=="15.5","sdk-not-reviewed")
    except (UnicodeError,ValueError,TypeError,KeyError):
        raise Refused("sdk-not-reviewed") from None
    return (reqpath,sha,pin)


def require_apple_signature(file, why):
    fail_call(["/usr/bin/codesign","--verify","--strict","-R","=anchor apple",str(file)], why)


def load_surface(text, origin, interpreter, framework_binary):
    why="unreviewed-python-load-surface"
    commands=re.split(r"(?m)^Load command [0-9]+\s*$",text)[1:]
    require(bool(commands),why)
    system=("/usr/lib/","/System/Library/")
    framework_root=framework_binary.parents[2]
    require(framework_root.name=="Python3.framework",why)
    known_directory=framework_root.parent
    expected_rpath=f"@rpath/Python3.framework/Versions/{framework_binary.parent.name}/Python3"
    search=[]
    references=[]
    for rec in commands:
        cmd=re.findall(r"(?m)^\s*cmd (LC_[A-Z0-9_]+)\s*$",rec)
        require(len(cmd)==1 and cmd[0]!="LC_DYLD_ENVIRONMENT",why)
        if cmd[0]=="LC_RPATH":
            vals=re.findall(r"(?m)^\s*path (\S+) \(offset [0-9]+\)\s*$",rec)
            require(len(vals)==1,why)
            entry=vals[0]
            if entry.startswith("@executable_path/"):
                resolved=(interpreter.parent / entry.removeprefix("@executable_path/")).resolve()
            elif entry.startswith("@loader_path/"):
                resolved=(origin.parent / entry.removeprefix("@loader_path/")).resolve()
            elif entry.startswith("/"):
                resolved=Path(entry).resolve()
            else:
                raise Refused(why)
            require(resolved==known_directory or resolved==Path("/System/Library/Frameworks"),why)
            search.append(resolved)
        elif cmd[0] in {"LC_LOAD_DYLIB","LC_LOAD_WEAK_DYLIB","LC_LOAD_UPWARD_DYLIB","LC_REEXPORT_DYLIB","LC_LAZY_LOAD_DYLIB"}:
            vals=re.findall(r"(?m)^\s*name (\S+) \(offset [0-9]+\)\s*$",rec)
            require(len(vals)==1,why)
            references.append(vals[0])
    require(bool(references),why)
    pinned_framework=False
    for name in references:
        if name.startswith(system):
            require(str(Path(name))==name and ".." not in Path(name).parts,why)
            continue
        if name==expected_rpath:
            require(known_directory in search,why)
        elif name.startswith("@executable_path/"):
            require((interpreter.parent / name.removeprefix("@executable_path/")).resolve()==framework_binary,why)
        elif name.startswith("@loader_path/"):
            require((origin.parent / name.removeprefix("@loader_path/")).resolve()==framework_binary,why)
        else:
            require(name==str(framework_binary),why)
        pinned_framework=True
    if origin==interpreter:
        require(pinned_framework,why)


def inspect_load_surface(interpreter,framework_binary):
    why="unreviewed-python-load-surface"
    for f in (interpreter,framework_binary):
        result=fail_call(["/usr/bin/otool","-arch","arm64","-l",str(f)],why,capture=True)
        require(result is not None and 0<len(result)<=1024**2,why)
        try:
            load_surface(result.decode("utf-8","strict"),f,interpreter,framework_binary)
        except UnicodeError:
            raise Refused(why) from None


def child(interpreter):
    # No environ edits. Fail on keys observed inside the exact selected process.
    if forbidden_keys(os.environ.keys()) or platform.system()!="Darwin" or platform.machine()!="arm64":
        raise Refused("direct-python-not-exact-zero")
    try:
        require(Path(sys.executable).resolve(strict=True)==interpreter.resolve(strict=True),
                "direct-python-not-exact-zero")
    except (OSError,RuntimeError):
        raise Refused("direct-python-not-exact-zero") from None
    print("0000000")


def measure(from_shell):
    require(is_host(os.environ,platform.system(),platform.machine(),platform.mac_ver()[0]),
            "not-hosted-reviewed-arm64")
    raw=from_shell.read(65537)
    require(len(raw)<=65536, "unsafe-outer-environment")
    try:
        keys=raw.decode("ascii","strict").splitlines()
    except UnicodeError:
        raise Refused("unsafe-outer-environment") from None
    require(keys and all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", k) for k in keys)
            and not launch_blockers(keys), "unsafe-outer-environment")
    # Direct /usr/bin/python3 measurement supervisor was observed with SDKROOT.
    # It is not the witness/target process. Refuse any loader or Python injection
    # in this supervisor; its SDKROOT is neither trusted nor used for dispatch.
    require(not (launch_blockers(os.environ.keys())-{"SDKROOT"}),"unsafe-outer-environment")
    root=select_xcode(XCODE)
    python,fw=select_direct(root)
    clang=within(root/CLANG,root,"compiler-not-apple-signed")
    require(os.access(clang,os.X_OK),"compiler-not-apple-signed")
    sdk, sdk_sha, sdk_stamp=sdk_checked(root)
    files = {"python_sha256":(python,"interpreter-not-apple-signed"),
             "python_framework_sha256":(fw,"python-framework-not-apple-signed"),
             "clang_sha256":(clang,"compiler-not-apple-signed")}
    pins={}
    for key,(path,why) in files.items():
        pins[key]=ordinary(path,256*1024**2,why)
        require_apple_signature(path,why)
    inspect_load_surface(python,fw)
    # Construct a sterile process from outside; the actual target guard
    # remains strict and no caller-supplied env overrides are accepted.
    script=Path(__file__).resolve()
    call=[SYSTEM_ENV,"-i",*[f"{key}={val}" for key,val in CLEAN.items()],
          str(python),"-I","-S","-B",str(script),"--direct-child",str(python)]
    try:
        completed=subprocess.run(call,env=CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL,timeout=20)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("direct-python-launch-failed") from None
    if completed.returncode==74:
        raise Refused("direct-python-not-exact-zero")
    require(completed.returncode==0,"direct-python-launch-failed")
    require(completed.stdout==b"0000000\n","direct-python-not-exact-zero")
    for key,(path,_) in files.items():
        require(ordinary(path,256*1024**2,"toolchain-identity-drift")==pins[key],"toolchain-identity-drift")
    require(sdk_checked(root)==(sdk,sdk_sha,sdk_stamp),"toolchain-identity-drift")
    return {"status":"direct-python-exact-zero","direct_mask":"0000000","xcode_build":BUILD,
            "sdk_name":SDK_NAME,"sdk_settings_sha256_not_full_sdk":sdk_sha,
            **{key: v[0] for key,v in pins.items()}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--direct-child", type=Path)
    x=p.parse_args()
    if x.direct_child:
        try:
            child(x.direct_child)
        except Refused:
            return 74
        return 0
    try:
        r=measure(sys.stdin.buffer)
    except Refused as exc:
        status=str(exc)
        assert status in STATUS
        print(json.dumps({"status":status},sort_keys=True))
        return 1
    except (OSError, UnicodeError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        print(json.dumps({"status":"toolchain-probe-unavailable"}))
        return 1
    print(json.dumps(r,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
