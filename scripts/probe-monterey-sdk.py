#!/usr/bin/env python3
"""Probe Apple Clang availability and an authorized, locally installed macOS 12 SDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import plistlib
import re
import struct
import subprocess
import tempfile

TARGET="arm64-apple-macos12.0"
POSITIVE="""extern int fixture_after_monterey(void) __attribute__((availability(macos,introduced=13.0)));
int f(void) {
    if (__builtin_available(macOS 13.0, *)) return fixture_after_monterey();
    return 0;
}"""
NEGATIVE="""extern int fixture_after_monterey(void) __attribute__((availability(macos,introduced=13.0)));
int f(void) { return fixture_after_monterey(); }"""
SDK_SOURCE="""#include <Availability.h>
#include <stdio.h>
#if !defined(__ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__) || __ENVIRONMENT_MAC_OS_X_VERSION_MIN_REQUIRED__ != 120000
#error wrong deployment target
#endif
#if !defined(__aarch64__) || !defined(__APPLE__)
#error wrong architecture or platform
#endif
int main(void) { return puts("Monterey SDK probe") < 0; }
"""
SETTINGS=("SDKSettings.json","SDKSettings.plist")
REQUIRED_WITNESSES={"usr/include/Availability.h","usr/lib/libSystem.tbd"}

class Unsupported(ValueError):
    pass

def need(ok,msg):
    if not ok:
        raise ValueError(msg)

def valid_digest(s):
    return isinstance(s,str) and re.fullmatch(r"[0-9a-f]{64}",s) is not None

def unique_json(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,f"duplicate JSON field: {k}")
        d[k]=v
    return d

def digest_file(path):
    h=hashlib.sha256()
    with path.open("rb") as fp:
        for block in iter(lambda:fp.read(4*1024*1024),b""):
            h.update(block)
    return h.hexdigest()

def license_safe_env():
    drop={"SDKROOT","MACOSX_DEPLOYMENT_TARGET","IPHONEOS_DEPLOYMENT_TARGET",
          "TVOS_DEPLOYMENT_TARGET","WATCHOS_DEPLOYMENT_TARGET","CPATH","LIBRARY_PATH",
          "C_INCLUDE_PATH","CPLUS_INCLUDE_PATH","OBJC_INCLUDE_PATH","ARCHFLAGS",
          "LD","LDFLAGS","CFLAGS","CXXFLAGS","CC","CXX"}
    env={k:v for k,v in os.environ.items() if k not in drop and not k.startswith("DYLD_")}
    env["LC_ALL"]="C"
    return env

def invoke(compiler,args,source=None):
    return subprocess.run([str(compiler),*args],input=source,text=True,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          env=license_safe_env(),timeout=60,check=False)

def verify_diagnostics(compiler, runner=invoke):
    v=runner(compiler,["--version"])
    need(v.returncode==0,"could not query compiler version")
    version=v.stdout.splitlines()[0] if v.stdout else ""
    if not version.startswith("Apple clang version "):
        raise Unsupported("diagnostics fixture requires Apple Clang")
    flags=["-target",TARGET,"-x","c","-fsyntax-only","-fno-color-diagnostics",
           "-Werror=unguarded-availability","-Werror=unknown-warning-option","-"]
    good=runner(compiler,flags,POSITIVE)
    need(good.returncode==0,"guarded availability fixture failed")
    bad=runner(compiler,flags,NEGATIVE)
    need(bad.returncode!=0 and "fixture_after_monterey" in bad.stderr and
         "-Wunguarded-availability" in bad.stderr and "13.0" in bad.stderr,
         "negative fixture did not fail specifically on the macOS 13.0 availability annotation")
    return {"compiler_version":version,"target":TARGET,"guarded_fixture_passed":True,
            "unguarded_fixture_rejected":True}

def version_tuple(s):
    need(isinstance(s,str) and re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,3})?",s),
         "invalid SDK settings version")
    values=list(map(int,s.split(".")))
    need(max(values)<256,"packed SDK version is out of range")
    return tuple((values+[0])[:3])

def strict_witness(root,name):
    need(isinstance(name,str) and 0<len(name)<=512 and not name.startswith("/") and
         str(PurePosixPath(name))==name and not any(x in ("..",".","") for x in name.split("/")),
         "SDK witness must be a normalized relative path")
    q=root/name
    resolved=q.resolve(strict=True)
    try:
        resolved.relative_to(root)
    except ValueError as e:
        raise ValueError("SDK witness resolves outside SDK root") from e
    need(resolved.is_file() and resolved.stat().st_size<=64*1024*1024,
         "SDK witness must be a bounded local file")
    return resolved

def sdk_witnesses(root,lock):
    need(lock.get("schema")==1 and lock.get("authorization")=="authorized-local-apple-sdk",
         "lock must declare operator-authorized local Apple SDK use")
    expected=version_tuple(lock["sdk_version"])
    if expected[0]!=12:
        raise Unsupported("only a witnessed macOS 12 SDK qualifies for SDK lane")
    witnesses=lock.get("witnesses")
    need(isinstance(witnesses,dict) and 1<=len(witnesses)<=200 and
         REQUIRED_WITNESSES<=witnesses.keys(),"required SDK witness files are absent from lock")
    present={k for k in SETTINGS if (root/k).exists() or (root/k).is_symlink()}
    need(present and present==set(SETTINGS)&witnesses.keys(),
         "every present SDK settings file must be independently pinned")
    measured={}
    for name,expected_sha in witnesses.items():
        need(valid_digest(expected_sha),"invalid digest in SDK witness lock")
        path=strict_witness(root,name)
        measured[name]=digest_file(path)
        need(measured[name]==expected_sha,f"SDK witness hash mismatch: {name}")
        if name in present:
            raw=path.read_bytes()
            metadata=(json.loads(raw,object_pairs_hook=unique_json) if name.endswith(".json")
                      else plistlib.loads(raw))
            need(version_tuple(metadata["Version"])==expected,"SDK settings version differs from lock")
            canonical=metadata["CanonicalName"]
            need(canonical in ("macosx","macosx"+lock["sdk_version"],
                               "macosx"+".".join(lock["sdk_version"].split(".")[:2])),
                 "SDK canonical name is not the locked macOS SDK")
            props=metadata.get("DefaultProperties",{})
            need(props.get("PLATFORM_NAME","macosx")=="macosx","SDK claims a non-macosx platform")
    return expected,measured

def output_metadata(data):
    if len(data)<32:
        raise ValueError("truncated probe executable")
    mag,cpu,sub,kind,n,size,_,_=struct.unpack_from("<8I",data)
    need(mag==0xfeedfacf and cpu==0x0100000c and (sub&0xffffff) in (0,1) and kind==2,
         "probe did not link a thin ARM64 Mach-O executable")
    need(size<=len(data)-32,"probe Mach-O load commands exceed file")
    end=32+size
    off=32
    versions=[]
    libs=[]
    for _ in range(n):
        need(off+8<=end,"truncated probe load command")
        cmd,sz=struct.unpack_from("<2I",data,off)
        need(sz>=8 and sz%8==0 and off+sz<=end,"invalid probe load command size")
        if cmd==0x32:
            need(sz>=24,"truncated LC_BUILD_VERSION")
            platform,minimum,sdk,tools=struct.unpack_from("<4I",data,off+8)
            need(sz==24+8*tools,"malformed LC_BUILD_VERSION tool count")
            versions.append((platform,minimum,sdk))
        if cmd==0xc:
            need(sz>=24,"truncated probe dylib command")
            pos,=struct.unpack_from("<I",data,off+8)
            need(24<=pos<sz,"invalid probe dylib name offset")
            stop=data.find(b"\0",off+pos,off+sz)
            need(stop>off+pos,"invalid probe dylib name")
            libs.append(data[off+pos:stop].decode("utf-8"))
        off+=sz
    need(off==end and len(versions)==1,"probe has missing or ambiguous LC_BUILD_VERSION")
    return versions[0],libs

def verify_link(compiler,root,version,output,runner=invoke):
    args=["-target",TARGET,"-isysroot",str(root),"-x","c","-H","-o",str(output),"-"]
    result=runner(compiler,args,SDK_SOURCE)
    need(result.returncode==0,"Apple Clang failed to compile/link against the witnessed SDK")
    header=root/"usr/include/Availability.h"
    options={str(header),str(header.resolve(strict=True))}
    traces={line.lstrip(". ") for line in result.stderr.splitlines() if line.startswith(".")}
    need(bool(options&traces),"compiler header trace did not prove selection of SDK Availability.h")
    need(output.is_file() and output.stat().st_size<=64*1024*1024,"link probe output missing or oversized")
    ((platform,minimum,sdk),libs)=output_metadata(output.read_bytes())
    encoded=version[0]<<16|version[1]<<8|version[2]
    need((platform,minimum,sdk)==(1,0x000c0000,encoded),
         "linked probe LC_BUILD_VERSION differs from locked SDK/deployment target")
    need("/usr/lib/libSystem.B.dylib" in libs,"probe did not record a libSystem load")
    return {"header_trace_verified":True,"mach_o_platform":platform,
            "mach_o_minimum":minimum,"mach_o_sdk":sdk,"linked_libsystem":True}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler",required=True,type=Path)
    p.add_argument("--diagnostics-only",action="store_true")
    p.add_argument("--sdk",type=Path)
    p.add_argument("--sdk-lock",type=Path)
    p.add_argument("--sdk-lock-sha256")
    a=p.parse_args()
    try:
        compiler=a.compiler.resolve(strict=True)
        need(compiler.is_file() and os.access(compiler,os.X_OK),"compiler must be an executable file")
        result=verify_diagnostics(compiler)
        result["compiler_sha256"]=digest_file(compiler)
        if a.diagnostics_only:
            need(not any((a.sdk,a.sdk_lock,a.sdk_lock_sha256)),"diagnostics-only must not name an SDK")
            result["status"]="availability_diagnostics_passed"
        else:
            if not (a.sdk and a.sdk_lock and a.sdk_lock_sha256):
                raise Unsupported("authorized macOS 12 SDK and independent lock digest required")
            root=a.sdk.resolve(strict=True)
            need(root.is_dir(),"SDK must be a directory")
            with a.sdk_lock.open("rb") as fp:
                raw=fp.read(2*1024*1024+1)
            need(len(raw)<=2*1024*1024 and valid_digest(a.sdk_lock_sha256) and
                 hashlib.sha256(raw).hexdigest()==a.sdk_lock_sha256,"SDK lock digest mismatch")
            lock=json.loads(raw,object_pairs_hook=unique_json)
            expected,measure=sdk_witnesses(root,lock)
            if "clang_sha256" in lock:
                need(lock["clang_sha256"]==result["compiler_sha256"],"locked Apple Clang digest mismatch")
            with tempfile.TemporaryDirectory(prefix="monterey-sdk-probe-") as work:
                result.update(verify_link(compiler,root,expected,Path(work)/"fixture"))
            result.update(status="sdk12_witness_probe_passed",sdk_witnesses=measure,
                          sdk_lock_sha256=a.sdk_lock_sha256,sdk_version=lock["sdk_version"])
        result["scope"]="Compiler diagnostics or selected SDK witnesses only; no package ABI or runtime claim."
    except Unsupported as e:
        result={"status":"unverified","reason":str(e)}
    except (OSError,ValueError,TypeError,KeyError,AttributeError,subprocess.TimeoutExpired) as e:
        result={"status":"fail","error":str(e)}
    print(json.dumps(result,indent=2,sort_keys=True))
    return 1 if result["status"]=="fail" else 2 if result["status"]=="unverified" else 0

if __name__=="__main__":
    raise SystemExit(main())
