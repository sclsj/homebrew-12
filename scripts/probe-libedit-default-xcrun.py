#!/usr/bin/env python3
"""No-build same-run provider requalification and default xcrun equivalence."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

PATH=Path(__file__).resolve()
PROBE_SHA="a4b68681f431a57f1f032b3df20bbb6a2657e93faffda55a1df0a94b420598bd"
PROVIDER_RESULT_SHA="465a8fdef922d3c395a9659fe59bf5b70acc577db16d4fbc5821120ad44a1296"
XCRUN="/usr/bin/xcrun"
BASE=[XCRUN,"--sdk","macosx"]
PASS="same-run-provider-default-xcrun-exact"
FAIL={"reviewed-provider-source-not-exact","same-run-provider-not-exact",
      "fixed-toolchain-not-exact","default-xcrun-call-refused","default-xcrun-sdk-not-exact",
      "default-xcrun-clang-not-exact","default-xcrun-dispatch-not-exact",
      "default-xcrun-stability-not-exact","private-operation-refused"}

class Refused(Exception):
    pass

def need(ok,reason):
    if not ok:
        raise Refused(reason)

def provider_helper():
    p=PATH.with_name("probe-libedit-pinned-app-provider.py")
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        first=os.fstat(f.fileno())
        need(stat.S_ISREG(first.st_mode) and 0<first.st_size<25000,"reviewed-provider-source-not-exact")
        raw=f.read(25000)
        last=os.fstat(f.fileno())
    stamp=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    need(stamp(first)==stamp(last) and hashlib.sha256(raw).hexdigest()==PROBE_SHA,
         "reviewed-provider-source-not-exact")
    m=types.ModuleType("exact_pinned_provider_probe")
    m.__file__=str(p)
    exec(compile(raw,str(p),"exec"),m.__dict__)
    return m

def identity(report):
    raw=(json.dumps(report,sort_keys=True)+"\n").encode("ascii")
    need(hashlib.sha256(raw).hexdigest()==PROVIDER_RESULT_SHA,"same-run-provider-not-exact")

def query(h,command):
    try:
        # Exactly the clean environment used by the unchanged old witness;
        # never select Xcode or set SDKROOT / DEVELOPER_DIR.
        raw=h.fail_call(command,"default-xcrun-call-refused",capture=True,explicit_env=h.CLEAN)
        need(isinstance(raw,bytes) and 0<len(raw)<=8192,"default-xcrun-call-refused")
        return raw
    except h.Refused:
        raise Refused("default-xcrun-call-refused") from None

def only_line(raw,reason):
    try:
        s=raw.decode("ascii")
    except UnicodeError:
        raise Refused(reason) from None
    need(s.endswith("\n") and s.count("\n")==1 and s[:-1].strip()==s[:-1] and
         all(32<=ord(c)<=126 for c in s[:-1]),reason)
    return s[:-1]

def exact_path(raw,expected,reason):
    s=only_line(raw,reason)
    p=Path(s)
    need(p.is_absolute() and str(p)==s and ".." not in p.parts,reason)
    try:
        need(p.resolve(strict=True)==expected and expected.resolve(strict=True)==expected,reason)
    except (OSError,ValueError,RuntimeError):
        raise Refused(reason) from None
    return s

def default_equivalence(h,toolchain):
    files,samples,sdk,settings_sha,settings_stamp=toolchain
    clang=files["clang_sha256"]
    # Never use a separately supplied SDK or switch the runner's active Xcode.
    need(not any(k.startswith("DYLD_") or k in {"SDKROOT","DEVELOPER_DIR"} for k in h.CLEAN),
         "fixed-toolchain-not-exact")

    def state():
        raw_sdk=query(h,BASE+["--show-sdk-path"])
        sdk_path=exact_path(raw_sdk,sdk.parent,"default-xcrun-sdk-not-exact")
        sdk_ver=only_line(query(h,BASE+["--show-sdk-version"]),"default-xcrun-sdk-not-exact")
        need(sdk_ver=="15.5","default-xcrun-sdk-not-exact")
        raw_clang=query(h,BASE+["--find","clang"])
        clang_path=exact_path(raw_clang,clang,"default-xcrun-clang-not-exact")
        try:
            need(h.sdk_checked(h.XCODE)==(sdk,settings_sha,settings_stamp),"default-xcrun-sdk-not-exact")
            need(h.ordinary(clang,256*1024**2,"default-xcrun-clang-not-exact")==samples["clang_sha256"],
                 "default-xcrun-clang-not-exact")
        except h.Refused:
            raise Refused("default-xcrun-stability-not-exact") from None
        return sdk_path,sdk_ver,clang_path

    before=state()
    # No compiler input, link, download or creation. Compare actual dispatch to
    # the measured signed clang, and recheck exact defaults on both sides.
    dispatched=query(h,BASE+["clang","--version"])
    direct=query(h,[str(clang),"--version"])
    need(dispatched==direct,"default-xcrun-dispatch-not-exact")
    need(state()==before,"default-xcrun-stability-not-exact")
    try:
        need(all(h.ordinary(f,256*1024**2,"default-xcrun-stability-not-exact")==samples[k]
                 for k,f in files.items()),"default-xcrun-stability-not-exact")
    except h.Refused:
        raise Refused("default-xcrun-stability-not-exact") from None

def run(v):
    try:
        m,p,h=v.helpers()
        # v.run performs its own unchanged exact GITHUB_REF and host checks and
        # reads the real inherited shell-export list. No branch/env spoofing.
        result=v.run(m,p,h)
    except v.Refused:
        raise Refused("same-run-provider-not-exact") from None
    identity(result)
    try:
        _,_,toolchain=p.exact_toolchain(h)
    except p.Refused:
        raise Refused("fixed-toolchain-not-exact") from None
    try:
        application=v.pinned_app(m,h)
        default_equivalence(h,toolchain)
        need(v.pinned_app(m,h)==application,"default-xcrun-stability-not-exact")
    except v.Refused:
        raise Refused("default-xcrun-stability-not-exact") from None
    return {"status":PASS,"provider_report_sha256":PROVIDER_RESULT_SHA,
            "default_clang_sha256":p.TOOLCHAIN["clang_sha256"],
            "sdk_settings_sha256_not_full_sdk":p.TOOLCHAIN["sdk_settings_sha256_not_full_sdk"],
            "sdk_version":"15.5","compiled_or_built":False,"libedit_built_or_loaded":False,
            "monterey_abi_verified":False,"native_monterey_verified":False,"publication_admitted":False}

def main():
    try:
        report=run(provider_helper())
    except Refused as e:
        why=str(e)
        report={"status":why if why in FAIL else "private-operation-refused"}
    except (OSError,ValueError,TypeError,AttributeError,KeyError,RuntimeError):
        report={"status":"private-operation-refused"}
    print(json.dumps(report,sort_keys=True))
    return 0 if report["status"]==PASS else 1

if __name__=="__main__":
    raise SystemExit(main())
