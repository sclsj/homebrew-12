#!/usr/bin/env python3
"""No-build-only diagnosis of the exact genuine-ref Stage 2 preflight."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import types

PATH=Path(__file__).resolve()
LAUNCHER_SOURCE_SHA="3522f35f25bccf37479ff8999c5b5513548b13a18a77d12fe85ed162617a90ed"
OK="genuine-runtime-preflight-diagnostic-proven"
FAIL=(
 "adapter-source-digest-not-exact","genuine-runtime-host-or-ref-refused","genuine-runtime-ref-not-exact",
 "input-digest-or-stability-refused",
 "stage-helpers-not-exact","outer-shell-environment-refused","fixed-toolchain-digest-refused",
 "app-static-file-refused","app-fixed-digest-refused","app-apple-signature-refused","app-disk-uuid-refused",
 "default-sdk-path-refused","default-sdk-version-refused","default-clang-path-refused",
 "default-toolchain-dispatch-or-digest-refused","app-sample-changed",
 "provider-child-invocation-refused","provider-child-terminal-refused","provider-child-proof-refused",
 "provider-stage-sample-changed","ready-child-invocation-refused","ready-child-terminal-refused",
 "ready-child-host-or-ref-refused","ready-child-runtime-ref-not-exact",
 "ready-child-required-env-missing","ready-child-env-value-drift",
 "ready-child-dyld-key-present","ready-child-sdkroot-present","ready-child-developer-dir-present",
 "ready-child-python-flag-present","ready-child-pyvenv-launcher-key","ready-child-other-extra-env",
 "ready-child-provider-proof-refused","old-verifier-host-check-refused","old-verifier-env-check-refused",
 "old-verifier-negative-audit-different","private-operation-refused",
)
NUM={k:30+i for i,k in enumerate(FAIL)}

class Refused(Exception):
    pass

def need(ok,why):
    if not ok:
        raise Refused(why)

def read_adapter():
    p=PATH.with_name("launch-libedit-exact-runtime-stage2.py")
    try:
        need(p.resolve(strict=True)==p,"adapter-source-digest-not-exact")
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            a=os.fstat(f.fileno())
            need(stat.S_ISREG(a.st_mode) and 0<a.st_size<25000,"adapter-source-digest-not-exact")
            raw=f.read(25000)
            b=os.fstat(f.fileno())
        def mark(x):
            return (x.st_dev,x.st_ino,x.st_size,x.st_mode,x.st_mtime_ns,x.st_ctime_ns)
        need(mark(a)==mark(b)==mark(p.lstat()) and hashlib.sha256(raw).hexdigest()==LAUNCHER_SOURCE_SHA,
             "adapter-source-digest-not-exact")
    except (OSError,RuntimeError,ValueError):
        raise Refused("adapter-source-digest-not-exact") from None
    mod=types.ModuleType("fixed_stage_two_original")
    mod.__file__=str(p)
    exec(compile(raw,str(p),"exec"),mod.__dict__)
    return mod

def measured(a,pack,keys):
    x,v,m,p,h=pack
    try:
        p.clean_shell(h,keys,os.environ)
    except p.Refused:
        raise Refused("outer-shell-environment-refused") from None
    try:
        launcher,framework,data=p.exact_toolchain(h)
    except (p.Refused,h.Refused):
        raise Refused("fixed-toolchain-digest-refused") from None
    need(framework==v.FRAMEWORK and launcher!=v.APP,"fixed-toolchain-digest-refused")
    try:
        s=v.pinned_app(m,h)
    except v.Refused as e:
        raise Refused("app-fixed-digest-refused" if str(e)=="app-hash-not-exact" else
                      "app-static-file-refused") from None
    try:
        h.require_apple_signature(v.APP,"app-apple-signature-refused")
    except h.Refused:
        raise Refused("app-apple-signature-refused") from None
    try:
        raw=h.fail_call(["/usr/bin/otool","-arch","arm64","-l",str(v.APP)],
                        "app-disk-uuid-refused",capture=True)
        need(isinstance(raw,bytes) and 0<len(raw)<=1024**2,"app-disk-uuid-refused")
        uuid=m.disk_uuid(raw).hex()
    except (m.Refused,h.Refused):
        raise Refused("app-disk-uuid-refused") from None
    files,_,sdk,_,_=data
    for opts,reason in ((["--show-sdk-path"],"default-sdk-path-refused"),
                        (["--show-sdk-version"],"default-sdk-version-refused"),
                        (["--find","clang"],"default-clang-path-refused")):
        try:
            ans=x.query(h,x.BASE+opts)
            if opts[0]=="--show-sdk-version":
                need(x.only_line(ans,reason)=="15.5",reason)
            else:
                x.exact_path(ans,sdk.parent if opts[0]=="--show-sdk-path" else files["clang_sha256"],reason)
        except (x.Refused,h.Refused):
            raise Refused(reason) from None
    try:
        x.default_equivalence(h,data)
    except (x.Refused,h.Refused):
        raise Refused("default-toolchain-dispatch-or-digest-refused") from None
    try:
        need(v.pinned_app(m,h)==s,"app-sample-changed")
    except v.Refused:
        raise Refused("app-sample-changed") from None
    return launcher,uuid,s,data

def env_delta(observed,expected):
    extra=set(observed)-set(expected)
    if any(k.startswith("DYLD_") for k in extra):
        return "ready-child-dyld-key-present"
    for name,why in (("SDKROOT","ready-child-sdkroot-present"),("DEVELOPER_DIR","ready-child-developer-dir-present"),
                     ("__PYVENV_LAUNCHER__","ready-child-pyvenv-launcher-key")):
        if name in extra:
            return why
    if any(k.startswith("PYTHON") for k in extra):
        return "ready-child-python-flag-present"
    if set(expected)-set(observed):
        return "ready-child-required-env-missing"
    if any(observed[k]!=v for k,v in expected.items()):
        return "ready-child-env-value-drift"
    return "ready-child-other-extra-env" if extra else None

def ready(a,pack,launcher,uuid):
    h=pack[4]
    need(os.environ.get("GITHUB_REF")==a.REF,"ready-child-runtime-ref-not-exact")
    try:
        a.real_host(os.environ)
    except a.Refused:
        raise Refused("ready-child-host-or-ref-refused") from None
    why=env_delta(os.environ,a.forwarded(os.environ,h.CLEAN))
    if why:
        raise Refused(why)
    opt=types.SimpleNamespace(launcher=str(launcher),uuid=uuid)
    try:
        a.ready_for_old(pack,opt)
    except a.Refused:
        raise Refused("ready-child-provider-proof-refused") from None
    old=a.module(a.WITNESS)
    trial=types.SimpleNamespace(archive_sha256="0"*64,
            poured_audit=a.ROOT/"locks/libedit-system-ncurses-proof-review.json")
    try:
        old.verify(trial)
    except old.Refused as e:
        why=str(e)
        if why=="not-exact-github-hosted-arm64-witness-ref":
            raise Refused("old-verifier-host-check-refused") from None
        if why=="orchestrator-environment-override":
            raise Refused("old-verifier-env-check-refused") from None
        raise Refused("old-verifier-negative-audit-different") from None
    except KeyError as e:
        if e.args==("status",):
            print(a.READY_CHILD.decode("ascii"),end="")
            return
        raise Refused("old-verifier-negative-audit-different") from None
    except (OSError,ValueError,RuntimeError):
        raise Refused("old-verifier-negative-audit-different") from None
    raise Refused("old-verifier-negative-audit-different")

def invoke(h,launcher,uuid,mode,env,terminal):
    command=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in env.items()],str(launcher),
             "-I","-S","-B",str(PATH),mode,str(launcher),uuid]
    tag="provider" if mode=="provider-child" else "ready"
    try:
        r=subprocess.run(command,env=h.CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL,timeout=45)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused(tag+"-child-invocation-refused") from None
    if r.returncode:
        ix=r.returncode-30
        raise Refused(FAIL[ix] if 0<=ix<len(FAIL) else tag+"-child-invocation-refused")
    need(r.stdout==terminal,tag+"-child-terminal-refused")

def parent(a,pack):
    need(os.environ.get("GITHUB_REF")==a.REF,"genuine-runtime-ref-not-exact")
    try:
        a.real_host(os.environ)
    except a.Refused:
        raise Refused("genuine-runtime-host-or-ref-refused") from None
    try:
        before=a.verify_inputs()
    except a.Refused:
        raise Refused("input-digest-or-stability-refused") from None
    keys=sys.stdin.buffer.read(65537)
    h=pack[4]
    first=measured(a,pack,keys)
    invoke(h,first[0],first[1],"provider-child",h.CLEAN,a.TERMINAL)
    need(measured(a,pack,keys)==first,"provider-stage-sample-changed")
    invoke(h,first[0],first[1],"ready-child",a.forwarded(os.environ,h.CLEAN),a.READY_CHILD)
    try:
        need(a.verify_inputs()==before,"input-digest-or-stability-refused")
    except a.Refused:
        raise Refused("input-digest-or-stability-refused") from None

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    branch=ap.add_subparsers(dest="mode")
    for mode in ("provider-child","ready-child"):
        q=branch.add_parser(mode)
        q.add_argument("launcher");q.add_argument("uuid")
    o=ap.parse_args()
    try:
        a=read_adapter()
        try:
            pack=a.helpers()
        except a.Refused:
            raise Refused("stage-helpers-not-exact") from None
        if o.mode=="provider-child":
            try:
                a.provider_child(pack,Path(o.launcher),o.uuid)
            except a.Refused:
                raise Refused("provider-child-proof-refused") from None
        elif o.mode=="ready-child":
            ready(a,pack,Path(o.launcher),o.uuid)
        else:
            parent(a,pack)
            print(json.dumps({"status":OK}))
        return 0
    except Refused as e:
        reason=str(e)
    except (OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError,subprocess.SubprocessError):
        reason="private-operation-refused"
    if reason not in NUM:
        reason="private-operation-refused"
    if o.mode:
        return NUM[reason]
    print(json.dumps({"status":reason}))
    return 1

if __name__=="__main__":
    raise SystemExit(main())
