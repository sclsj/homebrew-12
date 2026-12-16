#!/usr/bin/env python3
"""Launch only the unchanged libedit witness in its signed exact hosted Apple app."""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import types

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
REF="refs/heads/dot/monterey-libedit-runtime-witness"
GITHUB_KEYS=("GITHUB_ACTIONS","RUNNER_ENVIRONMENT","GITHUB_REPOSITORY","GITHUB_REF","GITHUB_SHA","RUNNER_TEMP")
PROVIDER_SHA="465a8fdef922d3c395a9659fe59bf5b70acc577db16d4fbc5821120ad44a1296"
RECIPE_SHA="86c31bc314c14e717bbfd349f6910aad982533df8ab00d2b410194d55f0a3407"
SOURCE_SHA="432d5e7ea8b0116dd39f2eca7bc11d0eed77faa6b77ea526ace89907c23ea4a0"
HEX=re.compile(r"[a-f0-9]{64}")
TERMINAL=b"0000000\nfixed-xcode-python-app-main\nfixed-apple-provider-only\n"
READY="exact-runtime-stage-two-preflight"
READY_CHILD=b"sterile-old-witness-reached-negative-audit\n"
PINS={
    "scripts/probe-libedit-default-xcrun.py":"10d873f8f5938905242a06ddd73ab7ebe03e41a81bc162000d77e50156ad8049",
    "scripts/probe-libedit-pinned-app-provider.py":"a4b68681f431a57f1f032b3df20bbb6a2657e93faffda55a1df0a94b420598bd",
    "scripts/probe-libedit-main-exec.py":"9f90d6eb80804650635f48e258b2050bede5609f14584933051f7c3ccf5f27ba",
    "scripts/probe-libedit-direct-provider-witness.py":"cb7a18771ed9e7c055b13f6f9cc69bf536be07c1a5326aecafc8479fb1aecba3",
    "scripts/probe-libedit-direct-toolchain.py":"72ba8c8f03344d61a67634304db89e2ba65053248d01cdc42bd069a87d9e1d11",
    "scripts/hosted-libedit-runtime-witness.sh":"51698238e7712f2c41f2dedb2f152d3bbc23565cedd30662f191ddded8cdc045",
    "scripts/verify-libedit-runtime-witness.py":"dca40c29590fe29fdd5e4a86bac863f7c06d9185934ea1529d0eda2fea4ef90a",
    "scripts/libedit-loaded-image-witness.c":"b20b4404588e02a52ad1190a019cb098be426757c2c897969b0bced161f0f4a9",
    "scripts/audit-libedit-system-ncurses.py":"b132e7514350e1159718a5e731796ec413c8b9009fdc95ebbcc6f1ad065bcdef",
    "scripts/record-libedit-system-ncurses.py":"df6dae4d2f03e9b5100fcd5d8e04a21c3152336376322889abf32c08dfc6a1bd",
    "scripts/inspect-keg.py":"c0c633b51a8184979be1f074b406d3d18fcf79647061eeb4c4e024d4e3bae53b",
    "locks/libedit-system-ncurses-proof-review.json":"030318eb8bf18176fca5eebd083d7efa6cc9725e46bc098f70b00f419589c76b",
}
WITNESS="scripts/verify-libedit-runtime-witness.py"
FIXED_FAILURES={"not-genuine-runtime-ref","unchanged-input-not-exact","default-toolchain-not-exact",
                "exact-app-provider-refused","sterile-child-result-refused","old-witness-refused",
                "old-witness-report-refused","private-operation-refused"}

class Refused(Exception):
    pass

def need(ok,why):
    if not ok:
        raise Refused(why)

def stamp(st):
    return st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns

def locked(name):
    p=ROOT/name
    try:
        need(p.resolve(strict=True)==p,"unchanged-input-not-exact")
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
            a=os.fstat(f.fileno())
            need(stat.S_ISREG(a.st_mode) and 0<a.st_size<65536,"unchanged-input-not-exact")
            b=f.read(65536)
            need(stamp(a)==stamp(os.fstat(f.fileno()))==stamp(p.lstat()) and hashlib.sha256(b).hexdigest()==PINS[name],
                 "unchanged-input-not-exact")
        return p,b,stamp(a)
    except (OSError,RuntimeError,ValueError):
        raise Refused("unchanged-input-not-exact") from None

def verify_inputs():
    return {name:locked(name)[2] for name in PINS}

def module(name):
    p,raw,_=locked(name)
    m=types.ModuleType("pinned_"+p.stem.replace("-","_"))
    m.__file__=str(p)
    exec(compile(raw,str(p),"exec"),m.__dict__)
    return m

def real_host(env):
    need(env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         env.get("GITHUB_REPOSITORY")=="sclsj/homebrew-12" and env.get("GITHUB_REF")==REF and
         bool(re.fullmatch(r"[a-f0-9]{40}",env.get("GITHUB_SHA",""))) and
         platform.system()=="Darwin" and platform.machine()=="arm64" and platform.mac_ver()[0].startswith("15."),
         "not-genuine-runtime-ref")
    work=env.get("RUNNER_TEMP","")
    need(bool(work) and Path(work).is_absolute() and Path(work).is_dir(),"not-genuine-runtime-ref")

def forwarded(real,clean):
    need(set(clean)=={"PATH","LANG","LC_ALL","TERM","MACOSX_DEPLOYMENT_TARGET"},
         "default-toolchain-not-exact")
    # These are genuine current Action values, never constructed substitutes.
    return dict(clean)|{k:real[k] for k in GITHUB_KEYS}

def helpers():
    x=module("scripts/probe-libedit-default-xcrun.py")
    need(x.PROVIDER_RESULT_SHA==PROVIDER_SHA,"unchanged-input-not-exact")
    v=x.provider_helper()
    m,p,h=v.helpers()
    return x,v,m,p,h

def qualify(pack,compgen):
    x,v,m,p,h=pack
    try:
        p.clean_shell(h,compgen,os.environ)
        launcher,framework,data=p.exact_toolchain(h)
        need(framework==v.FRAMEWORK and launcher!=v.APP,"default-toolchain-not-exact")
        prev=v.pinned_app(m,h)
        h.require_apple_signature(v.APP,"default-toolchain-not-exact")
        raw=h.fail_call(["/usr/bin/otool","-arch","arm64","-l",str(v.APP)],
                        "default-toolchain-not-exact",capture=True)
        need(isinstance(raw,bytes) and 0<len(raw)<=1024**2,"default-toolchain-not-exact")
        uuid=m.disk_uuid(raw).hex()
        x.default_equivalence(h,data)
        need(v.pinned_app(m,h)==prev,"default-toolchain-not-exact")
    except (x.Refused,v.Refused,m.Refused,p.Refused,h.Refused):
        raise Refused("default-toolchain-not-exact") from None
    return launcher,uuid,prev,data

def invoke(h,launcher,mode,args,env,timeout):
    # The proof and witness both go through the measured Apple front launcher,
    # not /usr/bin/python3 and not an arbitrary framework executable.
    command=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in env.items()],str(launcher),
             "-I","-S","-B",str(Path(__file__).resolve()),mode,*args]
    try:
        r=subprocess.run(command,env=h.CLEAN,stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("sterile-child-result-refused") from None
    return r

def provider_child(pack,launcher,uuid):
    _,v,m,p,h=pack
    try:
        v.proof_child(m,p,h,launcher,uuid)
    except (v.Refused,m.Refused,p.Refused,h.Refused):
        raise Refused("exact-app-provider-refused") from None

def attest(pack,compgen):
    _,_,_,_,h=pack
    a=qualify(pack,compgen)
    r=invoke(h,a[0],"provider-child",[str(a[0]),a[1]],h.CLEAN,45)
    need(r.returncode==0 and r.stdout==TERMINAL,"exact-app-provider-refused")
    need(qualify(pack,compgen)==a,"default-toolchain-not-exact")
    return a

def witness_report(raw,expected):
    try:
        need(0<len(raw)<4000,"old-witness-report-refused")
        def unique(pairs):
            d={}
            for k,v in pairs:
                need(k not in d,"old-witness-report-refused")
                d[k]=v
            return d
        r=json.loads(raw,object_pairs_hook=unique)
        digest_keys={"original_archive_sha256","audited_poured_binary_sha256","poured_audit_sha256",
                     "original_brew_metadata_sha256","source_sha256","recipe_sha256"}
        negatives={"monterey_abi_verified","monterey_native_runtime_verified","release_or_cache_admitted"}
        need(type(r) is dict and set(r)=={"schema","status","formula","version"}|digest_keys|negatives,
             "old-witness-report-refused")
        need(type(r["schema"]) is int and r["schema"]==1 and
             r["status"]=="exact-same-process-el-init-and-system-ncurses-hosted-only" and
             r["formula"]=="libedit" and r["version"]=="20260512-3.1" and
             r["source_sha256"]==SOURCE_SHA and r["recipe_sha256"]==RECIPE_SHA and
             r["original_archive_sha256"]==expected and
             all(isinstance(r[k],str) and HEX.fullmatch(r[k]) for k in digest_keys) and
             all(r[k] is False for k in negatives),"old-witness-report-refused")
        return r
    except (OSError,ValueError,TypeError,KeyError,UnicodeError):
        raise Refused("old-witness-report-refused") from None

def original_args(a):
    need(bool(HEX.fullmatch(a.expected)),"old-witness-report-refused")
    return ["--poured-audit",a.poured,"--archive",a.archive,"--archive-sha256",a.expected,
            "--bottle-metadata",a.metadata,"--source-archive",a.source]

def ready_for_old(pack,options):
    real_host(os.environ)
    _,_,_,_,h=pack
    need(os.environ==forwarded(os.environ,h.CLEAN),"not-genuine-runtime-ref")
    launcher,uuid=Path(options.launcher),options.uuid
    # Preserve the original strict direct environment handshake on the same
    # interpreter that will run the old verifier; suppress only its transcript.
    proof=io.StringIO()
    with contextlib.redirect_stdout(proof):
        provider_child(pack,launcher,uuid)
    need(proof.getvalue().encode("ascii")==TERMINAL,"exact-app-provider-refused")
    return launcher,uuid

def witness_ready_child(pack,options):
    ready_for_old(pack,options)
    old=module(WITNESS)
    # This pre-build negative test uses a pinned small JSON review lock that
    # deliberately lacks `status`. KeyError("status") is after the old real
    # host/ref/environment gates but before receipt/load/compilation or build.
    trial=types.SimpleNamespace(archive_sha256="0"*64,
        poured_audit=ROOT/"locks/libedit-system-ncurses-proof-review.json")
    try:
        old.verify(trial)
    except KeyError as e:
        need(e.args==("status",),"old-witness-refused")
        print(READY_CHILD.decode("ascii"),end="")
        return
    raise Refused("old-witness-refused")

def witness_child(pack,options):
    _,v,m,p,h=pack
    launcher,uuid=ready_for_old(pack,options)
    before=verify_inputs()
    old=module(WITNESS)
    save=sys.argv
    capture=io.StringIO()
    try:
        sys.argv=[str(ROOT/WITNESS),*original_args(options)]
        with contextlib.redirect_stdout(capture):
            old.main()
    except (SystemExit,OSError,RuntimeError,ValueError):
        raise Refused("old-witness-refused") from None
    finally:
        sys.argv=save
    r=witness_report(capture.getvalue(),options.expected)
    try:
        m.observe(p,launcher,bytes.fromhex(uuid))
        v.pinned_app(m,h)
        need(not h.launch_blockers(os.environ.keys()),"exact-app-provider-refused")
    except (v.Refused,m.Refused,h.Refused):
        raise Refused("exact-app-provider-refused") from None
    need(verify_inputs()==before,"unchanged-input-not-exact")
    print(json.dumps(r,sort_keys=True))

def parent(pack,options):
    real_host(os.environ)
    before=verify_inputs()
    compgen=sys.stdin.buffer.read(65537)
    attest_result=attest(pack,compgen)
    h=pack[4]
    launcher,uuid=attest_result[:2]
    if options.mode=="preflight":
        r=invoke(h,launcher,"witness-ready-child",[str(launcher),uuid],forwarded(os.environ,h.CLEAN),45)
        need(r.returncode==0 and r.stdout==READY_CHILD,"old-witness-refused")
        need(verify_inputs()==before,"unchanged-input-not-exact")
        print(READY)
        return
    original_args(options)
    env=forwarded(os.environ,h.CLEAN)
    r=invoke(h,launcher,"witness-child",[str(launcher),uuid,options.poured,options.archive,options.expected,
             options.metadata,options.source],env,150)
    need(r.returncode==0,"old-witness-refused")
    result=witness_report(r.stdout,options.expected)
    need(attest(pack,compgen)==attest_result,"default-toolchain-not-exact")
    need(verify_inputs()==before,"unchanged-input-not-exact")
    print(json.dumps(result,sort_keys=True))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="mode",required=True)
    sub.add_parser("preflight")
    for name in ("provider-child","witness-ready-child"):
        q=sub.add_parser(name)
        q.add_argument("launcher");q.add_argument("uuid")
    for name in ("witness","witness-child"):
        q=sub.add_parser(name)
        if name=="witness-child":
            q.add_argument("launcher");q.add_argument("uuid")
        for field in ("poured","archive","expected","metadata","source"):
            q.add_argument(field)
    o=p.parse_args()
    try:
        pack=helpers()
        if o.mode=="provider-child":
            provider_child(pack,Path(o.launcher),o.uuid)
        elif o.mode=="witness-ready-child":
            witness_ready_child(pack,o)
        elif o.mode=="witness-child":
            witness_child(pack,o)
        else:
            parent(pack,o)
        return 0
    except Refused as e:
        why=str(e)
    except (OSError,ValueError,KeyError,RuntimeError,AttributeError,TypeError,UnicodeError):
        why="private-operation-refused"
    print(why if why in FIXED_FAILURES else "private-operation-refused",file=sys.stderr)
    return 1

if __name__=="__main__":
    raise SystemExit(main())
