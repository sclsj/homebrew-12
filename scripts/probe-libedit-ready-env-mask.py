#!/usr/bin/env python3
"""Only fixed environment mask observations in the exact sterile ready-child shape."""
import os
ENTRY_KEYS=frozenset(os.environ)
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys
import types

PATH=Path(__file__).resolve()
BASE_SHA="442626ed5878d37d413ed3ab0b21520a6d38cdef018fb3b9cc6f62b5815a037d"
# Stable positional labels only: CF encoding, CPython launcher, locale, shell marker.
KNOWN=("__CF_USER_TEXT_ENCODING","__PYVENV_LAUNCHER__","LC_CTYPE","_")
LIMIT=32
ZERO="0000"
OUTCOMES={"mask-only-exact","mask-only-known-extra","mask-only-unclassified"}
FAIL={"mask-proof-refused","mask-protected-override","mask-env-drift","mask-count-overflow"}

class Refused(Exception):
    pass

def need(ok,why="mask-proof-refused"):
    if not ok:
        raise Refused(why)

def reviewed():
    p=PATH.with_name("probe-libedit-stage-two-preflight-diagnostic.py")
    need(p.resolve(strict=True)==p)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<a.st_size<25000)
        data=f.read(25000)
        b=os.fstat(f.fileno())
    mark=lambda t:(t.st_dev,t.st_ino,t.st_size,t.st_mode,t.st_mtime_ns,t.st_ctime_ns)
    need(mark(a)==mark(b)==mark(p.lstat()) and hashlib.sha256(data).hexdigest()==BASE_SHA)
    d=types.ModuleType("fixed_earlier_genuine_preflight_diagnostic")
    d.__file__=str(p)
    exec(compile(data,str(p),"exec"),d.__dict__)
    return d

def classify(names,expected):
    extras=set(names)-set(expected)
    need(len(extras)<=LIMIT,"mask-count-overflow")
    need(not any(k.startswith(("DYLD_","PYTHON")) or k in {"SDKROOT","DEVELOPER_DIR"} for k in extras),
         "mask-protected-override")
    mask="".join("1" if k in extras else "0" for k in KNOWN)
    return mask,len(extras)-mask.count("1")

def summarize(entry,guard,expected):
    need(set(expected)<=set(guard) and all(guard[k]==v for k,v in expected.items()),"mask-env-drift")
    e,en=classify(entry,expected)
    g,gn=classify(guard,expected)
    status=("mask-only-unclassified" if en or gn else
            "mask-only-known-extra" if e!=ZERO or g!=ZERO else "mask-only-exact")
    return {"status":status,"entry_mask":e,"entry_unknown":en,"guard_mask":g,"guard_unknown":gn}

def check_shape(r):
    need(type(r) is dict and set(r)=={"status","entry_mask","entry_unknown","guard_mask","guard_unknown"})
    for key in ("entry","guard"):
        mask=r[key+"_mask"]
        count=r[key+"_unknown"]
        need(type(mask) is str and len(mask)==4 and set(mask)<={"0","1"} and
             type(count) is int and 0<=count<=LIMIT and count+mask.count("1")<=LIMIT)
    expected=("mask-only-unclassified" if r["entry_unknown"] or r["guard_unknown"] else
              "mask-only-known-extra" if r["entry_mask"]!=ZERO or r["guard_mask"]!=ZERO else "mask-only-exact")
    need(r["status"]==expected)
    return r

def child(a,pack,launcher,uuid):
    _,v,m,p,h=pack
    a.real_host(os.environ)
    expected=a.forwarded(os.environ,h.CLEAN)
    result=summarize(ENTRY_KEYS,os.environ,expected)
    # Identity proof only. The sampled extras were captured before ctypes.
    # No named dlopen, no original source witness and no relaxation of its equality.
    first=v.pinned_app(m,h)
    with contextlib.redirect_stdout(io.StringIO()) as buf:
        h.child(launcher)
    need(buf.getvalue()=="0000000\n")
    m.observe(p,launcher,bytes.fromhex(uuid))
    need(v.pinned_app(m,h)==first)
    return result

def parent(d,a,pack):
    a.real_host(os.environ)
    pins=a.verify_inputs()
    keys=sys.stdin.buffer.read(65537)
    first=d.measured(a,pack,keys)
    h=pack[4]
    env=a.forwarded(os.environ,h.CLEAN)
    actual=[h.SYSTEM_ENV,"-i",*[f"{k}={v}" for k,v in env.items()],str(first[0]),
            "-I","-S","-B",str(PATH),"--child",str(first[0]),first[1]]
    # Same ready-child environment as the activated proof; no shell wrapper,
    # alternate interpreter, Xcode switch, or edits to expected variables.
    r=subprocess.run(actual,env=h.CLEAN,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL,timeout=45)
    need(0<len(r.stdout)<360)
    obs=json.loads(r.stdout)
    if r.returncode:
        if r.returncode==1 and type(obs) is dict and set(obs)=={"status"} and obs["status"] in FAIL:
            raise Refused(obs["status"])
        raise Refused("mask-proof-refused")
    r=check_shape(obs)
    need(a.verify_inputs()==pins and d.measured(a,pack,keys)==first)
    return r

def main():
    args=sys.argv[1:]
    try:
        d=reviewed()
        a=d.read_adapter()
        pack=a.helpers()
        if len(args)==3 and args[0]=="--child":
            r=child(a,pack,Path(args[1]),args[2])
        else:
            need(not args)
            r=parent(d,a,pack)
    except Refused as e:
        why=str(e)
        r={"status":why if why in FAIL else "mask-proof-refused"}
    except Exception:
        r={"status":"mask-proof-refused"}
    print(json.dumps(r,sort_keys=True))
    return 0 if r["status"] in OUTCOMES else 1

if __name__=="__main__":
    raise SystemExit(main())
