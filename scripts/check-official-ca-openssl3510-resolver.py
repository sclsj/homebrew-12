#!/usr/bin/env python3
"""Same-run resolver-only evidence for one original Brew OpenSSL recipe."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import stat
import struct
import subprocess
import tempfile
import time

RECIPE="93fbd6f6ff672ac6f0bcbdf8877273f7964a854cd24512002ddb5c4d87745bc6"
SOURCE="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
SOURCE_URL="https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz"
REL=Path("Library/Taps/homebrew/homebrew-core/Formula/o/openssl@3.rb")
PERL=re.compile(r"/usr/bin/perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?")
MODULES=("Test/More.pm","Test/Harness.pm","POSIX.pm","Config.pm")
ARM64=0x0100000c
X86_64=0x01000007
ROLES={"entry","effective"}


class Refused(Exception):
    def __init__(self,code):
        self.code=code


def need(x,code):
    if not x:
        raise Refused(code)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def mark(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def read(path,cap,code,links=False):
    try:
        with os.fdopen(os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW),"rb") as f:
            a=os.fstat(f.fileno())
            need(stat.S_ISREG(a.st_mode) and 0<a.st_size<=cap and (links or a.st_nlink==1),code)
            data=f.read(cap+1)
            need(len(data)==a.st_size and mark(os.fstat(f.fileno()))==mark(a),code)
            return data,a
    except OSError:
        raise Refused(code) from None


def json_obj(data):
    def unique(fields):
        obj={}
        for k,v in fields:
            need(k not in obj,"unexpected-resolved-closure")
            obj[k]=v
        return obj
    d=json.loads(data,object_pairs_hook=unique)
    need(isinstance(d,dict),"unexpected-resolved-closure")
    return d


def required_closure(data):
    code="unexpected-resolved-closure"
    try:
        f=json_obj(data)["formulae"]
        need(isinstance(f,list) and len(f)==1,code)
        f=f[0]
        stable=f["urls"]["stable"]
        need(f["name"]=="openssl@3" and f["full_name"] in ("openssl@3","homebrew/core/openssl@3") and
             f["tap"]=="homebrew/core" and f["versions"]["stable"]=="3.5.10" and f["revision"]==0 and
             f["keg_only"] is True and f["dependencies"]==["ca-certificates"] and
             f["no_linkage_dependencies"]==["ca-certificates"] and stable["url"]==SOURCE_URL and
             stable["checksum"]==SOURCE,code)
        for field in ("build_dependencies","test_dependencies","optional_dependencies",
                      "recommended_dependencies","uses_from_macos","requirements","patches"):
            need(f[field]==[],code)
    except (KeyError,TypeError,ValueError):
        raise Refused(code) from None


def native_slices(data,code):
    # Only validates native executable slice identity, not full Mach-O/signature.
    # Apple signs platform arm64e executables; separate signed execution is required.
    def thin(off,size):
        need(size>=32 and off+size<=len(data) and data[off:off+4]==b"\xcf\xfa\xed\xfe",code)
        cpu,sub,kind,ncmd,cmdsz=struct.unpack_from("<5I",data,off+4)
        need(cpu in (ARM64,X86_64) and kind==2 and 0<ncmd<=4096 and 0<cmdsz<=size-32,code)
        if cpu==ARM64:
            need(sub&0x00ffffff in (0,1,2),code)
        return cpu,sub
    if data.startswith(b"\xcf\xfa\xed\xfe"):
        got={thin(0,len(data))}
    else:
        need(len(data)>=8 and data[:4] in (b"\xca\xfe\xba\xbe",b"\xca\xfe\xba\xbf"),code)
        n=struct.unpack_from(">I",data,4)[0]
        fat64=data[3]==0xbf
        width=32 if fat64 else 20
        end=8+width*n
        need(1<=n<=8 and end<=len(data),code)
        ranges=[]
        got=set()
        for i in range(n):
            pos=8+i*width
            if fat64:
                cpu,sub,off,size,align,reserved=struct.unpack_from(">IIQQII",data,pos)
                need(reserved==0,code)
            else:
                cpu,sub,off,size,align=struct.unpack_from(">IIIII",data,pos)
            need(end<=off and size>=32 and off+size<=len(data) and 0<=align<=30 and
                 off%(1<<align)==0 and all(off+size<=left or off>=right for left,right in ranges),code)
            need((cpu,sub) not in got and thin(off,size)==(cpu,sub),code)
            got.add((cpu,sub))
            ranges.append((off,off+size))
    need(any(cpu==ARM64 for cpu,_ in got),code)
    return frozenset(got)


def protected_file(p,code,cap):
    need(p==p.resolve(strict=True),code)
    data,s=read(p,cap,code,links=True)
    need(s.st_uid==0 and s.st_mode&0o022==0 and not os.access(p,os.W_OK) and
         bool(os.statvfs(p).f_flag&os.ST_RDONLY),code)
    return data,s


def check_perl_bin(raw,role):
    need(role in ROLES,"unclassified-refusal")
    path_code="perl-"+role+"-immutable-path"
    need(PERL.fullmatch(raw) is not None,path_code)
    try:
        path=Path(raw)
        need(path.lstat().st_uid==0,path_code)
        p=path.resolve(strict=True)
        need(PERL.fullmatch(str(p)) is not None,path_code)
        data,s=protected_file(p,path_code,32*1024*1024)
    except OSError:
        raise Refused(path_code) from None
    need(s.st_mode&0o7111==0o111,path_code)
    sign="perl-"+role+"-apple-signature"
    try:
        r=subprocess.run(["/usr/bin/codesign","--verify","--strict","-R","=anchor apple",str(p)],
                         stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=12,check=False)
        need(r.returncode==0,sign)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(sign) from None
    native_slices(data,"perl-"+role+"-native-architecture")
    b,after=protected_file(p,path_code,32*1024*1024)
    need(mark(s)==mark(after) and sha(data)==sha(b),path_code)
    return {"stat":mark(s),"sha256":sha(data),"path":str(p)}


def perl_observation(raw):
    code="perl-native-process-output"
    try:
        rows=raw.decode("ascii").splitlines()
    except UnicodeDecodeError:
        raise Refused(code) from None
    need(len(rows)==8 and rows[-1]=="RESOLVER-READY" and rows[0]=="arm64" and
         re.fullmatch(r"5\.[0-9]{1,2}\.[0-9]{1,2}",rows[1]) is not None and
         re.fullmatch(r"[0-9]\.[0-9]{1,7}",rows[2]) is not None,code)
    need(tuple(map(int,rows[1].split(".")))>=(5,10,0),"perl-below-required-version")
    whole,fraction=rows[2].split(".")
    need(int(whole)>0 or fraction.ljust(7,"0")>="9600000","perl-test-more-version")
    return rows[3:-1]


def protected_module(raw,name):
    code="perl-required-module-provider"
    need(re.fullmatch(r"/[A-Za-z0-9_./+-]{1,350}",raw) is not None,code)
    p=Path(raw)
    need(".." not in p.parts and p.as_posix().endswith("/"+name),code)
    try:
        need(p.lstat().st_uid==0,code)
        actual=p.resolve(strict=True)
        base=(Path("/System/Library/Perl"),Path("/usr/lib/perl5"))
        need(any(actual.is_relative_to(b) for b in base) and actual.as_posix().endswith("/"+name),code)
        data,s=protected_file(actual,code,4*1024*1024)
    except OSError:
        raise Refused(code) from None
    return (str(actual),mark(s),sha(data))


def proc_executable(pid):
    code="perl-effective-process-path"
    try:
        f=ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidpath
        f.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32]
        f.restype=ctypes.c_int
        b=ctypes.create_string_buffer(4096)
        n=f(pid,b,len(b))
        need(0<n<len(b) and bool(b.value),code)
        return b.value.decode("ascii")
    except (OSError,AttributeError,UnicodeDecodeError):
        raise Refused(code) from None


PERL_CODE=r'''
use strict;
use warnings;
use POSIX ();
use Config ();
use Test::More ();
use Test::Harness ();
$|=1;
my @u=POSIX::uname();
print join("\n", $u[4], sprintf("%vd",$^V), $Test::More::VERSION,
          @INC{'Test/More.pm','Test/Harness.pm','POSIX.pm','Config.pm'},
          "RESOLVER-READY"), "\n";
exit((scalar(<STDIN>) // '') eq "ok\n" ? 0 : 1);
'''  # %INC hash uses Perl's @INC{...} slice spelling


def observe_perl(work):
    before=check_perl_bin("/usr/bin/perl","entry")
    # Hold the real Perl process until Darwin identifies its executable by PID.
    code="perl-native-process-run"
    raw=b""
    try:
        with tempfile.TemporaryFile(dir=work) as err, subprocess.Popen(
                ["/usr/bin/arch","-arm64","/usr/bin/perl","-e",PERL_CODE],
                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err) as child:
            try:
                deadline=time.monotonic()+12
                while not raw.endswith(b"RESOLVER-READY\n"):
                    left=deadline-time.monotonic()
                    need(left>0 and select.select([child.stdout],[],[],left)[0],code)
                    b=os.read(child.stdout.fileno(),4096)
                    need(bool(b) and len(raw)+len(b)<=4096,code)
                    raw+=b
                modules=perl_observation(raw)
                real=proc_executable(child.pid)
                provider=check_perl_bin(real,"effective")
                module_witness=tuple(protected_module(path,name) for path,name in zip(modules,MODULES))
                child.stdin.write(b"ok\n")
                child.stdin.flush()
                need(child.wait(timeout=12)==0,code)
                need(not child.stdout.read(1),code)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=12)
    except (OSError,subprocess.TimeoutExpired):
        raise Refused(code) from None
    need(check_perl_bin("/usr/bin/perl","entry")==before and
         check_perl_bin(real,"effective")==provider,"perl-identity-drift")
    return {"entry":before,"effective":provider,"modules":module_witness,"child":raw.decode("ascii")}


SAFE={
    "host-or-private-path","recipe-identity","unknown-cellar-layout","unexpected-resolved-closure",
    "perl-below-required-version","perl-test-more-version","perl-required-module-provider",
    "perl-effective-process-path","perl-native-process-run","perl-native-process-output",
    "perl-identity-drift","unclassified-refusal",
}
SAFE|={"perl-"+r+"-"+s for r in ROLES for s in ("immutable-path","apple-signature","native-architecture")}


def preflight(work):
    need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted" and
         os.getuid()!=0 and platform.system()=="Darwin" and platform.machine()=="arm64","host-or-private-path")
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    need(work==work.resolve(strict=True) and work.is_relative_to(temp) and work!=temp and
         work.lstat().st_uid==os.getuid() and stat.S_IMODE(work.lstat().st_mode)==0o700,"host-or-private-path")
    p=work/"brew"
    need(p==p.resolve(strict=True) and p.is_dir(),"host-or-private-path")
    recipe=p/REL
    need(recipe==recipe.resolve(strict=True) and sha(read(recipe,128*1024,"recipe-identity")[0])==RECIPE,"recipe-identity")
    cellar=p/"Cellar"
    need(cellar==cellar.resolve(strict=True) and {child.name for child in cellar.iterdir()}=={"ca-certificates"},
         "unknown-cellar-layout")
    for n in ("opt/openssl@3","etc/openssl@3","Cellar/openssl@3"):
        q=p/n
        need(not q.exists() and not q.is_symlink(),"unknown-cellar-layout")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=("before-resolve","after-resolve"))
    p.add_argument("work",type=Path)
    a=p.parse_args()
    try:
        work=a.work
        preflight(work)
        if a.phase=="after-resolve":
            required_closure(read(work/"openssl-resolved.json",512*1024,"unexpected-resolved-closure")[0])
        state=observe_perl(work)
        private=work/"private-perl-proof.json"
        if a.phase=="before-resolve":
            with private.open("x") as out:
                json.dump(state,out,sort_keys=True)
        else:
            need(json.dumps(state,sort_keys=True).encode()==read(private,65536,"perl-identity-drift")[0],"perl-identity-drift")
    except Refused as e:
        print(e.code if e.code in SAFE else "unclassified-refusal")
        return 2
    except Exception:
        print("unclassified-refusal")
        return 2
    print("verified-resolver-predicates")
    return 0


if __name__=="__main__":
    raise SystemExit(main())
