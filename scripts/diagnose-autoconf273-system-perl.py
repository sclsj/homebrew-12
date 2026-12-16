#!/usr/bin/env python3
"""Report only which unchanged system-Perl predicate refused."""
import hashlib
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import types

PATH=Path(__file__).resolve()
BASENAME=r"perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?"
SOURCE_SHA="f202284763039e20a5ba7a11d3ecca39900a347bc317a0793981b910b4f16479"
FAIL=("host-or-work-refused","verifier-source-not-exact","entry-raw-path","entry-lstat",
      "entry-resolved-path","entry-root-owner","entry-readonly-volume","entry-writable",
      "entry-file-read","entry-file-permissions","entry-apple-signature","entry-arm-architecture",
      "arm-perl-command","arm-perl-output-shape","effective-raw-path","effective-lstat",
      "effective-resolved-path","effective-root-owner","effective-readonly-volume","effective-writable",
      "effective-file-read","effective-file-permissions","effective-apple-signature","effective-arm-architecture",
      "entry-repeat-refused","entry-identity-drift","original-perl-cross-check-refused","unclassified-refusal")
PASS="exact-perl-predicates-observed"

class Refused(Exception):
    pass

def need(ok,label):
    if not ok:
        raise Refused(label)

def pinned():
    p=PATH.with_name("qualify-autoconf273-prerequisites.py")
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<a.st_size<32768,"verifier-source-not-exact")
        raw=f.read(32768)
        b=os.fstat(f.fileno())
    mark=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
    need(mark(a)==mark(b)==mark(p.lstat()) and hashlib.sha256(raw).hexdigest()==SOURCE_SHA,"verifier-source-not-exact")
    m=types.ModuleType("immutable_autoconf_perl_predicates")
    m.__file__=str(p)
    exec(compile(raw,str(p),"exec"),m.__dict__)
    return m

def path_sample(m,raw,group):
    def ck(ok,part):
        need(ok,group+"-"+part)
    ck(isinstance(raw,str) and re.fullmatch("/usr/bin/"+BASENAME,raw),"raw-path")
    p=Path(raw)
    try: st=p.lstat()
    except OSError: raise Refused(group+"-lstat") from None
    try: q=p.resolve(strict=True)
    except (OSError,RuntimeError,ValueError): raise Refused(group+"-resolved-path") from None
    ck(q.parent==Path("/usr/bin") and re.fullmatch(BASENAME,q.name),"resolved-path")
    ck(st.st_uid==0,"root-owner")
    try: ck((os.statvfs(q).f_flag&os.ST_RDONLY)!=0,"readonly-volume")
    except (OSError,AttributeError): raise Refused(group+"-readonly-volume") from None
    ck(not os.access(q,os.W_OK),"writable")
    try: b,s=m.file(q,cap=32*1024*1024,one_link=False)
    except (OSError,ValueError): raise Refused(group+"-file-read") from None
    ck(s.st_uid==0 and s.st_mode&0o7111==0o111 and s.st_mode&0o022==0,"file-permissions")
    for tool,args,part in [
        ("/usr/bin/codesign",["--verify","--strict","-R","=anchor apple",str(q)],"apple-signature"),
        ("/usr/bin/lipo",["-verify_arch","arm64",str(q)],"arm-architecture")]:
        try: m.run(tool,args)
        except (OSError,ValueError,subprocess.SubprocessError): raise Refused(group+"-"+part) from None
    return {"sha256":m.sha(b),"stat":m.stamp(s)}

def observe(m):
    start=path_sample(m,"/usr/bin/perl","entry")
    try:
        out=m.run("/usr/bin/arch",["-arm64","/usr/bin/perl","-e",
                 r'''die if $] < 5.006; print "$^X\n", sprintf("%vd", $^V), "\n";'''])
    except (OSError,ValueError,subprocess.SubprocessError): raise Refused("arm-perl-command") from None
    hit=re.fullmatch(rb"(/usr/bin/perl(?:5\.[0-9]{1,2}(?:\.[0-9]{1,2})?)?)\n(5\.[0-9]{1,2}\.[0-9]{1,2})\n",out)
    need(hit is not None,"arm-perl-output-shape")
    effective=path_sample(m,hit[1].decode("ascii"),"effective")
    try: second=path_sample(m,"/usr/bin/perl","entry")
    except Refused: raise Refused("entry-repeat-refused") from None
    need(second==start,"entry-identity-drift")
    try:
        need(m.perl()=={"system":start,"effective":effective,"version":hit[2].decode("ascii")},
             "original-perl-cross-check-refused")
    except (OSError,ValueError,subprocess.SubprocessError):
        raise Refused("original-perl-cross-check-refused") from None

def host(work,prefix,cache):
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         platform.system()=="Darwin" and platform.machine()=="arm64" and os.getuid()!=0,"host-or-work-refused")
    try:
        temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        need(work==work.resolve(strict=True) and work.is_relative_to(temp) and work!=temp and
             work.lstat().st_uid==os.getuid() and stat.S_IMODE(work.lstat().st_mode)==0o700 and
             prefix==work/"brew" and cache==work/"m4-cache" and prefix==prefix.resolve(strict=True) and
             cache==cache.resolve(strict=True),"host-or-work-refused")
    except (OSError,ValueError,RuntimeError,KeyError):
        raise Refused("host-or-work-refused") from None

def main():
    try:
        work,prefix,cache=map(Path,sys.argv[1:])
        host(work,prefix,cache)
        observe(pinned())
        print(PASS)
        return 0
    except Refused as e:
        label=str(e)
    except Exception:
        label="unclassified-refusal"
    print(label if label in FAIL else "unclassified-refusal")
    return 2

if __name__=="__main__":
    raise SystemExit(main())
