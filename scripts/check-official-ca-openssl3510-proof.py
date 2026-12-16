#!/usr/bin/env python3
"""Exact declared source/closure and default trust-path witnesses for one hosted lane."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
import runpy
import tarfile

VERSION="3.5.10"
CORE="a3533922a798949706845bbaf0a03f642ef1f7da"
BREW_VERSION="7.0.19"
SOURCE_URL="https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz"
SOURCE_SHA="809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
SOURCE_SIZE=53337293
RECIPE="93fbd6f6ff672ac6f0bcbdf8877273f7964a854cd24512002ddb5c4d87745bc6"
FORMULA=Path("Library/Taps/homebrew/homebrew-core/Formula/o/openssl@3.rb")
KEG=Path("Cellar/openssl@3")/VERSION
CA_VERSION="2026-12-03"
CA=Path("etc/ca-certificates/cert.pem")
CA_PUBLIC=Path("Cellar/ca-certificates")/CA_VERSION/"share/ca-certificates/cacert.pem"
CA_PUBLIC_SHA="6a0af4e5c9aeccc396500856e5cd1dcfa23f098c6cf8c76985b9d61ece61c337"
PUBLIC_ROOT="cb3ccbb76031e5e0138f8dd39a23f9de47ffc35e43c1144cea27d46a5ab1cb5f"
OPENSSL_ETC=Path("etc/openssl@3")
PINS={
    "LICENSE.txt": "7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a",
    "Configure": "3d3ed5a3e4c69a917cee593643c4614a0d6ccc074c0e2b4ecad3293de47aa452",
    "NOTES-PERL.md": "bd31ffd279596c99c550a731d30a72f08c8f2782af09d09bcbee21d456825ac0",
    "external/perl/MODULES.txt": "252ffb41be0e0f03bcf489877e38115a2824de9e69ff17dd6c83897d19c1feb3",
}
PEM=re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----[ \t]*\r?\n?")


def need(x):
    if not x:
        raise ValueError("proof-guard-refused")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def identity(s):
    return (s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def read(path,cap=4*1024*1024):
    need(path==path.resolve(strict=True))
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<a.st_size<=cap and a.st_nlink==1)
        raw=f.read(cap+1)
        need(len(raw)==a.st_size and identity(a)==identity(os.fstat(f.fileno())))
        return raw


def json_obj(data):
    def unique(fields):
        obj={}
        for k,v in fields:
            need(k not in obj)
            obj[k]=v
        return obj
    parsed=json.loads(data,object_pairs_hook=unique)
    need(isinstance(parsed,dict))
    return parsed


def source(path):
    raw=read(path,SOURCE_SIZE)
    need(len(raw)==SOURCE_SIZE and sha(raw)==SOURCE_SHA)
    found={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r|gz") as t:
        for m in t:
            if not m.name.startswith("openssl-"+VERSION+"/"):
                continue
            name=m.name[len("openssl-"+VERSION+"/"):]
            if name not in PINS:
                continue
            need(name not in found and m.isfile() and not m.linkname and 0<m.size<=200000)
            with t.extractfile(m) as f:
                b=f.read(200001)
            need(len(b)==m.size)
            found[name]=sha(b)
    need(found==PINS)


def closed_selection(raw):
    result=json_obj(raw)
    formulae=result["formulae"]
    need(isinstance(formulae,list) and len(formulae)==1)
    f=formulae[0]
    stable=f["urls"]["stable"]
    need(f["name"]=="openssl@3" and f["full_name"] in ("openssl@3","homebrew/core/openssl@3") and
         f["tap"]=="homebrew/core" and f["versions"]["stable"]==VERSION and f["revision"]==0 and
         f["keg_only"] is True and f["dependencies"]==["ca-certificates"] and
         f["no_linkage_dependencies"]==["ca-certificates"] and
         stable["url"]==SOURCE_URL and stable["checksum"]==SOURCE_SHA)
    for field in ("build_dependencies","test_dependencies","optional_dependencies",
                  "recommended_dependencies","uses_from_macos","requirements","patches"):
        need(f[field]==[])


def source_receipt(prefix):
    data=read(prefix/KEG/"INSTALL_RECEIPT.json")
    r=json_obj(data)
    o=r["source"]
    need(r["built_as_bottle"] is True and r["poured_from_bottle"] is False and
         r["homebrew_version"]==BREW_VERSION and r["arch"]=="arm64" and
         r["installed_on_request"] is True and r["loaded_from_api"] is False and
         r["loaded_from_internal_api"] is False and o["tap_git_head"]==CORE and o["tap"]=="homebrew/core" and
         o["spec"]=="stable" and o["versions"]["stable"]==VERSION and o["path"]==str(prefix/FORMULA))
    deps=r["runtime_dependencies"]
    need(isinstance(deps,list) and len(deps)==1)
    d=deps[0]
    need(d["full_name"] in ("ca-certificates","homebrew/core/ca-certificates") and d["version"]==CA_VERSION and
         d["pkg_version"]==CA_VERSION and d["revision"]==0 and d["declared_directly"] is True)
    return sha(data)


def check_link(prefix):
    ca=prefix/CA
    dst=prefix/OPENSSL_ETC
    link=dst/"cert.pem"
    certs=dst/"certs"
    need(dst==dst.resolve(strict=True) and dst.is_dir() and ca==ca.resolve(strict=True))
    need(certs==certs.resolve(strict=True) and certs.is_dir() and stat.S_ISREG(ca.lstat().st_mode) and
         stat.S_IMODE(ca.lstat().st_mode)==0o644 and ca.lstat().st_nlink==1)
    need(stat.S_ISLNK(link.lstat().st_mode) and os.readlink(link)==str(ca) and link.resolve(strict=True)==ca)
    # Do not read the merged trust bundle here; same-run CA helper witnesses it privately.
    conf=dst/"openssl.cnf"
    need(conf==conf.resolve(strict=True) and stat.S_ISREG(conf.lstat().st_mode))
    return (identity(ca.lstat()),identity(link.lstat()),identity(conf.lstat()))


def root_fixture(archive_pem):
    need(sha(archive_pem)==CA_PUBLIC_SHA)
    found=[]
    for m in PEM.finditer(archive_pem):
        der=base64.b64decode(b"".join(m[1].splitlines()),validate=True)
        if sha(der)==PUBLIC_ROOT:
            found.append(m[0])
    need(len(found)==1)
    return found[0]


def check_default_verify(prefix,work):
    x=prefix/KEG/"bin/openssl"
    opt=prefix/"opt/openssl@3"
    need(x==x.resolve(strict=True) and stat.S_ISREG(x.lstat().st_mode) and x.lstat().st_mode&0o111==0o111 and
         opt.is_symlink() and opt.resolve(strict=True)==prefix/KEG)
    probe=work/"public-root-probe"
    probe.mkdir(mode=0o700)
    target=probe/"root.pem"
    # Only the licensed public source root is temporary; merged trust never goes here.
    with target.open("xb") as f:
        f.write(root_fixture(read(prefix/CA_PUBLIC)))
    env={"HOME":str(probe),"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"}
    def run(args):
        p=subprocess.run([str(x),*args],capture_output=True,timeout=12,env=env,cwd=probe,check=False)
        need(len(p.stdout)+len(p.stderr)<=8192)
        return p
    observed=run(["version","-d"])
    need(observed.returncode==0 and observed.stderr==b"" and
         observed.stdout==b'OPENSSLDIR: "'+os.fsencode(prefix/OPENSSL_ETC)+b'"\n')
    v=run(["version"])
    need(v.returncode==0 and re.fullmatch(rb"OpenSSL 3\.5\.10 [^\r\n]{1,240}\n",v.stdout) is not None)
    positive=run(["verify","-no-CApath","-no-CAstore","root.pem"])
    need(positive.returncode==0 and positive.stdout==b"root.pem: OK\n" and positive.stderr==b"")
    negative=run(["verify","-no-CAfile","-no-CApath","-no-CAstore","root.pem"])
    need(negative.returncode==2 and b"error 18 at 0 depth lookup: self-signed certificate" in negative.stderr and
         b"verification failed" in negative.stderr)
    target.unlink()
    probe.rmdir()



RESOLVER="3d651d196dd2800ecb7d61b14d95d323d93b9c27af962b3712a9d33bfff9eda6"
ORIGINAL_EXCLUDES=b"TESTS=-test_afalg -test_quic_tserver"
LOOPBACK_CANARIES=(b"20-test_app_s_client.t",b"82-test_ocsp_cert_chain.t")
KNOWN_MACHO={
    b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xcf",b"\xce\xfa\xed\xfe",b"\xfe\xed\xfa\xce",
    b"\xca\xfe\xba\xbe",b"\xbe\xba\xfe\xca",b"\xca\xfe\xba\xbf",b"\xbf\xba\xfe\xca",
}
SOURCE_CACHE_NAME="openssl-3.5.10.tar.gz"


def read_stable_cache(work):
    root=work/"openssl-source-cache"/"downloads"
    need(root==root.resolve(strict=True) and root.is_dir())
    name=sha(SOURCE_URL.encode("ascii"))+"--"+SOURCE_CACHE_NAME
    target=root/name
    need(list(root.iterdir())==[target])
    a=identity(target.lstat())
    data=read(target,SOURCE_SIZE)
    need(len(data)==SOURCE_SIZE and sha(data)==SOURCE_SHA and a==identity(target.lstat()))
    need(a[-3]==SOURCE_SIZE and data==read(work/"public-openssl.tar.gz",SOURCE_SIZE))
    return a


def perl_same_job(work):
    p=Path(__file__).with_name("check-official-ca-openssl3510-resolver.py").resolve(strict=True)
    need(sha(read(p))==RESOLVER)
    old=read(work/"private-perl-proof.json",65536)
    provider=runpy.run_path(str(p))["observe_perl"](work)
    need(json.dumps(provider,sort_keys=True).encode()==old)
    return json_obj(old)


def original_log_args(log):
    # Brew 7.0.19 Formula#system logs Time.now, blank, cmd, each argv, blank.
    lines=log.split(b"\n")
    need(len(lines)>=6 and 0<len(lines[0])<=128 and lines[1]==b"")
    stop=lines.index(b"",2)
    need(3<stop<=24)
    return tuple(lines[2:stop]),lines[stop+1:]


def exact_harness_args(log):
    argv,lines=original_log_args(log)
    need(len(argv)==4 and argv[0]==b"make" and re.fullmatch(rb"HARNESS_JOBS=[1-9][0-9]{0,2}",argv[1]) is not None and
         argv[2]==b"test" and argv[3]==ORIGINAL_EXCLUDES)
    return lines


def canaries_ok(lines):
    for case in LOOPBACK_CANARIES:
        name=rb"(?:\S+/)?"+re.escape(case)
        observations=[line for line in lines if re.match(rb"^\s*"+name+rb"\s",line)]
        if len(observations)!=1 or re.fullmatch(rb"\s*"+name+rb"\s+\.+\s+ok\s*",observations[0]) is None:
            return False
    return True


def classify_harness_refusal(log):
    try:
        lines=exact_harness_args(log)
    except (ValueError,TypeError):
        return "no-exact-original-upstream-test-log"
    denied=rb"(?:Operation not permitted|Permission denied)"
    for line in lines:
        # Only observed failure, not a general inference based on test name.
        if (re.search(rb"failed to create local Sieve listener:\s*"+denied,line,re.I) or
            (re.search(rb"(?:127\.0\.0\.1|\[::1\])",line) and
             re.search(rb"\b(?:bind|listen|connect)(?:ing)?\b",line,re.I) and
             re.search(denied,line,re.I))):
            return "original-suite-explicit-loopback-denial"
    for case in LOOPBACK_CANARIES:
        pattern=rb"^\s*(?:\S+/)?"+re.escape(case)+rb"\s+\.+\s+skipped(?:[:\s]|$)"
        if any(re.match(pattern,line,re.I) is not None for line in lines):
            return "original-suite-loopback-canary-skipped"
    if b"Result: FAIL" in lines:
        return "original-upstream-test-returned-fail"
    if b"Result: PASS" in lines and not canaries_ok(lines):
        return "original-suite-loopback-canary-not-proven"
    return "original-upstream-witness-other-refusal"


def verify_original_logs(config_raw,make_raw,prefix):
    config,_=original_log_args(config_raw)
    expected=(b"perl",b"./Configure",b"--prefix="+os.fsencode(prefix/KEG),
              b"--openssldir="+os.fsencode(prefix/OPENSSL_ETC),b"--libdir=lib",b"no-ssl3",
              b"no-ssl3-method",b"no-zlib",b"darwin64-arm64-cc",b"enable-ec_nistp_64_gcc_128")
    need(config==expected)
    lines=exact_harness_args(make_raw)
    need(b"All tests successful." in lines and b"Result: FAIL" not in lines and b"Result: NOTESTS" not in lines)
    need(canaries_ok(lines))
    passed=[]
    for i,line in enumerate(lines):
        if line!=b"Result: PASS":
            continue
        for ancestor in reversed(lines[max(0,i-6):i]):
            m=re.fullmatch(rb"Files=([0-9]{1,4}),\s*Tests=([0-9]{1,6}),[^\r\n]{0,240}",ancestor)
            if m is not None:
                passed.append((int(m[1]),int(m[2])))
                break
    # A preparation-only TAP summary is not the original full selected suite.
    need(bool(passed) and passed[-1][0]>=100 and passed[-1][1]>=100)


def make_variable(raw,key):
    # Read generated text only, never execute configdata.pm or Makefile.
    l=[x[len(key)+1:] for x in raw.split(b"\n") if x.startswith(key+b"=")]
    need(len(l)==1 and 0<len(l[0])<=4096)
    return l[0]


def witness_makefile(work,prefix,perl_witness):
    root=work/"openssl-build-tmp"
    need(root==root.resolve(strict=True) and root.is_dir())
    # Accept only immediate staging roots and the exact upstream member directory.
    candidates=[root/"Makefile"]
    children=list(root.iterdir())
    need(len(children)<=24)
    for path in children:
        if stat.S_ISDIR(path.lstat().st_mode) and path==path.resolve(strict=True):
            candidates.extend((path/"Makefile",path/("openssl-"+VERSION)/"Makefile"))
    selected=[]
    for candidate in candidates:
        if not candidate.is_file() or candidate.is_symlink():
            continue
        raw=read(candidate,12*1024*1024)
        if b"\nPLATFORM=darwin64-arm64-cc\n" in raw and b"\nVERSION_NUMBER=3.5.10\n" in raw:
            selected.append(raw)
    need(len(selected)==1)
    raw=selected[0]
    need(make_variable(raw,b"OPENSSLDIR")==os.fsencode(prefix/OPENSSL_ETC) and
         make_variable(raw,b"INSTALLTOP")==os.fsencode(prefix/KEG) and
         make_variable(raw,b"PERL") in {os.fsencode(perl_witness[k]["path"]) for k in ("entry","effective")}|{b"/usr/bin/perl"})


def classify_reference(raw,image,keg,opt):
    ref=os.fsdecode(raw)
    for root in ("/usr/lib","/System/Library"):
        if ref.startswith(root+"/") and os.path.normpath(ref)==ref:
            return "system"
    if ref.startswith("@loader_path/"):
        child=ref[len("@loader_path/"):]
        need(bool(child) and not child.startswith("/") and "\0" not in child)
        chosen=Path(os.path.normpath(image.parent/child))
    else:
        need(ref.startswith("/") and os.path.normpath(ref)==ref)
        chosen=Path(ref)
    need(chosen.is_relative_to(keg) or chosen.is_relative_to(opt))
    physical=chosen.resolve(strict=True)
    need(physical.is_relative_to(keg) and physical.is_file())
    with physical.open("rb") as f:
        need(f.read(4) in KNOWN_MACHO)
    return "pinned-private-self"


def verify_private_linkage(prefix):
    # Stricter separate disposable-prefix evidence, not the repo's release audit.
    # No rpath, transitive loader or static archive completeness claim.
    keg=prefix/KEG
    opt=prefix/"opt/openssl@3"
    need(keg==keg.resolve(strict=True) and opt.is_symlink() and opt.resolve(strict=True)==keg)
    actual=set()
    def run(tool,args):
        r=subprocess.run(["/usr/bin/"+tool,*args],capture_output=True,timeout=15,check=False)
        need(r.returncode==0 and len(r.stdout)+len(r.stderr)<1024*1024)
        return r.stdout
    count=0
    for root,dirs,files in os.walk(keg,followlinks=False):
        for label in dirs+files:
            count+=1
            need(count<=12000)
            p=Path(root)/label
            s=p.lstat()
            if stat.S_ISLNK(s.st_mode):
                need(p.resolve(strict=True).is_relative_to(keg))
                continue
            if stat.S_ISDIR(s.st_mode):
                continue
            need(stat.S_ISREG(s.st_mode))
            with p.open("rb") as f:
                if f.read(4) not in KNOWN_MACHO:
                    continue
            need(len(actual)<128)
            actual.add(p.relative_to(keg).as_posix())
            need(run("lipo",["-archs",str(p)]).strip()==b"arm64")
            build=run("vtool",["-show-build",str(p)])
            need(re.findall(rb"^\s*platform\s+(\S+)\s*$",build,re.M)==[b"MACOS"])
            m=re.findall(rb"^\s*minos\s+([0-9]{1,2})\.([0-9]{1,2})(?:\.([0-9]{1,2}))?\s*$",build,re.M)
            need(len(m)==1 and (1,0,0)<=tuple(int(x or b"0") for x in m[0])<=(12,0,0))
            cmds=run("otool",["-l",str(p)])
            need(not re.search(rb"^\s*cmd LC_RPATH\s*$",cmds,re.M))
            deps=run("otool",["-L",str(p)]).splitlines()[1:]
            need(bool(deps))
            for line in deps:
                path=re.fullmatch(rb"\s+(.+) \(compatibility version [^()\r\n]+, current version [^()\r\n]+\)\s*",line)
                need(path is not None)
                classify_reference(path[1],p,keg,opt)
    need({"bin/openssl","lib/libssl.3.dylib","lib/libcrypto.3.dylib"}<=actual)


def original_phase(name,work,prefix):
    source_witness=work/"openssl-source-cache-witness.json"
    installed_witness=work/"openssl-installed-trust-witness.json"
    if name=="build-refusal":
        try:
            log=read(work/"logs/recipes/openssl@3/04.make.log",12*1024*1024)
        except (OSError,ValueError):
            label="no-exact-original-upstream-test-log"
        else:
            label=classify_harness_refusal(log)
        print(label)
    elif name=="source-selection":
        closed_selection(read(work/"openssl-resolved.json"))
        source(work/"public-openssl.tar.gz")
        need(not (prefix/KEG).exists() and not (prefix/KEG).is_symlink())
    elif name=="source-cache-before":
        with source_witness.open("x") as f:
            json.dump({"stat":read_stable_cache(work)},f,sort_keys=True)
    elif name=="upstream-tests-and-configure":
        need(json_obj(read(source_witness))["stat"]==list(read_stable_cache(work)))
        logs=work/"logs/recipes/openssl@3"
        verify_original_logs(read(logs/"01.perl.log"),read(logs/"04.make.log",12*1024*1024),prefix)
        witness_makefile(work,prefix,perl_same_job(work))
        source_receipt(prefix)
        link=prefix/OPENSSL_ETC/"cert.pem"
        need(not link.exists() and not link.is_symlink())
    elif name=="postinstall-link":
        with installed_witness.open("x") as f:
            json.dump({"link":check_link(prefix),"receipt":source_receipt(prefix)},f,sort_keys=True)
    elif name=="private-static-linkage":
        verify_private_linkage(prefix)
    elif name=="default-trust-and-recheck":
        wanted=read(installed_witness)
        def current():
            return json.dumps({"link":check_link(prefix),"receipt":source_receipt(prefix)},sort_keys=True).encode()
        need(wanted==current())
        check_default_verify(prefix,work)
        need(wanted==current() and
             json_obj(read(source_witness))["stat"]==list(read_stable_cache(work)))
        perl_same_job(work)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("phase",choices=["build-refusal","source-selection","source-cache-before","upstream-tests-and-configure",
                                    "postinstall-link","private-static-linkage","default-trust-and-recheck"])
    p.add_argument("work",type=Path)
    args=p.parse_args()
    try:
        need(os.getenv("GITHUB_ACTIONS")=="true" and os.getenv("RUNNER_ENVIRONMENT")=="github-hosted" and
             platform.system()=="Darwin" and platform.machine()=="arm64" and os.getuid()!=0)
        temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        work=args.work
        prefix=work/"brew"
        need(work!=temp and work.is_relative_to(temp) and work==work.resolve(strict=True) and
             work.lstat().st_uid==os.getuid() and stat.S_IMODE(work.lstat().st_mode)==0o700 and
             prefix==prefix.resolve(strict=True))
        need(sha(read(prefix/FORMULA))==RECIPE)
        original_phase(args.phase,work,prefix)
    except Exception:
        print("official-ca-openssl3510-"+args.phase+"-unverified")
        return 2
    return 0


if __name__=="__main__":
    raise SystemExit(main())
