#!/usr/bin/env python3
"""Classify one fresh same-job Cflow archive without retaining or opening unknown files."""
import argparse
import gzip
import io
import json
from pathlib import Path
import re
import tarfile

import importlib.util

_s = importlib.util.spec_from_file_location("ready",Path(__file__).with_name("check-cflow-fixed-readiness.py"))
ready = importlib.util.module_from_spec(_s)
_s.loader.exec_module(ready)
src = ready.source
ROOT = "cflow/1.8"
LIMIT = 16*1024**2
PATH = re.compile(r"[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*\Z",re.ASCII)
PROFILE = {f"share/cflow/1.8/{n}.cfo":f"src/init/{n}.cfo" for n in ("c11","gcc")}
MANUAL = {"share/info/cflow.info":"doc/cflow.info","share/man/man1/cflow.1":"doc/cflow.1"}
# Stock Brew 7.0.19 installs this nonempty GNU metafile with 0644.
# Pin the known GNU text independently of the already exact source tarball.
TODO = "TODO"
TODO_PIN = (2182, "51ab4936f9cf5f20ee0037bd57c7663b1f97768aa8662c092ad1d2d986638d14")
DOCUMENTS = {n:n for n in ("COPYING","AUTHORS","README","NEWS","ChangeLog","ChangeLog.2007","THANKS",TODO)}
ELISP = {"share/emacs/site-lisp/cflow/cflow-mode.el":"elisp/cflow-mode.el"}
BOTTLE_FACTS = {"bin/cflow",".brew/cflow.rb","INSTALL_RECEIPT.json","sbom.spdx.json"}
LANGS = frozenset("da de eo es fi fr ga hr id nl pl pt_BR ro sr sv uk vi zh_CN".split())
TRANSLATIONS = {f"share/locale/{n}/LC_MESSAGES/cflow.mo":f"po/{n}.gmo" for n in LANGS}
EXACT = {**PROFILE,**MANUAL,**DOCUMENTS,**ELISP,**TRANSLATIONS}
WRAPPED = {p+".gz":p for p in MANUAL}


def inflate(raw, cap):
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
        expanded = g.read(cap+1)
    if not 0 < len(expanded) <= cap:
        raise ValueError("bounds")
    return expanded


def bounded_member(tar, item, cap):
    if not item.isfile() or not 0 < item.size <= cap:
        raise ValueError("bounds")
    with tar.extractfile(item) as f:
        body=f.read(item.size+1)
    if len(body)!=item.size:
        raise ValueError("bounds")
    return body


def references(raw):
    src.verify_members(raw)
    expected=set(EXACT.values()) | {"po/LINGUAS"}
    result={}
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as a:
        for t in a:
            name=t.name.removeprefix(src.ROOT+"/")
            if name in expected:
                result[name]=bounded_member(a,t,1024**2)
    if result.keys()!=expected or frozenset(result["po/LINGUAS"].decode("ascii").split())!=LANGS:
        raise ValueError("source membership")
    if (len(result[TODO]),src.sha(result[TODO]))!=TODO_PIN:
        raise ValueError("source metafile identity")
    return result


def result_for(membership, exact, all_names):
    if membership==all_names and membership<=exact:
        return "source-exact-all"
    if not membership:
        return "absent"
    if not membership<=exact:
        return "source-difference"
    return "source-exact-partial"


def classify(raw, ref):
    stream=inflate(raw,LIMIT)
    members={}
    exact=set()
    present=set()
    known=set(EXACT) | set(WRAPPED) | BOTTLE_FACTS
    candidate_dirs={str(q) for n in known for q in Path(n).parents if str(q)!="."}
    unusual=False
    with tarfile.open(fileobj=io.BytesIO(stream), mode="r:") as a:
        for t in a:
            name=t.name
            parts=name.split("/")
            if (len(members)>=256 or not PATH.fullmatch(name) or len(name)>256 or
                any(p in (".","..") for p in parts) or name in members or
                t.type not in (tarfile.DIRTYPE,tarfile.REGTYPE,tarfile.AREGTYPE) or t.linkname or t.issparse()):
                return {"inventory":"unsafe-shape"}
            members[name]=t.isdir()
            if name in ("cflow",ROOT):
                if not t.isdir():
                    return {"inventory":"unsafe-shape"}
                continue
            if not name.startswith(ROOT+"/"):
                return {"inventory":"outside-keg"}
            rel=name[len(ROOT)+1:]
            if t.isdir():
                unusual |= rel not in candidate_dirs
                continue
            if rel not in known:
                unusual=True
                continue
            if (rel=="bin/cflow")!=(t.mode & 0o111!=0) or t.mode & 0o7000 or (rel==TODO and t.mode!=0o644):
                return {"inventory":"unexpected-known-mode"}
            key=WRAPPED.get(rel,rel)
            if key in present:
                return {"inventory":"duplicate-logical-member"}
            present.add(key)
            if key in EXACT:
                data=bounded_member(a,t,1024**2)
                if rel in WRAPPED:
                    data=inflate(data,1024**2)
                if data==ref[EXACT[key]]:
                    exact.add(key)
        if any(stream[a.offset:]):
            return {"inventory":"unsafe-shape"}
    if any(parent.as_posix() in members and not members[parent.as_posix()]
           for name in members for parent in Path(name).parents):
        return {"inventory":"unsafe-shape"}
    return {
        "inventory":"unreviewed-members-present" if unusual else "known-path-families-only",
        "profiles":result_for(present & PROFILE.keys(),exact,set(PROFILE)),
        "manual":result_for(present & MANUAL.keys(),exact,set(MANUAL)),
        "translations":result_for(present & TRANSLATIONS.keys(),exact,set(TRANSLATIONS)),
        "elisp":result_for(present & ELISP.keys(),exact,set(ELISP)),
        "notices":result_for(present & {"COPYING","AUTHORS"},exact,{"COPYING","AUTHORS"}),
        "other_source_docs":"source-exact-or-absent" if TODO in exact and present & DOCUMENTS.keys() <= exact else "source-difference",
        "stock_metadata":"required-shape-present" if BOTTLE_FACTS<=present else "required-shape-missing",
    }


def reviewed_source_families(row):
    return (row.get("inventory")=="known-path-families-only"
            and all(row[k]=="source-exact-all" for k in ("profiles","manual","translations","notices"))
            and row["elisp"] in ("source-exact-all","absent")
            and row["other_source_docs"]=="source-exact-or-absent"
            and row["stock_metadata"]=="required-shape-present")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("source","core","results","receipt"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    try:
        src.verify_recipe(a.core)
        refs=references(src.exact_source(a.source))
        outcome=ready.outcome(a.results,a.receipt)
        if outcome["status"]!="fixed-standard":
            raise ValueError("fixed")
        archive=ready.bounded_read(a.results/(ready.STEM+".tar.gz"),32*1024**2)
        if src.sha(archive)!=outcome["archive_sha256"]:
            raise ValueError("drift")
        summary=classify(archive,refs)
        print(json.dumps(summary,sort_keys=True,separators=(",",":")))
        # A witness alone does not admit legacy qualification or publish bytes.
        return 0 if reviewed_source_families(summary) else 1
    except (ValueError,OSError,tarfile.TarError,KeyError,TypeError,EOFError):
        print('{"inventory":"original-source-or-modern-binding-refused"}')
        return 2


if __name__=="__main__":
    raise SystemExit(main())
