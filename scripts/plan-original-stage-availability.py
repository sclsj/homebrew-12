#!/usr/bin/env python3
"""Offline metadata preflight for exact original-stage scopes. Never download bytes."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat

s=importlib.util.spec_from_file_location("original",Path(__file__).with_name("verified-cohort-staging.py"))
strict=importlib.util.module_from_spec(s);s.loader.exec_module(strict)
public=strict.public
MODE="original-stage-metadata-planning-only-v1"
WORKFLOW=".github/workflows/monterey-closed-cohort.yml"
BASELINE=re.compile(r"closed-cohort-([1-9][0-9]{0,19})")
LABEL=re.compile(r"[a-z0-9][a-z0-9-]{0,47}")
ISO=re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
REVIEW_KEYS={"schema","mode","target","core_revision","evidence_sha256","minimum_hours_remaining","producers","groups"}
PRODUCER_KEYS={"run_id","run_attempt","workflow_head","branch","artifact_id","artifact_name",
               "artifact_sha256","artifact_size","manifest_sha256"}
ROLES={"run":"run.json","artifact":"artifact.json","manifest":"manifest.json"}


def need(ok,code):
    if not ok:
        raise ValueError(code)


def exact_time(text):
    need(isinstance(text,str) and ISO.fullmatch(text),"invalid-utc-time")
    return datetime.strptime(text,"%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def bounded(path,limit):
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink==1 and 0<a.st_size<=limit,"invalid-input-file")
        data=f.read(a.st_size+1)
        b=os.fstat(f.fileno())
        need(len(data)==a.st_size and (a.st_mtime_ns,a.st_ctime_ns,a.st_ino)==(b.st_mtime_ns,b.st_ctime_ns,b.st_ino),
             "changing-input-file")
        return data


def parse(data):
    def unique(rows):
        value={}
        for k,v in rows:
            need(k not in value,"duplicate-json-key")
            value[k]=v
        return value
    return json.loads(data,object_pairs_hook=unique)


def ints(*values):
    return all(type(x) is int and x>0 for x in values)


def validate_lock(lock,evidence_bytes):
    need(set(lock)==REVIEW_KEYS and lock["schema"]==1 and lock["mode"]==MODE and
         lock["target"]==public.TARGET and public.REV.fullmatch(lock["core_revision"]) and
         hashlib.sha256(evidence_bytes).hexdigest()==lock["evidence_sha256"] and
         type(lock["minimum_hours_remaining"]) is int and 1<=lock["minimum_hours_remaining"]<=72,
         "unreviewed-or-stale-preflight-lock")
    producers=lock["producers"]; groups=lock["groups"]
    need(isinstance(producers,dict) and 0<len(producers)<=12 and isinstance(groups,dict) and 0<len(groups)<=24,
         "unbounded-stage-preflight-scope")
    for n,row in producers.items():
        mt=BASELINE.fullmatch(n)
        need(mt and set(row)==PRODUCER_KEYS and ints(row["run_id"],row["run_attempt"],row["artifact_id"],row["artifact_size"]) and
             int(mt[1])==row["run_id"] and 0<row["artifact_size"]<=strict.ARCHIVE_LIMIT and
             row["artifact_name"]=="monterey-closed-cohort-evidence" and public.REV.fullmatch(row["workflow_head"]) and
             re.fullmatch(r"dot/monterey-(?:rollback|cohort-[a-z0-9-]+)",row["branch"]) and
             all(public.HEX.fullmatch(row[k]) for k in ("artifact_sha256","manifest_sha256")),"unreviewed-original-producer")
    need(len({row["artifact_id"] for row in producers.values()})==len(producers),"duplicate-artifact-identity")
    referenced=set()
    for name, roots in groups.items():
        need(LABEL.fullmatch(name) and isinstance(roots,dict) and 0<len(roots)<=24,"invalid-proposed-group")
        for n,row in roots.items():
            need(public.NAME.fullmatch(n) and set(row)=={"baseline","version","sha256"} and
                 row["baseline"] in producers and public.VERSION.fullmatch(row["version"]) and public.HEX.fullmatch(row["sha256"]),
                 "unsupported-proposed-root")
            referenced.add(row["baseline"])
    need(referenced==producers.keys(),"unrelated-reviewed-producer")


def inspect_producer(name,row,evidence,manifest_raw,run,artifact,as_of,lock):
    try:
        release=public.release_spec(evidence,name)
        need(release["manifest_sha256"]==row["manifest_sha256"] and release["run_id"]==row["run_id"],
             "ledger-pin")
    except (KeyError,TypeError,AttributeError,ValueError):
        return "public-ledger-or-closure-refused",None
    try:
        manifest=public.validate_manifest(manifest_raw,release)
        need(manifest["core_revision"]==lock["core_revision"] and not manifest.get("external_dependencies"),
             "release-core-pin")
    except (KeyError,TypeError,AttributeError,ValueError):
        return "public-manifest-gate-refused",None
    try:
        need(run["path"]==WORKFLOW and run["run_attempt"]==row["run_attempt"] and
             run["head_branch"]==row["branch"] and artifact["name"]==row["artifact_name"] and
             type(artifact["size_in_bytes"]) is int and artifact["size_in_bytes"]==row["artifact_size"],
             "original-run-or-artifact-shape")
        strict.verified_run(run,artifact,release,row["artifact_id"],row["artifact_sha256"],row["workflow_head"])
        expires=exact_time(artifact["expires_at"])
        need(type(artifact["expired"]) is bool,"artifact-expiry-flag")
    except (KeyError,TypeError,AttributeError,ValueError):
        return "original-api-metadata-pin-refused",None
    if artifact["expired"] or expires<=as_of:
        return "original-artifact-expired",None
    if (expires-as_of).total_seconds()<lock["minimum_hours_remaining"]*3600:
        return "artifact-lifetime-below-reviewed-floor",None
    return "metadata-matches-original-guard-still-required",release["pins"]


def report(lock,evidence_bytes,records,as_of):
    validate_lock(lock,evidence_bytes)
    checked_at=exact_time(as_of)
    evidence=parse(evidence_bytes)
    state={}
    for n,p in sorted(lock["producers"].items()):
        try:
            raw,run,artifact=records(n)
        except (FileNotFoundError,OSError,TypeError,ValueError,KeyError):
            state[n]=("missing-or-invalid-metadata-input",None)
            continue
        state[n]=inspect_producer(n,p,evidence,raw,run,artifact,checked_at,lock)

    summaries={}; packets={}
    for group,roots in sorted(lock["groups"].items()):
        baselines={x["baseline"] for x in roots.values()}
        if len(baselines)!=1:
            summaries[group]={"state":"requires-separate-multi-producer-review"}
            continue
        base,=baselines
        status,rows=state[base]
        if rows is None:
            summaries[group]={"state":status}
            continue
        if any(n not in rows or any(rows[n][k]!=v[k] for k in ("version","sha256")) for n,v in roots.items()):
            summaries[group]={"state":"root-digest-or-version-refused"}
            continue
        closure=public.closure(rows,list(roots))
        summaries[group]={"state":status,"baseline":base,"exact_public_closure":closure}
        packets.setdefault(base,{"groups":[],"formulae":set()})
        packets[base]["groups"].append(group)
        packets[base]["formulae"].update(closure)

    return {"schema":1,"status":"metadata-only-planning-not-stage-admission","as_of":as_of,
            "core_revision":lock["core_revision"],"producer_status":{n:r[0] for n,r in state.items()},
            "proposed_groups":summaries,
            "shared_metadata_packets":{n:{"groups":v["groups"],"formulae":sorted(v["formulae"]),
                                          "original_guard_each_consumer_still_required":True}
                                       for n,v in packets.items()},
            "original_zip_opened":False,"stage_lock_emitted":False,"build_or_release_authorized":False,
            "monterey_abi_or_native_verified":False}


def local_records(root,baseline):
    sub=root/baseline
    need(sub.is_dir() and not sub.is_symlink() and sub.resolve()==root.resolve()/baseline,"not-reviewed-metadata-directory")
    need({p.name for p in sub.iterdir()}==set(ROLES.values()),"not-exact-three-metadata-inputs")
    return (bounded(sub/ROLES["manifest"],1024**2),parse(bounded(sub/ROLES["run"],2*1024**2)),
            parse(bounded(sub/ROLES["artifact"],128*1024)))


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("lock","evidence","records"):
        p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--as-of",required=True)
    a=p.parse_args()
    try:
        need(a.records.is_dir() and not a.records.is_symlink(),"invalid-metadata-root")
        lock=parse(bounded(a.lock,128*1024))
        report_data=report(lock,bounded(a.evidence,8*1024**2),lambda n:local_records(a.records,n),a.as_of)
        print(json.dumps(report_data,sort_keys=True,indent=2))
    except (AttributeError,KeyError,OSError,TypeError,ValueError):
        p.exit(1,"Original-stage metadata preflight refused: invalid reviewed input\n")


if __name__=="__main__":
    main()
