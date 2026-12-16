#!/usr/bin/env python3
"""Pull only the preapproved Roll artifact, then call the pinned reader privately."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

API = "https://api.github.com/repos/sclsj/homebrew-12/actions"
RUN = 49921958727
HEAD = "ec944740b61151f3522df3e7533a37357913e2e2"
WF = ".github/workflows/monterey-closed-cohort.yml"
AID = 17056562628
SIZE = 67174
SHA = "d7301725fcab60866d2e1f26857f9eb2736bb8ca707a0ea608241cdec134787a"
REPO = 1496035881
BRANCH = "dot/monterey-cohort-roll"
RUN_URL = f"{API}/runs/{RUN}"
ART_URL = f"{API}/artifacts/{AID}"
REDIRECT_URL = ART_URL + "/zip"
API_URLS = (RUN_URL, ART_URL, REDIRECT_URL)
READER_SHA = "5385a8de50e26267c2f84080fec994e2923de7099ef0fe7ef3148b3ecfcf159a"
ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C"}
META_LIMIT = 65536
READER_REFUSALS = {
    "bounded-input-refused", "metadata-refused", "producer-binding-refused", "artifact-binding-refused",
    "zip-identity-refused", "zip-inventory-refused", "roll-bottle-missing", "roll-bottle-member-refused",
    "roll-tar-size-refused", "roll-tar-inventory-refused", "roll-completion-missing",
    "roll-completion-shape-refused", "roll-completion-bytes-refused", "input-or-container-refused",
}


class Refused(Exception):
    pass


def require(ok, code):
    if not ok:
        raise Refused(code)


def signed_target(raw):
    require(0 < len(raw) <= 4096 and re.fullmatch(r"[\x21-\x7e]+", raw) is not None
            and '"' not in raw and "\\" not in raw, "download-redirect-refused")
    u = urlsplit(raw)
    require(u.scheme == "https" and u.hostname == u.netloc and u.path.startswith("/")
            and bool(u.query) and not u.fragment and
            (u.netloc == "results-receiver.actions.githubusercontent.com" or
             re.fullmatch(r"[a-z0-9]{3,24}\.blob\.core\.windows\.net", u.netloc) is not None),
            "download-redirect-refused")
    return raw


def curl(url, output, cap, token=None):
    cmd = ["/usr/bin/curl","--disable","--silent","--show-error","--globoff","--proto","=https",
           "--proto-redir","=https","--max-redirs","0","--connect-timeout","8","--max-time","20",
           "--max-filesize",str(cap),"--output",str(output),"--write-out","%{http_code}\n%{redirect_url}"]
    if token is not None:
        require(url in API_URLS and re.fullmatch(r"[A-Za-z0-9_.-]{16,512}", token), "api-request-refused")
        # Token goes only to the exact API request on stdin, never argv or ambient env.
        cmd += ["--header","@-","--header","Accept: application/vnd.github+json",
                "--header","X-GitHub-Api-Version: 2022-11-28","--url",url]
        payload = ("Authorization: Bearer " + token + "\n").encode("ascii")
    else:
        target = signed_target(url)
        # Signed location is private and isn't put in argv. No auth header and no further redirects.
        cmd += ["--config","-"]
        payload = ('url = "' + target + '"\n').encode("ascii")
    p = subprocess.run(cmd,input=payload,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=ENV,
                       close_fds=True,timeout=24,check=False)
    require(p.returncode == 0 and len(p.stdout) <= 4100, "transport-refused")
    code, sep, redirect = p.stdout.decode("ascii").partition("\n")
    require(sep and re.fullmatch(r"[0-9]{3}", code), "transport-refused")
    return code, redirect


def unique(rows):
    out={}
    for k,v in rows:
        require(k not in out, "metadata-refused")
        out[k]=v
    return out


def load(path):
    with path.open("rb") as f:
        raw=f.read(META_LIMIT+1)
    require(0 < len(raw) <= META_LIMIT, "metadata-refused")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)


def check_run(r):
    require(r["id"] == RUN and r["head_sha"] == HEAD and r["head_branch"] == BRANCH
            and r["run_attempt"] == 1 and r["path"] == WF and
            r["repository"]["id"] == REPO and r["head_repository"]["id"] == REPO
            and (r["status"],r["conclusion"]) == ("completed","success"), "producer-binding-refused")


def check_artifact(a):
    r=a["workflow_run"]
    require(a["id"]==AID and a["name"]=="monterey-closed-cohort-evidence" and a["expired"] is False
            and a["size_in_bytes"]==SIZE and a["digest"]=="sha256:"+SHA
            and r["id"]==RUN and r["head_sha"]==HEAD and r["head_branch"]==BRANCH
            and r["repository_id"]==REPO and r["head_repository_id"]==REPO,"artifact-binding-refused")


def reader_status(p):
    valid = {"roll-stock-completion-packaged"} if p.returncode == 0 else READER_REFUSALS if p.returncode == 2 else set()
    for code in valid:
        if p.stdout == (code+"\n").encode("ascii"):
            return code
    raise Refused("pinned-reader-refused")


def probe(work, reader, token):
    run, art, archive = (work/p for p in ("run.json","artifact.json","roll.zip"))
    require(curl(RUN_URL,run,META_LIMIT,token)==("200",""),"run-metadata-transport-refused")
    check_run(load(run))
    require(curl(ART_URL,art,META_LIMIT,token)==("200",""),"artifact-metadata-transport-refused")
    check_artifact(load(art))
    status, location = curl(REDIRECT_URL,Path("/dev/null"),4096,token)
    require(status=="302","download-redirect-refused")
    require(curl(signed_target(location),archive,SIZE)==("200",""),"download-transport-refused")
    result = subprocess.run(["/usr/bin/python3","-I","-B",str(reader),str(run),str(art),str(archive)],
                            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                            close_fds=True,env=ENV,timeout=15,check=False)
    return reader_status(result)


def main():
    token=os.environ.pop("ROLL_ARTIFACT_TOKEN","")
    os.umask(0o077)
    reader=Path(__file__).with_name("verify-roll-completion.py")
    try:
        blob=reader.read_bytes()
        require(0<len(blob)<=32768 and hashlib.sha256(blob).hexdigest()==READER_SHA, "pinned-reader-refused")
        require(re.fullmatch(r"[A-Za-z0-9_.-]{16,512}",token) is not None,"api-request-refused")
        with tempfile.TemporaryDirectory(prefix="roll-inventory-",dir=os.environ["RUNNER_TEMP"]) as tmp:
            status=probe(Path(tmp),reader,token)
        print(status)
        return 0 if status=="roll-stock-completion-packaged" else 2
    except Refused as exc:
        print(exc)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError):
        print("preflight-refused")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
