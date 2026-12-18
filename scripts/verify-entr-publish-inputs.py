#!/usr/bin/env python3
"""Verify only the exact fresh, successful Entr 5.9 run; never execute artifact bytes."""
from pathlib import Path
from urllib.parse import urlsplit
from hashlib import sha256
import json, os, re, stat, subprocess, sys, tempfile, zipfile

import importlib.util
sp = importlib.util.spec_from_file_location("entr_named", Path(__file__).with_name("prove-entr-named-legacy-candidate.py"))
g = importlib.util.module_from_spec(sp)
sp.loader.exec_module(g)

RUN = 50312784455
HEAD = "c2bff40005376e077a8586d46892e4976f555843"
REPO_ID = 1496035881
BRANCH = "dot/entr-fresh-retained-candidate"
WORKFLOW = ".github/workflows/monterey-entr-fresh-retained-candidate.yml"
API = "https://api.github.com/repos/sclsj/homebrew-12/actions"
RUN_URL = f"{API}/runs/{RUN}/attempts/1"
CANDIDATE = (17235592483, "entr-5.9-fresh-reviewed-standard-candidate-NOT-PUBLISHED", 20839, "841facd3e619b91fd05b8134782f9e805e27ce8540ead181eedf642b6aa07313")
EVIDENCE = (17235047770, "entr-5.9-fresh-scoped-named-legacy-evidence-NOT-PUBLISHABLE", 3489, "5a58ac221086f8ecb5bd7114ecc1a28db8cdaef0b951f0c68603556892bffb66")
API_URLS = {RUN_URL} | {f"{API}/artifacts/{a[0]}{suffix}" for a in (CANDIDATE,EVIDENCE) for suffix in ("","/zip")}
ENV = {"PATH":"/usr/bin:/bin","LC_ALL":"C"}
META_LIMIT = 65536
EVIDENCE_NAMES = {"source-replay.json","standard-build.json","outcome.json","legacy-proof.json","retained-artifact-identity.json"}
PROVENANCE = "SOURCE-PROVENANCE.json"
SOURCE_ASSET = "entr-5.9-source.tar.gz"
NOTICE_ASSET = "entr-LICENSE.txt"
RECIPE_ASSET = "entr-5.9-build-recipe.rb.txt"
PUBLISHABLE = g.ASSETS | {SOURCE_ASSET, NOTICE_ASSET, RECIPE_ASSET, PROVENANCE}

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



def check_artifact(a, pin):
    aid, name, size, dig = pin
    w = a["workflow_run"]
    require((a["id"], a["name"], a["expired"], a["size_in_bytes"], a["digest"]) ==
            (aid, name, False, size, "sha256:"+dig)
            and (w["id"],w["head_sha"],w["head_branch"],w["repository_id"],w["head_repository_id"]) ==
            (RUN,HEAD,BRANCH,REPO_ID,REPO_ID), "artifact-metadata-mismatch")


def archives(work, token):
    r = work/"run.json"
    require(curl(RUN_URL,r,META_LIMIT,token)==("200",""),"run-metadata-transport")
    row = load(r)
    require((row["id"],row["head_sha"],row["head_branch"],row["run_attempt"],row["path"],
             row["repository"]["id"],row["head_repository"]["id"],row["status"],row["conclusion"]) ==
            (RUN,HEAD,BRANCH,1,WORKFLOW,REPO_ID,REPO_ID,"completed","success"), "run-metadata-mismatch")
    for pin in (CANDIDATE,EVIDENCE):
        aid,_,size,dig=pin
        base=f"{API}/artifacts/{aid}"
        m=work/f"{aid}.json"
        require(curl(base,m,META_LIMIT,token)==("200",""),"artifact-metadata-transport")
        check_artifact(load(m),pin)
        code,location=curl(base+"/zip",Path("/dev/null"),4096,token)
        require(code=="302","archive-redirect-mismatch")
        z=work/f"{aid}.zip"
        require(curl(location,z,size)==("200","") and z.stat().st_size==size
                and sha256(z.read_bytes()).hexdigest()==dig,"archive-transport-or-digest")


def unzip_exact(path, expected, out):
    dirs = {str(p)+"/" for name in expected for p in Path(name).parents if str(p)!="."}
    with zipfile.ZipFile(path) as z:
        infos=z.infolist()
        require(len(infos)<=len(expected)+len(dirs) and len({x.filename for x in infos})==len(infos)
                and {x.filename for x in infos if not x.is_dir()}==expected,"zip-inventory")
        for i in infos:
            mode=stat.S_IFMT(i.external_attr>>16)
            cap=1_000_000 if i.filename.endswith(".tar.gz") else 32_768
            require(not i.flag_bits&1 and (i.is_dir() and i.filename in dirs and i.file_size==0 and mode in (0,stat.S_IFDIR)
                    or not i.is_dir() and mode in (0,stat.S_IFREG) and 0<i.file_size<=cap),"zip-entry")
            if not i.is_dir():
                p=out/i.filename
                p.parent.mkdir(parents=True,exist_ok=True)
                data=z.read(i)
                require(len(data)==i.file_size,"zip-length")
                p.write_bytes(data)


def put_json(path, obj):
    path.write_text(json.dumps(obj, sort_keys=True, indent=2)+"\n",encoding="utf-8")


def prepare(work, source, original, output):
    require(not output.exists() and not output.is_symlink(),"output-already-exists")
    lay,ev=work/"layout",work/"evidence"
    unzip_exact(work/f"{CANDIDATE[0]}.zip",g.LAYOUT,lay)
    unzip_exact(work/f"{EVIDENCE[0]}.zip",EVIDENCE_NAMES,ev)
    identity=load(ev/"retained-artifact-identity.json")
    require(identity=={"artifact_id":CANDIDATE[0],"artifact_sha256":CANDIDATE[3],"run_id":RUN,
                      "run_attempt":1,"head_sha":HEAD,"publication_authorized":False},"retained-identity")
    replay,built,outcome,proof=(load(ev/n) for n in ("source-replay.json","standard-build.json","outcome.json","legacy-proof.json"))
    require(all(replay.get(k)==v for k,v in {
        "status":"entr-source-prefetch-offline-cache-replayed","scope":"source-only",
        "core_revision":g.CORE,"recipe_sha256":g.RECIPE_SHA,"source_https_url":g.SOURCE_URL,
        "source_sha256":g.SOURCE,"fulfilled_source_cache_path_verified":True,
        "notice":{"path":"entr-5.9/LICENSE","license":"ISC","sha256":g.NOTICE,"size":g.NOTICE_SIZE},
    }.items()) and all(built.get(k)==v for k,v in {
        "status":"hosted-standard-entr-build-and-repour-passed","scope":"ci-only",
        "core_revision":g.CORE,"formula":"entr","version":g.VERSION,"recipe_sha256":g.RECIPE_SHA,
        "source_sha256":g.SOURCE,"source_license":"ISC","source_notice_sha256":g.NOTICE,
        "whole_monterey_abi_verified":False,"monterey_native_runtime_verified":False,
        "legacy_named_install_verified":False,"publication_authorized":False,
    }.items()),"source-and-stock-build-proof")
    require(replay["brew_revision"]==built["brew_revision"]=="b8443ca5951c6e793802490f83ebfab3c45aa338"
            and outcome==built|{"status":"ci-only-standard-local-candidate-verified-not-retained",
                                "standard_local_manifest_sha256":g.sha((lay/"assets/manifest.json").read_bytes())},
            "standard-export-proof")
    data,loop,dig=g.layout_inputs(lay,outcome,RUN)
    require(all(proof.get(k)==v for k,v in {
        "status":"fresh-reviewed-entr-standard-ci-candidate-retained-not-published",
        "run_id":RUN,"legacy_brew_revision":g.LEGACY_BREW,"source_archive_sha256":g.SOURCE,
        "isc_notice_sha256":g.NOTICE,"bottle_sha256":dig,
        "original_brew_metadata_sha256":built["brew_metadata_sha256"],
        "retained_exact_four_file_layout_sha256":{k:g.sha(v) for k,v in data.items()},
        "named_legacy_pour_scope":"disposable-hosted-arm64-macos-15-fake-monterey-12-standard-prefix",
        "named_legacy_install_and_original_formula_test_passed":True,
        "native_formula_test_network_denial_proven":True,"native_test_loopback_recipe_sha256":g.sha(loop),
        "full_monterey_abi_verified":False,"native_monterey_verified":False,"publication_authorized":False,
    }.items()) and g.HEX.fullmatch(proof["native_loopback_control_sha256"]),"legacy-pour-test-and-canary-proof")
    src=g.raw(source, g.SOURCE_SIZE)
    recipe=g.raw(original,8192)
    bottle=data["assets/"+g.FILENAME]
    bottled_binary=g.tree(bottle,"entr/5.9",8_000_000,bottle=True)["bin/entr"]
    g.public_payload(bottle,src,recipe,bottled_binary)  # exact freshly poured binary binding is from the producing workflow
    notice=g.tree(src,"entr-5.9",512000)["LICENSE"]
    manifest=g.obj(data["assets/manifest.json"])
    require(manifest.get("external_dependencies",{})=={} and
            data["core/"+g.RECIPE].count(f'    sha256 cellar: :{built["reported_cellar"]}, arm64_monterey: "{dig}"'.encode())==1,
            "portable-selector-and-closure")
    output.mkdir(mode=0o700)
    blobs={g.FILENAME:bottle,"manifest.json":data["assets/manifest.json"],
           SOURCE_ASSET:src,NOTICE_ASSET:notice,RECIPE_ASSET:recipe}
    for n,raw in blobs.items():
        (output/n).write_bytes(raw)
    put_json(output/PROVENANCE,{"schema":1,"run_id":RUN,"commit":HEAD,"attempt":1,
        "kind":"experimental-hosted-ci-only","whole_monterey_abi_verified":False,"native_monterey_verified":False,
        "candidate_artifact_id":CANDIDATE[0],"candidate_artifact_sha256":CANDIDATE[3],
        "evidence_artifact_id":EVIDENCE[0],"evidence_artifact_sha256":EVIDENCE[3],
        "source_url":g.SOURCE_URL,"source_sha256":g.SOURCE,"notice_sha256":g.NOTICE,"cellar":built["reported_cellar"],
        "source_recipe_sha256":g.RECIPE_SHA,"release_recipe_sha256":g.sha(data["core/"+g.RECIPE]),
        "manifest_sha256":g.sha(blobs["manifest.json"]),"legacy_named_pour_and_original_formula_test_verified":True})
    (output/"SHA256SUMS").write_text("".join(f"{g.sha((output/n).read_bytes())}  {n}\n"
        for n in sorted(PUBLISHABLE-{"SHA256SUMS"})), encoding="ascii")
    require({q.name for q in output.iterdir()}==PUBLISHABLE,"unexpected-public-assets")


def main():
    token=os.environ.pop("ENTR_READ_TOKEN","")
    try:
        require(len(sys.argv)==4 and not sys.flags.optimize,"invocation-refused")
        source,original,out=map(Path,sys.argv[1:])
        with tempfile.TemporaryDirectory(prefix="entr-publisher-input-") as tmp:
            work=Path(tmp)
            archives(work,token)
            prepare(work,source,original,out)
    except Refused as e:
        print("Entr release-input verification refused: "+str(e),file=sys.stderr)
        return 1
    except Exception:
        print("Entr release-input verification refused: malformed-or-inconsistent-input",file=sys.stderr)
        return 1
    print("Exact Entr candidate, evidence, source, notice, and public layout verified")
    return 0


if __name__=="__main__":
    sys.exit(main())

