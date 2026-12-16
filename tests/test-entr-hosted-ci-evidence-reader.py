#!/usr/bin/env python3
"""Test the standalone entr evidence reader without GitHub or file writes."""
import hashlib
import io
import json
from pathlib import Path
import textwrap
import types
import unittest
from unittest.mock import patch
import zipfile

wf = Path(__file__).resolve().parents[1]/".github/workflows/monterey-entr-hosted-ci-evidence-reader.yml"
py = wf.read_text().split("<<'ENTR_READER'\n",1)[1].split("\n          ENTR_READER\n",1)[0]
r = types.ModuleType("entr_reader")
exec(compile(textwrap.dedent(py),str(wf),"exec"),r.__dict__)

def evidence(relocatable=True):
    source={"status":"entr-source-prefetch-offline-cache-replayed","scope":"source-only","recipe_sha256":r.RECIPE,
            "brew_revision":r.BREW,"core_revision":r.CORE,"source_https_url":r.URL,"source_sha256":r.SOURCE,
            "source_size":22991,"url_cache_key":r.KEY,"cache_basename":r.KEY+"--entr-5.9.tar.gz",
            "fulfilled_source_cache_path_verified":True,"archive_or_release_admitted":False,"package_built_or_tested":False,
            "notice":{"path":"entr-5.9/LICENSE","license":"ISC","sha256":r.NOTICE,"size":834}}
    build={"status":"hosted-standard-entr-build-and-repour-passed","scope":"ci-only","core_revision":r.CORE,
           "brew_revision":r.BREW,"formula":"entr","version":"5.9","recipe_sha256":r.RECIPE,
           "source_sha256":r.SOURCE,"source_license":"ISC","source_notice_sha256":r.NOTICE,
           "bottle_sha256":"a"*64,"bottle_size":38291,"brew_metadata_sha256":"b"*64,
           "reported_cellar":"any_skip_relocation" if relocatable else "/opt/homebrew/Cellar",
           "standard_mach_o":{"binary_path":"bin/entr","architecture":"arm64","minimum_macos":"12.0"},
           "eligible_for_standard_local_export":relocatable,"whole_monterey_abi_verified":False,
           "monterey_native_runtime_verified":False,"legacy_named_install_verified":False,"publication_authorized":False}
    final=build|({"status":"ci-only-standard-local-candidate-verified-not-retained","standard_local_manifest_sha256":"c"*64}
                 if relocatable else {"status":"hosted-entr-standard-build-fixed-cellar-evidence-only"})
    return {"source-replay.json":source,"standard-build.json":build,"outcome.json":final}

def zip_of(data):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w") as z:
        for name,value in data.items():
            z.writestr(name,json.dumps(value))
    return out.getvalue()

class Reporter(unittest.TestCase):
    def test_two_exact_workflow_terminal_scopes(self):
        self.assertEqual(r.result(evidence()),{"category":"relocatable-local-candidate-not-retained",
                                              "bottle_sha256":"a"*64,"metadata_sha256":"b"*64})
        self.assertEqual(r.result(evidence(False))["category"],"fixed-cellar-evidence-only")

    def test_never_infers_publication_native_or_other_bytes(self):
        for file,key,value in (("outcome.json","publication_authorized",True),
                               ("standard-build.json","monterey_native_runtime_verified",True),
                               ("source-replay.json","fulfilled_source_cache_path_verified",False),
                               ("outcome.json","bottle_sha256","c"*64),
                               ("outcome.json","status","published")):
            e=evidence()
            e[file][key]=value
            with self.assertRaises(ValueError):
                r.result(e)
        e=evidence(False)
        e["standard-build.json"]["eligible_for_standard_local_export"]=True
        with self.assertRaisesRegex(ValueError,"wrong-fixed-cellar"):
            r.result(e)

    def test_exact_three_json_members_and_zip_sha(self):
        good=evidence()
        raw=zip_of(good)
        with patch.object(r,"ZIP_SIZE",len(raw)),patch.object(r,"ZIP_SHA",hashlib.sha256(raw).hexdigest()):
            self.assertEqual(r.docs(raw),good)
            with self.assertRaisesRegex(ValueError,"wrong-exact-proof-zip"):
                r.docs(b"X"+raw[1:])
        for bad in ("../bad.json","entr-5.9.arm64_monterey.bottle.tar.gz"):
            raw=zip_of(good|{bad:"not permitted"})
            with patch.object(r,"ZIP_SIZE",len(raw)),patch.object(r,"ZIP_SHA",hashlib.sha256(raw).hexdigest()):
                with self.assertRaisesRegex(ValueError,"not-an-expected"):
                    r.docs(raw)

    def test_same_run_exact_successful_source_and_build_jobs(self):
        rsrc = {"id": r.REPO_ID, "full_name": r.REPO}
        run = {"id":r.RUN,"run_attempt":1,"head_branch":r.BRANCH,"head_sha":r.HEAD,"event":"push","path":r.WORKFLOW,
               "status":"completed","conclusion":"success","repository":rsrc,"head_repository":rsrc}
        binding = {"id":r.RUN,"repository_id":r.REPO_ID,"head_repository_id":r.REPO_ID,"head_branch":r.BRANCH,"head_sha":r.HEAD}
        asset = {"id":r.ARTIFACT,"name":r.ARTIFACT_NAME,"digest":"sha256:"+r.ZIP_SHA,"size_in_bytes":r.ZIP_SIZE,"expired":False,"workflow_run":binding}
        jobs = {"total_count":2,"jobs":[{"id":n,"name":name,"run_id":r.RUN,"head_sha":r.HEAD,"head_branch":r.BRANCH,
                   "status":"completed","conclusion":"success","steps":[{"name":step,"conclusion":"success"}]} for n,name,step in (
                    (153631214280,"entr-official-source","Verify the official HTTPS source and its ISC notice"),
                    (153631329741,"entr-macos-hosted-candidate","Replay the exact original source, then use standard build and repour gates"))]}
        r.scope(run,jobs,asset)
        with self.assertRaisesRegex(ValueError,"completed-producer"):
            r.scope(run|{"run_attempt":2},jobs,asset)
        with self.assertRaisesRegex(ValueError,"owned-by-producer"):
            r.scope(run,jobs,asset|{"workflow_run":binding|{"id":9}})
        jobs["jobs"][0]["conclusion"]="failure"
        with self.assertRaisesRegex(ValueError,"required-same-run-job"):
            r.scope(run,jobs,asset)

if __name__=="__main__":
    unittest.main(verbosity=2)
