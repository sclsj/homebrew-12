#!/usr/bin/env python3
import copy
import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

s = importlib.util.spec_from_file_location("pack", Path(__file__).resolve().parents[1]/"scripts/package-fixed-chibi-scheme.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


def encoded(obj):
    return json.dumps(obj).encode()


class PackageTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.origin=self.root/"recreated"
        original=self.origin/"original-materials"
        original.mkdir(parents=True)
        (self.origin/"serve").mkdir()
        self.bottle=b"synthetic exact original bottle bytes"
        self.source=b"synthetic chibi source bytes"
        self.copying=b"synthetic full COPYING"
        self.meta=b"synthetic raw Brew metadata never public"
        self.upstream=(b'class ChibiScheme < Formula\n  bottle do\n    sha256 arm64_sonoma: "irrelevant"\n'
                       b'  end\n\n  deny_network_access!\n  test do\n    assert true\n  end\nend\n')
        def patches(x):
            x.start()
            self.addCleanup(x.stop)
        patches(patch.dict(m.proof.APPROVED,archive_sha256=m.p.digest(self.bottle),metadata_sha256=m.p.digest(self.meta)))
        for key,data in (("RECIPE_SHA",self.upstream),("SOURCE_SHA",self.source),("COPYING_SHA",self.copying)):
            patches(patch.object(m.c,key,m.p.digest(data)))
        self.tested=self.upstream.replace(b'\n  bottle do\n    sha256 arm64_sonoma: "irrelevant"\n  end\n', b'\n')
        stanza=(f'  bottle do\n    root_url "{m.proof.ROOT}"\n    sha256 cellar: "{m.d.CELLAR}", '
                f'{m.d.TARGET}: "{m.proof.APPROVED["archive_sha256"]}"\n  end\n\n').encode()
        self.tested=self.tested.replace(b"  deny_network_access!",stanza+b"  deny_network_access!")
        self.render={"synthetic":"same input reconstruction"}
        (self.origin/"layout-proof.json").write_bytes(encoded(self.render))
        (self.origin/"chibi-scheme.rb").write_bytes(self.tested)
        (self.origin/"serve"/m.BOTTLE).write_bytes(self.bottle)
        for k,v in ((m.META,self.meta),(m.SOURCE,self.source),("COPYING.txt",self.copying),("original-chibi-scheme.rb",self.upstream)):
            (original/k).write_bytes(v)

    def test_route_only_and_fixed_cellar_not_relocatable(self):
        self.assertEqual(m.recipe_route(self.upstream,self.tested),self.tested.replace(m.proof.ROOT.encode(),m.ROOT.encode()))
        for altered in (self.tested.replace(b"assert true",b"assert false"),
                        self.tested.replace(m.d.CELLAR.encode(),b"/tmp/Cellar"),
                        self.tested.replace(b'cellar: "/opt/homebrew/Cellar"',b"cellar: :any")):
            with self.assertRaisesRegex(ValueError,"changed more than"):
                m.recipe_route(self.upstream,altered)

    def test_assemble_only_redistributable_asset_list_and_ok_sha(self):
        out=self.root/"out"
        result=m.assemble(out,self.origin,{"receipt.json":"a"*64})
        self.assertEqual(result["bottles"][m.c.FORMULA]["bottle_constraints"],m.CONSTRAINTS)
        self.assertFalse(result["verification"]["native_runtime_verified"])
        self.assertFalse(result["verification"]["publication_authorized_by_this_artifact"])
        self.assertEqual({f.name for f in (out/"assets").iterdir()},m.PUBLISHABLE_CANDIDATE_FILENAMES_ONLY)
        self.assertEqual((out/"private"/m.META).read_bytes(),self.meta)
        self.assertEqual((out/"assets"/m.BOTTLE).read_bytes(),self.bottle)
        for line in (out/"assets"/"SHA256SUMS").read_text().splitlines():
            sha,name=line.split("  ")
            self.assertEqual(m.p.hash_file(out/"assets"/name),sha)

    def api_in(self,z):
        pin=copy.deepcopy(m.RUNS["legacy_proof"])
        pin.update(size=z.stat().st_size,sha256=m.p.hash_file(z))
        repo={"id":m.REPO_ID,"full_name":m.REPO}
        run={"id":pin["id"],"status":"completed","conclusion":"success","head_sha":pin["head"],
             "path":pin["workflow"],"workflow_id":pin["workflow_id"],"run_attempt":1,"event":"push","head_branch":pin["branch"],
             "repository":repo,"head_repository":repo}
        arun={"id":pin["id"],"head_sha":pin["head"],"head_branch":pin["branch"],"repository_id":m.REPO_ID,"head_repository_id":m.REPO_ID}
        artifact={"id":pin["artifact"],"name":pin["artifact_name"],"digest":"sha256:"+pin["sha256"],"expired":False,
                  "size_in_bytes":pin["size"],"workflow_run":arun}
        jobs={"total_count":2,"jobs":[{"id":int(k),"name":v[0],"run_id":pin["id"],"run_attempt":1,"head_sha":pin["head"],
               "status":"completed","conclusion":"success","steps":[{"name":step,"status":"completed","conclusion":"success"}
               for step in v[1:]]} for k,v in pin["jobs"].items()]}
        return pin,run,artifact,jobs

    def test_exact_success_job_step_attempt_and_zip_drift(self):
        z=self.root/"inputs.zip"
        z.write_bytes(b"sealed synthetic transport")
        pin,run,artifact,jobs=self.api_in(z)
        for i,key,val,err in ((0,"run_attempt",2,"workflow/attempt"), (1,"expired",True,"Registry"),
                              (2,"run_attempt",2,"attempt or completion"),(3,"conclusion","failure","checkpoint step")):
            a,b,c=copy.deepcopy((run,artifact,jobs))
            (a,b,c["jobs"][0],c["jobs"][0]["steps"][0])[i][key]=val
            with self.subTest(err=err), self.assertRaisesRegex(ValueError,err):
                m.verify_origin(pin,a,b,c,z)
        m.verify_origin(pin,run,artifact,jobs,z)
        z.write_bytes(b"replaced synthetic transport")
        with self.assertRaisesRegex(ValueError,"Registry"):
            m.verify_origin(pin,run,artifact,jobs,z)

    def evidence(self):
        proof=m.proof
        qs=m.proof.APPROVED["archive_sha256"]
        shared={"formula":m.c.FORMULA,"version":m.c.VERSION,"archive_sha256":qs,
                "url":proof.URL,"metadata_cellar":m.d.CELLAR}
        controls={role:{**shared,"prefix":pref,"cellar":cell,"bottle_eligible":m.CONTROLS[role]}
                  for role,pref,cell in (("standard",m.d.PREFIX,m.d.CELLAR),("wrong-prefix","/tmp/wrong",m.d.CELLAR),
                    ("wrong-cellar",m.d.PREFIX,"/tmp/alternate/Cellar"),("wrong-both","/tmp/alternate","/tmp/alternate/Cellar"))}
        result={"status":"hosted-fixed-chibi-legacy-pour-and-negative-selection-proof-only","bottle_sha256":qs,
                "original_metadata_sha256":proof.APPROVED["metadata_sha256"],"publication_admitted":False,
                "monterey_abi_verified":False,"native_runtime_verified":False}
        info={"formulae":[{"name":m.c.FORMULA,"versions":{"stable":m.c.VERSION},"revision":0,"dependencies":[],
              "recommended_dependencies":[],"bottle":{"stable":{"root_url":proof.ROOT,"files":{
              m.d.TARGET:{"url":proof.URL,"sha256":qs,"cellar":m.d.CELLAR}}}}}]}
        receipt={"poured_from_bottle":True,"runtime_dependencies":[],"loaded_from_api":False,
                 "installed_on_request":True,"installed_as_dependency":False}
        evidence={"render.json":encoded(self.render),"result.json":encoded(result),"selection-results.json":encoded(controls),
                  "info.json":encoded(info),"receipt.json":encoded(receipt),"http.log":f'"GET /{m.BOTTLE} HTTP/1.1" 200'.encode(),
                  "install.log":b"Normal named installation synthetic fixture",
                  "macho.json":encoded({"formula":m.c.FORMULA,"files":[{"synthetic":"yes"}],"errors":[]}),
                  "runtime.txt":b"0123456789","dyld.log":b"dyld: /opt/homebrew/opt/chibi-scheme/lib/libchibi-scheme.0.12.0.dylib",
                  "formula-test.log":b"==> Testing chibi-scheme","before.txt":b"x 1\n",
                  "after.txt":b"chibi-scheme 0.12\nx 1\n","hosted-tested-chibi-scheme.rb":self.tested,
                  **{r+".json":encoded(f) for r,f in controls.items()}}
        for k in ("original-chibi-scheme.rb",m.SOURCE,m.META,"COPYING.txt"):
            evidence["original-materials/"+k]=(self.origin/"original-materials"/k).read_bytes()
        return evidence

    def write_evidence(self,docs):
        z=self.root/"proof.zip"
        with zipfile.ZipFile(z,"w") as f:
            for k,v in docs.items():
                f.writestr(k,v)
        return z

    def test_proof_materials_positive_and_negative_original_selector_controls(self):
        good=self.evidence()
        z=self.write_evidence(good)
        expected=m.verify_evidence(z,self.origin,self.root)
        self.assertEqual(expected["receipt.json"],m.p.digest(good["receipt.json"]))
        for key,bad,err in (
            ("wrong-cellar.json",good["wrong-cellar.json"].replace(b"false",b"true"),"decision"),
            ("wrong-prefix.json",good["wrong-both.json"],"independently exercise"),
            ("receipt.json",good["receipt.json"].replace(b'"poured_from_bottle": true',b'"poured_from_bottle": false'),"ordinary fixed"),
            ("original-materials/"+m.META,b"foreign metadata","materials"),
            ("after.txt",good["after.txt"]+b"ambient 9","inventory")):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError,err):
                m.verify_evidence(self.write_evidence({**good,key:bad}),self.origin,self.root)

    def test_public_lock_is_exact_pinned_two_origins(self):
        loc=Path(__file__).resolve().parents[1]/"locks/chibi-scheme-fixed-package-reviewed.json"
        self.assertEqual(m.d.record(loc)["anchors"],m.RUNS)
        self.assertEqual(m.d.record(loc)["candidate_release_tag"],m.RELEASE_TAG)


if __name__ == "__main__":
    unittest.main()
