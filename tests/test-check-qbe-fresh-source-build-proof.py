import gzip
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec=importlib.util.spec_from_file_location("build",Path(__file__).resolve().parents[1]/"scripts/check-qbe-fresh-source-build-proof.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
r=m.source


class Qbe(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(); self.addCleanup(d.cleanup); self.work=Path(d.name).resolve()
        self.archive=self.work/(m.STEM+".tar.gz")
        self.archive.write_bytes(gzip.compress(b"mock archive for digest-only fixture"))
        self.digest=r.sha(self.archive.read_bytes())
        self.tag={"filename":self.archive.name,"local_filename":self.archive.name,"sha256":self.digest,"cellar":":any"}
        f={"name":"qbe","pkg_version":"1.3","tap_git_path":r.QBE["recipe_path"],
           "tap_git_revision":r.CORE,"tap_git_remote":"https://github.com/sclsj/homebrew-core.git",
           "path":"Library/Taps/homebrew/homebrew-core/"+r.QBE["recipe_path"]}
        self.meta={"qbe":{"formula":f,"bottle":{"tags":{m.TARGET:self.tag},"rebuild":0}}}
        self.put(m.STEM+".json",self.meta)
        self.plan={"schema":1,"status":"pilot-plan-only","target":m.TARGET,"core_revision":r.CORE,"roots":["qbe"],
                   "host_tools":[],"reviewed_system_build_tools":{},"counts":{"build":1,"official":0,"staged":0},
                   "jobs":[{"name":"qbe","version":"1.3","action":"build","dependencies":[],"host_tools":[]}]}
        self.put("plan.json",self.plan)
        self.put("execution.json",{"qbe":{"action":"build","version":"1.3","sha256":self.digest,"dependencies":{}}})
        self.receipt={"poured_from_bottle":True,"runtime_dependencies":[],"loaded_from_api":False,
                      "source":{"tap":"homebrew/core","versions":{"stable":"1.3"}}}
        self.put("receipt",self.receipt)
        for name in ("source","poured"):
            self.put(f"qbe-{name}-audit.json",{"formula":"qbe","files":["fake"],"errors":[]})

    def put(self,name,value):
        (self.work/name).write_text(json.dumps(value))

    def test_exact_modern_bottle_is_proof_only(self):
        proof=m.outcome(self.work,self.work/"receipt")
        self.assertEqual(proof["archive_sha256"],self.digest)
        for key in ("publication_admitted","retained","ordinary_named_legacy_pour_verified","monterey_abi_verified","native_runtime_verified"):
            self.assertFalse(proof[key])

    def test_altered_or_contaminated_bottle_rejected(self):
        self.archive.write_bytes(self.archive.read_bytes()+b"different")
        with self.assertRaisesRegex(ValueError,"identity"):
            m.outcome(self.work,self.work/"receipt")
        (self.work/"entr--x.bottle.tar.gz").write_text("foreign artifact")
        with self.assertRaisesRegex(ValueError,"exact-one"):
            m.outcome(self.work,self.work/"receipt")

    def test_source_fallback_runtime_deps_or_unknown_cellar_rejected(self):
        self.receipt["poured_from_bottle"]=False
        self.put("receipt",self.receipt)
        with self.assertRaisesRegex(ValueError,"repour"):
            m.outcome(self.work,self.work/"receipt")
        self.receipt.update(poured_from_bottle=True,runtime_dependencies=["other"])
        self.put("receipt",self.receipt)
        with self.assertRaisesRegex(ValueError,"repour"):
            m.outcome(self.work,self.work/"receipt")
        self.tag["cellar"]="/tmp/wrong/Cellar"
        with self.assertRaisesRegex(ValueError,"unreviewed"):
            m.label(self.meta,self.digest)

    def test_no_stage_or_extra_runtime_graph(self):
        self.plan["jobs"][0]["action"]="official"
        with self.assertRaisesRegex(ValueError,"plan"):
            m.validate_plan(self.plan)
        self.plan["jobs"][0].update(action="build",dependencies=["other"])
        with self.assertRaisesRegex(ValueError,"plan"):
            m.validate_plan(self.plan)

    def test_rejects_stale_replay_or_changed_post_build_source(self):
        cache=self.work/"cache"
        cache.mkdir()
        target=r.cache_path(cache,r.QBE)
        target.parent.mkdir()
        target.write_bytes(b"synthetic source for binding test")
        run={"run_id":49867847479,"run_attempt":2}
        digest=r.sha(target.read_bytes())
        (self.work/"fetch.log").write_text(f"==> Download locations\n{target}\n")
        with patch.object(r,"scope",return_value=(r.QBE,"a"*64)), patch.object(r,"identity",return_value=run), \
             patch.object(r,"verify_recipe"), patch.object(r,"check_archive"), \
             patch.dict(r.QBE,{"archive_sha256":digest}):
            binding=r.provenance(r.QBE,"a"*64,run)
            pre=r.pre_replay(cache,r.QBE,str(target),binding)
            replay=r.post_replay(cache,r.QBE,str(target),binding,pre,(self.work/"fetch.log").read_bytes())
            self.put("pre-build-source.json",pre)
            self.put("post-build-source.json",pre)
            self.put("replay-proof.json",replay)
            args=(self.work,cache,self.archive,self.archive)
            self.assertEqual(m.source_chain(*args)["post_build_source_sha256"],digest)
            self.put("replay-proof.json",{**replay,"binding":{**binding,"identity":{**run,"run_attempt":1}}})
            with self.assertRaisesRegex(ValueError,"same-run"):
                m.source_chain(*args)
            self.put("replay-proof.json",replay)
            self.put("post-build-source.json",{**pre,"source_sha256":"f"*64})
            with self.assertRaisesRegex(ValueError,"pre-post"):
                m.source_chain(*args)

    def test_source_only_identity_does_not_validate_for_build_and_vice_versa(self):
        env={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":r.REPO,
             "GITHUB_REF":r.BUILD_BRANCH,"GITHUB_WORKFLOW_REF":f"{r.REPO}/{r.BUILD_WORKFLOW}@{r.BUILD_BRANCH}",
             "GITHUB_SHA":"a"*40,"GITHUB_WORKFLOW_SHA":"a"*40,"GITHUB_RUN_ID":"49867847479","GITHUB_RUN_ATTEMPT":"1"}
        with patch.object(r.platform,"system",return_value="Darwin"), patch.object(r.platform,"machine",return_value="arm64"):
            self.assertEqual(r.identity(r.QBE,env,{("Darwin","arm64")},build_proof=True)["run_attempt"],1)
            with self.assertRaisesRegex(ValueError,"not-exact"):
                r.identity(r.QBE,env,{("Darwin","arm64")})
            env["GITHUB_REF"]=r.QBE["branch"]
            with self.assertRaisesRegex(ValueError,"not-exact"):
                r.identity(r.QBE,env,{("Darwin","arm64")},build_proof=True)


if __name__=="__main__":
    unittest.main()
