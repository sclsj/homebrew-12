#!/usr/bin/env python3
import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

root = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("entr_candidate", root/"scripts/check-entr-source-built-candidate.py")
lane = importlib.util.module_from_spec(s)
s.loader.exec_module(lane)
lock = json.loads((root/"locks/entr-source-hosted-candidate.json").read_text())
archive_sha = "a"*64

def plan_fixture():
    return {"schema":1,"target":"arm64_monterey","status":"pilot-plan-only","core_revision":lane.CORE,
            "counts":{"build":1,"staged":0,"official":0},"roots":["entr"],"host_tools":[],
            "jobs":[{"action":"build","name":"entr","version":"5.9","dependencies":[],"host_tools":[]}]}

def source_fixture():
    return {"status":"entr-source-prefetch-offline-cache-replayed","scope":"source-only",
            "recipe_sha256":lane.RECIPE_SHA,"brew_revision":lane.BREW,"core_revision":lane.CORE,
            "source_https_url":lane.URL,"source_sha256":lane.SOURCE_SHA,"source_size":22991,
            "url_cache_key":lane.CACHE_SHA,"cache_basename":lane.CACHE_SHA+"--entr-5.9.tar.gz",
            "fulfilled_source_cache_path_verified":True,"archive_or_release_admitted":False,"package_built_or_tested":False,
            "notice":{"path":"entr-5.9/LICENSE", "license":"ISC","sha256":lane.ISC_NOTICE_SHA,"size":834}}

def metadata(cellar=":any_skip_relocation"):
    return {"entr":{"formula":{"name":"entr","pkg_version":"5.9","tap_git_revision":lane.CORE,
                               "tap_git_path":lane.RECIPE_PATH,"license":"ISC"},
                    "bottle":{"rebuild":0,"cellar":cellar,"tags":{"arm64_monterey":{
                        "sha256":archive_sha,"local_filename":lane.STEM+".tar.gz",
                        "tab":{"runtime_dependencies":[]},"path_exec_files":["bin/entr"],
                        "all_files":["bin/entr","LICENSE","INSTALL_RECEIPT.json"]}}}}}

def audit_fixture():
    return {"formula":"entr","errors":[],"files":[{"path":"bin/entr","architectures":["arm64"],
            "build":"cmd LC_BUILD_VERSION\n platform MACOS\n    minos 12.0\n"}]}

class Candidate(unittest.TestCase):
    def test_exact_source_gate_and_no_borrowed_evidence(self):
        lane.source_proof(source_fixture())
        for change in ({"source_https_url":"http://other"}, {"source_sha256":"0"*64},
                       {"fulfilled_source_cache_path_verified":False}, {"package_built_or_tested":True},
                       {"cache_basename":"entr.tar.gz"}, {"archive_or_release_admitted":True}):
            with self.assertRaisesRegex(ValueError,"source-only"):
                lane.source_proof(source_fixture() | change)

    def test_entr_leaf_is_the_only_scope(self):
        lane.plan_scope(plan_fixture(),lock)
        for change in ({"action":"staged"},{"action":"official"},{"name":"other"},
                       {"dependencies":["sqlite"]},{"host_tools":["pkgconf"]}):
            plan = plan_fixture()
            plan["jobs"][0].update(change)
            with self.assertRaisesRegex(ValueError,"exact-source-build-plan"):
                lane.plan_scope(plan,lock)
        bad = copy.deepcopy(lock)
        bad["sources"] = [{"run_id":1}]
        with self.assertRaisesRegex(ValueError,"wrong-entr-only-source-build-lock"):
            lane.plan_scope(plan_fixture(),bad)

    def test_original_bottle_binding_and_fixed_cellar_partition(self):
        self.assertEqual(lane.bottle_meta(metadata(),archive_sha),"any_skip_relocation")
        self.assertEqual(lane.bottle_meta(metadata("any"),archive_sha),"any")
        self.assertEqual(lane.bottle_meta(metadata(lane.FIXED),archive_sha),lane.FIXED)
        with self.assertRaisesRegex(ValueError,"unsupported-bottle-cellar"):
            lane.bottle_meta(metadata("/another/prefix"),archive_sha)
        for change in ({"sha256":"b"*64},{"tab":{"runtime_dependencies":[{"full_name":"evil"}]}},
                       {"path_exec_files":["bin/entr","bin/another"]}):
            changed = metadata()
            changed["entr"]["bottle"]["tags"]["arm64_monterey"].update(change)
            with self.assertRaisesRegex(ValueError,"bad|wrong-bottle"):
                lane.bottle_meta(changed,archive_sha)
        changed = metadata()
        changed["entr"]["bottle"]["tags"]["arm64_monterey"]["cellar"]=lane.FIXED
        with self.assertRaisesRegex(ValueError,"conflicting-bottle-cellar"):
            lane.bottle_meta(changed,archive_sha)
        with self.assertRaisesRegex(ValueError,"not-eligible"):
            lane.exported({"eligible_for_standard_local_export":False}, Path("/unused"), 1)

    def test_both_standard_mach_o_audits_must_be_scoped(self):
        self.assertEqual(lane.audited_entr(audit_fixture())["minimum_macos"],"12.0")
        for overrides in ({"architectures":["x86_64"]},{"path":"bin/different"},
                          {"build":"platform MACOS\n minos 13.1\n"},
                          {"build":"platform IOS\n minos 12.0\n"}):
            audit = audit_fixture()
            audit["files"][0].update(overrides)
            with self.assertRaisesRegex(ValueError,"wrong-standard-mach-o"):
                lane.audited_entr(audit)
        with self.assertRaisesRegex(ValueError,"standard-mach-o-audit-not-exact"):
            lane.audited_entr(audit_fixture() | {"errors":["unexpected LC_RPATH"]})

    def test_whole_postcheck_distinguishes_fresh_build_pour_and_fixed_cellar(self):
        def run(d, digest=archive_sha):
            def full_hash(p, cap=0):
                return (digest if p.name.endswith(".tar.gz") else
                        lane.RECIPE_SHA if p.name=="entr.rb" else "c"*64), b"fixture"
            with patch.object(lane,"read",side_effect=lambda p:d[p.name]), patch.object(lane,"file_digest",side_effect=full_hash):
                return lane.built(Path("/batch"),Path("/lock.json"),Path("/prefetch.json"),Path("/after.json"),
                                  Path("/receipt.json"),Path("/entr.rb"))
        good = {"prefetch.json":source_fixture(),"after.json":source_fixture(),"lock.json":lock,"plan.json":plan_fixture(),
                "execution.json":{"entr":{"version":"5.9","action":"build","sha256":archive_sha,"dependencies":{}}},
                lane.STEM+".json":metadata(),"receipt.json":{"poured_from_bottle":True,"runtime_dependencies":[]},
                "entr-source-audit.json":audit_fixture(),"entr-poured-audit.json":audit_fixture()}
        passed = run(good)
        self.assertTrue(passed["eligible_for_standard_local_export"])
        self.assertFalse(passed["publication_authorized"])
        self.assertFalse(passed["monterey_native_runtime_verified"])
        self.assertFalse(run(good | {lane.STEM+".json":metadata(lane.FIXED)})["eligible_for_standard_local_export"])
        with self.assertRaisesRegex(ValueError,"bad-normal-pour"):
            run(good | {"receipt.json":{"poured_from_bottle":False,"runtime_dependencies":[]}})
        with self.assertRaisesRegex(ValueError,"source-only"):
            run(good | {"after.json":source_fixture() | {"source_sha256":"c"*64}})
        with self.assertRaisesRegex(ValueError,"original-bottle-sha"):
            run(good,digest="e"*64)

    def test_standard_export_cannot_substitute_archive_or_recipe(self):
        root = Path("/disposable-candidate")
        assets = root/"assets"
        run = 123
        result = {"eligible_for_standard_local_export":True,"bottle_sha256":archive_sha}
        recipe_sha = "d"*64
        manifest = {"schema":1,"status":"ci-only-candidate-layout","target":"arm64_monterey",
                    "core_revision":lane.CORE,"run_id":run,
                    "release_root_url":f"https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-batch-{run}",
                    "bottles":{"entr":{"version":"5.9","filename":lane.PUBLIC_NAME,"sha256":archive_sha,
                                       "dependencies":{},"source_recipe_sha256":lane.RECIPE_SHA,
                                       "release_recipe_sha256":recipe_sha}}}
        inputs = [assets/n for n in (lane.PUBLIC_NAME,"manifest.json","SHA256SUMS")]
        def hash_stub(path, cap=0):
            if path.name == lane.PUBLIC_NAME:
                return archive_sha,b""
            if path.name == "entr.rb":
                return recipe_sha,b""
            if path.name == "SHA256SUMS":
                return "e"*64,f"{archive_sha}  {lane.PUBLIC_NAME}\n".encode()
            return "e"*64,b""
        with patch.object(type(assets),"iterdir",return_value=inputs), \
             patch.object(lane,"read",return_value=manifest), patch.object(lane,"file_digest",side_effect=hash_stub):
            self.assertEqual(lane.exported(result,root,run)["status"],
                             "ci-only-standard-local-candidate-verified-not-retained")
            with self.assertRaisesRegex(ValueError,"wrong-standard-local-candidate-manifest"):
                lane.exported(result,root,run+1)
            with self.assertRaisesRegex(ValueError,"identity"):
                lane.exported(result|{"bottle_sha256":"f"*64},root,run)
            manifest["bottles"]["entr"]["release_recipe_sha256"] = "f"*64
            with self.assertRaisesRegex(ValueError,"local-candidate-bytes"):
                lane.exported(result,root,run)

if __name__ == "__main__":
    unittest.main(verbosity=2)
