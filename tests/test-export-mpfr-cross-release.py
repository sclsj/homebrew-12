import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "export-mpfr-cross-release.py"
spec = importlib.util.spec_from_file_location("cross", SCRIPT)
cross = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cross)


class ExportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.d = Path(temp.name)
        self.out = self.d / "candidate"
        self.gmp_archive = self.d / "gmp.tar.gz"
        self.gmp_archive.write_bytes(b"known public GMP")
        self.gmp = cross.public.hash_file(self.gmp_archive)
        self.mock(patch.object(cross.mixed, "GMP_DIGEST", self.gmp))
        self.recipe = self.d / "mpfr.rb"
        self.recipe.write_text('class Mpfr < Formula\n  url "https://example.invalid/mpfr-4.2.2.tar.xz"\n'
                               '  deny_network_access!\nend\n')
        self.recipe_sha = cross.public.hash_file(self.recipe)
        self.mock(patch.dict(cross.mixed.RECIPES, {"mpfr": ("Formula/m/mpfr.rb", self.recipe_sha)}))
        run_id = cross.mixed.GMP_EVIDENCE["run_id"]
        tag = f"monterey-arm64-batch-{run_id}"
        pin = {"version": "6.3.0", "sha256": self.gmp, "dependencies": {}}
        manifest = {"schema": 1, "target": cross.public.TARGET, "run_id": run_id,
                    "core_revision": cross.mixed.REVISION, "release_root_url": cross.public.DOWNLOAD + tag,
                    "bottles": {"gmp": {**pin, "filename": "gmp-6.3.0.arm64_monterey.bottle.tar.gz",
                                        "release_recipe_sha256": "c" * 64,
                                        "source_recipe_sha256": cross.mixed.RECIPES["gmp"][1]}}}
        self.gmp_manifest = self.d / "gmp.json"
        self.gmp_manifest.write_bytes(self.encode(manifest))
        gmp_manifest_sha = cross.public.hash_file(self.gmp_manifest)
        self.mock(patch.dict(cross.mixed.GMP_EVIDENCE, {"release_manifest_sha256": gmp_manifest_sha}))
        self.evidence = {"schema": 1, "baselines": {cross.GMP_BASELINE: {"gmp": pin}}, "events": [{
            "baseline": cross.GMP_BASELINE, "label": "ci-verified", "target": cross.public.TARGET,
            "public_release": cross.public.PAGE + tag, "release_manifest_sha256": gmp_manifest_sha,
            "packages": ["gmp"]}]}
        stage_lock = {"schema": 1, "target": cross.public.TARGET, "core_revision": cross.mixed.REVISION,
                      "reuse_policy": cross.stage.POLICY, "official_dependencies": {},
                      "sources": [{**cross.mixed.GMP_EVIDENCE, "directory": "original", "bottles": {
                          "gmp": {**pin, "metadata_sha256": "a" * 64}}}]}
        tools = list(cross.mixed.HOST_TOOLS)
        plan = {"schema": 1, "status": "pilot-plan-only", "target": cross.public.TARGET,
                "core_revision": cross.mixed.REVISION, "roots": ["mpfr"], "counts": cross.mixed.TARGET_COUNTS,
                "reviewed_system_build_tools": cross.mixed.SYSTEM_REVIEW, "host_tools": tools, "jobs": [
                    {"name": "gmp", "version": "6.3.0", "action": "staged", "run_id": run_id,
                     "sha256": self.gmp, "dependencies": [], "host_tools": tools},
                    {"name": "mpfr", "version": "4.2.2", "action": "build", "dependencies": ["gmp"],
                     "host_tools": tools}]}
        payload = b"synthetic new MPFR archive bytes"
        self.mpfr = cross.public.digest(payload)
        meta = self.encode({"mpfr": {"formula": {"name": "mpfr", "pkg_version": "4.2.2"},
                                     "bottle": {"tags": {cross.public.TARGET: {
                                         "sha256": self.mpfr, "cellar": ":any",
                                         "local_filename": cross.MPFR_STEM + ".tar.gz",
                                         "filename": cross.MPFR_FILENAME}}}}})
        self.execution = {"gmp": {**pin, "action": "staged"},
                          "mpfr": {"version": "4.2.2", "action": "build", "sha256": self.mpfr,
                                   "dependencies": {"gmp": self.gmp}}}
        self.records = {"admission/staging-lock.json": self.encode(stage_lock),
                        "results/plan.json": self.encode(plan),
                        "results/" + cross.MPFR_STEM + ".tar.gz": payload,
                        "results/" + cross.MPFR_STEM + ".json": meta}
        for name, phase in (("gmp", "poured"), ("mpfr", "source"), ("mpfr", "poured")):
            self.records[f"results/{name}-{phase}-audit.json"] = self.encode({
                "formula": name, "files": [{"path": "lib.dylib"}], "errors": []})
        proof = {"schema": 1, "status": "hosted-build-use-proof-only", "target": cross.public.TARGET,
                 "core_revision": cross.mixed.REVISION, "mpfr_sha256": self.mpfr,
                 "mpfr_original_metadata_sha256": cross.public.digest(meta),
                 "mpfr_source_sha256": cross.mixed.MPFR_SOURCE,
                 "runtime_dependency_bottles": {"gmp": self.gmp},
                 "release_admitted": False, "monterey_abi_or_native_admitted": False}
        self.records["results/build-identity.json"] = self.encode(proof)
        self.records["results/mpfr-direct-dylibs.txt"] = b"\t/opt/homebrew/opt/gmp/lib/libgmp.10.dylib (compatibility version)\n"
        self.records["results/mpfr-gmp-dyld.txt"] = (
            b"dyld[12]: loaded /opt/homebrew/Cellar/gmp/6.3.0/lib/libgmp.10.dylib\n"
            b"dyld[12]: loaded /opt/homebrew/Cellar/mpfr/4.2.2/lib/libmpfr.6.dylib\n")
        self.records["results/mpfr-gmp-smoke.txt"] = b"MPFR 4.2.2; GMP 6.3.0\n"
        self.run = {"id": cross.PROOF_RUN, "head_sha": cross.PROOF_HEAD, "status": "completed",
                    "conclusion": "success", "path": cross.PROOF_WORKFLOW,
                    "repository": {"full_name": cross.stage.REPO},
                    "head_repository": {"full_name": cross.stage.REPO}}

    def mock(self, obj):
        self.addCleanup(obj.stop)
        return obj.start()

    @staticmethod
    def encode(data):
        return json.dumps(data).encode()

    def run_export(self):
        origin = self.d / "original.zip"
        self.records["results/execution.json"] = self.encode(self.execution)
        with zipfile.ZipFile(origin, "w") as z:
            for path, data in self.records.items():
                z.writestr(path, data)
        digest = cross.public.hash_file(origin)
        artifact = {"id": cross.PROOF_ARTIFACT_ID, "name": cross.PROOF_ARTIFACT_NAME,
                    "digest": "sha256:" + digest,
                    "workflow_run": {"id": cross.PROOF_RUN, "head_sha": cross.PROOF_HEAD}}
        with patch.object(cross, "PROOF_ARTIFACT_SHA", digest):
            return cross.export(origin, self.run, artifact, self.evidence, self.gmp_manifest,
                                self.gmp_archive, self.recipe, self.out)

    def test_emits_only_new_bottle_and_independent_pinned_dependency_reference(self):
        result = self.run_export()
        self.assertEqual(result["new_bottles"]["mpfr"]["sha256"], self.mpfr)
        self.assertEqual(result["new_bottles"]["mpfr"]["dependencies"], {"gmp": self.gmp})
        self.assertEqual(result["existing_public_dependencies_not_rebundled"]["gmp"]["sha256"], self.gmp)
        self.assertFalse(result["release_admitted"])
        files = {p.relative_to(self.out).as_posix() for p in self.out.rglob("*") if p.is_file()}
        self.assertEqual(files, {"candidate.json", "bottles/" + cross.MPFR_FILENAME,
                                 "recipes/Formula/m/mpfr.rb"})

    def test_rejects_dependency_hash_drift(self):
        self.execution["mpfr"]["dependencies"]["gmp"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "exact staged GMP"):
            self.run_export()
        self.assertFalse(self.out.exists())

    def test_rejects_independent_public_gmp_and_manifest_mismatch(self):
        self.gmp_archive.write_bytes(b"unrelated public bytes")
        with self.assertRaisesRegex(ValueError, "incorrect bytes"):
            self.run_export()
        self.gmp_archive.write_bytes(b"known public GMP")
        self.gmp_manifest.write_bytes(self.gmp_manifest.read_bytes() + b" ")
        with self.assertRaisesRegex(ValueError, "manifest hash mismatch"):
            self.run_export()

    def test_rejects_unproven_link_or_partial_run(self):
        self.records["results/mpfr-gmp-dyld.txt"] = b"/opt/homebrew/Cellar/gmp/6.2.1/lib/libgmp.10.dylib"
        with self.assertRaisesRegex(ValueError, "Missing exact GMP linkage"):
            self.run_export()
        self.run["conclusion"] = "failure"
        with self.assertRaisesRegex(ValueError, "completed successful"):
            self.run_export()


if __name__ == "__main__":
    unittest.main()
