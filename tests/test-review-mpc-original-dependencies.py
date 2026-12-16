#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).absolute().parents[1]


def load(path):
    s = importlib.util.spec_from_file_location("mod", path)
    mod = importlib.util.module_from_spec(s)
    s.loader.exec_module(mod)
    return mod


m = load(ROOT / "scripts/review-mpc-original-dependencies.py")
fixture = load(ROOT / "tests/test-export-mpfr-cross-release.py")
fixture.cross = m.x


class OriginalIntake(unittest.TestCase):
    def setUp(self):
        self.f = fixture.ExportTest()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.root = self.f.d
        self.args = SimpleNamespace(output=self.root / "review", mpfr_baseline="mpfr-published",
                                    evidence=self.root / "evidence.json")
        self.urls = {}
        self.mpfr_execution = self.f.execution
        self.gmp_pins = self.f.evidence["baselines"][m.x.GMP_BASELINE]["gmp"]
        g = m.read(self.f.gmp_manifest)
        g["status"] = "ci-only-candidate-layout"
        g_file = self.encode(g)
        self.f.evidence["events"][0]["release_manifest_sha256"] = m.public.digest(g_file)
        m.mixed.GMP_EVIDENCE["release_manifest_sha256"] = m.public.digest(g_file)
        gmp_name = "gmp--6.3.0.arm64_monterey.bottle"
        self.raw_gmp_json = b'  ' + self.encode({"gmp": {"formula": {"name": "gmp", "pkg_version": "6.3.0"},
            "bottle": {"tags": {m.public.TARGET: {"sha256": self.f.gmp, "cellar": ":any",
                                                "local_filename": gmp_name + ".tar.gz"}}}}}) + b'\n'
        plan = {"schema": 1, "target": m.public.TARGET, "status": "pilot-plan-only", "core_revision": m.mixed.REVISION,
                "counts": {"build": 1, "official": 0, "staged": 0}, "jobs": [
                {"name": "gmp", "version": "6.3.0", "action": "build", "dependencies": []}]}
        gmp_raw = self.f.gmp_archive.read_bytes()
        self.gmp_members = {"results/plan.json": self.encode(plan),
                            "results/execution.json": self.encode({"gmp": {**self.gmp_pins, "action": "build"}}),
                            "release-layout/assets/manifest.json": g_file,
                            "results/" + gmp_name + ".json": self.raw_gmp_json,
                            "results/" + gmp_name + ".tar.gz": gmp_raw}
        self.urls[g["release_root_url"] + "/manifest.json"] = g_file
        self.urls[g["release_root_url"] + "/" + g["bottles"]["gmp"]["filename"]] = gmp_raw
        gmp_permalink = m.c.exact_external({"baseline": m.x.GMP_BASELINE,
            "tag": g["release_root_url"].split("/")[-1], "manifest_sha256": m.public.digest(g_file),
            "root": g["release_root_url"]}, g["bottles"]["gmp"])
        mpfr_pin = {k: self.mpfr_execution["mpfr"][k] for k in ("version", "sha256", "dependencies")}
        mpfr_pin["dependencies"] = dict(mpfr_pin["dependencies"])
        self.mpfr_manifest = {"schema": 1, "status": "ci-only-candidate-layout", "target": m.public.TARGET,
            "run_id": m.x.PROOF_RUN, "core_revision": m.mixed.REVISION, "release_root_url": m.x.EXPECTED_ROOT,
            "external_dependencies": {"gmp": gmp_permalink}, "bottles": {"mpfr": {
                **mpfr_pin, "filename": m.x.MPFR_FILENAME, "release_recipe_sha256": "4"*64,
                "source_recipe_sha256": m.mixed.RECIPES["mpfr"][1]}}}
        self.f.evidence["baselines"][self.args.mpfr_baseline] = {"mpfr": mpfr_pin}
        self.f.evidence["events"].append({"baseline": self.args.mpfr_baseline, "target": m.public.TARGET,
            "label": "ci-verified", "public_release": m.public.PAGE + m.MPFR_TAG, "packages": ["mpfr"]})
        self.raw_mpfr = self.f.records["results/" + m.x.MPFR_STEM + ".tar.gz"]
        self.raw_mpfr_json = self.f.records["results/" + m.x.MPFR_STEM + ".json"]

    @staticmethod
    def encode(data):
        return json.dumps(data).encode()

    def artifact(self, prefix, run_id, head, path, artifact_id, name, records, runs_failed=False):
        archive = self.root / f"{prefix}.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for name_in_zip, buf in records.items():
                z.writestr(name_in_zip, buf)
        sha = m.public.hash_file(archive)
        repo = {"full_name": m.strict.REPO}
        run = {"id": run_id, "head_sha": head, "status": "completed", "conclusion": "failure" if runs_failed else "success",
               "path": path, "repository": repo, "head_repository": repo}
        artifact = {"id": artifact_id, "name": name, "expired": False, "digest": "sha256:" + sha,
                    "workflow_run": {"id": run_id, "head_sha": head}}
        for key, data in (("run", run), ("artifact", artifact)):
            f = self.root / f"{prefix}-{key}.json"
            f.write_bytes(self.encode(data))
            setattr(self.args, f"{prefix}_{key}", f)
        setattr(self.args, prefix + "_zip", archive)
        return sha

    def execute(self, *, lock_meta=None, mpfr_failed=False, missing_public=False, bad_public_bytes=False):
        raw_manifest = self.encode(self.mpfr_manifest)
        sha = m.public.digest(raw_manifest)
        if missing_public:
            self.f.evidence["events"].pop()
        else:
            self.f.evidence["events"][1]["release_manifest_sha256"] = sha
        self.args.evidence.write_bytes(self.encode(self.f.evidence))
        self.urls[m.x.EXPECTED_ROOT + "/manifest.json"] = raw_manifest
        self.urls[m.x.EXPECTED_ROOT + "/" + m.x.MPFR_FILENAME] = b"wrong independent blob" if bad_public_bytes else self.raw_mpfr
        g = m.mixed.GMP_EVIDENCE
        g["artifact_sha256"] = self.artifact("gmp", g["run_id"], g["workflow_head"], m.GMP_PATH,
                                            g["artifact_id"], m.GMP_ARTIFACT_NAME, self.gmp_members)
        lock = {"schema": 1, "target": m.public.TARGET, "core_revision": m.mixed.REVISION,
                "stage": "reviewed-published-ci-reuse", "reuse_policy": m.strict.POLICY, "official_dependencies": {},
                "sources": [{**g, "directory": "original", "bottles": {"gmp": {**self.gmp_pins,
                    "metadata_sha256": m.public.digest(self.raw_gmp_json) if lock_meta is None else lock_meta}}}]}
        self.f.records["admission/staging-lock.json"] = self.encode(lock)
        self.f.records["results/execution.json"] = self.encode(self.mpfr_execution)
        mpfr_sha = self.artifact("mpfr", m.x.PROOF_RUN, m.x.PROOF_HEAD, m.x.PROOF_WORKFLOW,
                                 m.x.PROOF_ARTIFACT_ID, m.x.PROOF_ARTIFACT_NAME, self.f.records, mpfr_failed)
        def fetch(url, dest, limit):
            dest.write_bytes(self.urls[url])
        with patch.object(m, "MPFR_MANIFEST", sha), patch.object(m.x, "PROOF_ARTIFACT_SHA", mpfr_sha):
            return m.review(self.args, fetch=fetch)

    def test_exact_dual_artifacts_and_public_chain_preserve_untouched_json(self):
        report = self.execute()
        self.assertEqual(report["runtime_order"], ["gmp", "mpfr"])
        self.assertFalse(report["executor_staging_admitted"])
        self.assertFalse((self.args.output / "staging-lock.json").exists())
        for n, raw in (("gmp", self.raw_gmp_json), ("mpfr", self.raw_mpfr_json)):
            row = report["bottles"][n]
            self.assertEqual((self.args.output / row["original_metadata"]).read_bytes(), raw)
            self.assertEqual(row["original_metadata_sha256"], m.public.digest(raw))
        self.assertNotEqual(report["bottles"]["mpfr"]["original_artifact"]["artifact_id"],
                            report["bottles"]["gmp"]["original_artifact"]["artifact_id"])

    def test_exact_gmp_metadata_receipt_must_match_original_name_and_hash(self):
        with self.assertRaisesRegex(ValueError, "different GMP staging lock or original metadata"):
            self.execute(lock_meta="a"*64)
        self.assertFalse(self.args.output.exists())

    def test_public_release_event_is_required_even_with_matching_original_artifact(self):
        with self.assertRaisesRegex(ValueError, "public CI release"):
            self.execute(missing_public=True)

    def test_must_fetch_and_check_independent_public_mpfr_archive(self):
        with self.assertRaisesRegex(ValueError, "Content hash mismatch"):
            self.execute(bad_public_bytes=True)

    def test_partial_failed_artifact_and_execution_drift_refused(self):
        with self.assertRaisesRegex(ValueError, "completed successful"):
            self.execute(mpfr_failed=True)
        self.mpfr_execution["mpfr"]["dependencies"]["gmp"] = "b"*64
        with self.assertRaisesRegex(ValueError, "exact staged GMP"):
            self.execute()


if __name__ == "__main__":
    unittest.main()
