#!/usr/bin/env python3
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("matrix_export", ROOT / "scripts/export-matrix-group.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class MatrixPostflight(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.core = self.root / "core"
        self.repo = self.root / "repo"
        for d in (self.core, self.repo):
            d.mkdir()
            self.git(d, "init", "-q")
            self.git(d, "config", "user.name", "Fixture")
            self.git(d, "config", "user.email", "fixture@example.invalid")
        self.n = "sample"
        self.version = "1.0"
        self.rels = {"sample": "Formula/s/sample.rb", "sibling": "Formula/s/sibling.rb"}
        for n, f in self.rels.items():
            dest = self.core / f
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(f'class Sample < Formula\n  url "https://example.invalid/{n}-1.0.tar.gz"\n  deny_network_access!\nend\n')
        self.git(self.core, "add", ".")
        self.git(self.core, "commit", "-qm", "Pinned core")
        self.core_sha = self.git(self.core, "rev-parse", "HEAD")
        self.mock(patch.object(m.matrix, "CORE", self.core_sha))
        self.group = "sample-cohort"
        matrix = {"schema": 1, "target": m.p.TARGET, "core_revision": self.core_sha, "brew_sha": m.matrix.BREW,
                  "mode": "reviewed-source-cohort-matrix-v1", "groups": []}
        self.locks = {}
        for g, n in ((self.group, self.n), ("sibling-cohort", "sibling")):
            r = self.rels[n]
            q = {"schema": 1, "target": m.p.TARGET, "core_revision": self.core_sha, "sources": [],
                 "reviewed_system_build_tools": {}, "official_dependencies": {}, "roots": [n], "formulas": {
                    n: {"path": r, "sha256": m.p.hash_file(self.core / r), "version": self.version,
                        "dependencies": [], "host_tools": []}}}
            self.locks[g] = q
            rel = f"locks/monterey-matrix/{g}.json"
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            self.put(path, q)
            matrix["groups"].append({"id": g, "lock": rel, "sha256": m.p.hash_file(path)})
        self.put(self.repo / m.matrix.MANIFEST, matrix)
        self.git(self.repo, "add", ".")
        self.git(self.repo, "commit", "-qm", "Reviewed matrix")
        self.head = self.git(self.repo, "rev-parse", "HEAD")
        self.groups, self.msha = m.matrix.load(self.repo)
        self.pin = {"schema": 1, "mode": "exact-successful-matrix-group-postflight-v1",
                    "group": self.group, "matrix_run_id": 101, "run_attempt": 2, "workflow_head": self.head,
                    "artifact_id": 600, "matrix_sha256": self.msha, "group_lock_sha256": self.groups[self.group]["sha256"]}
        self.marker = m.matrix.fingerprint(self.groups, self.group, self.msha, 101, 2, self.head)
        self.metadata = {"formulae": [{"name": self.n, "full_name": self.n, "tap": "homebrew/core", "versions": {"stable": self.version},
            "revision": 0, "dependencies": [], "recommended_dependencies": [], "build_dependencies": []}]}
        lock = self.locks[self.group]
        g = m.resolver.resolver.planner.plan(self.metadata, lock["roots"])
        self.plan = m.resolver.resolver.classify(self.metadata, g, lock, self.core_sha, {self.n}, set())
        self.blob = b"original hosted artifact fixture bottle"
        self.bsha = m.p.digest(self.blob)
        self.stem = self.n + "--1.0.arm64_monterey.bottle"
        self.raw = self.encode({self.n: {"formula": {"name": self.n, "pkg_version": self.version}, "bottle": {
            "tags": {m.p.TARGET: {"sha256": self.bsha, "filename": self.n + "-1.0.arm64_monterey.bottle.tar.gz",
                                 "local_filename": self.stem + ".tar.gz", "cellar": ":any"}}}}})
        self.exec = {self.n: {"action": "build", "version": self.version, "sha256": self.bsha, "dependencies": {}}}
        completed = {"formula": self.n, "files": [{"path": "lib/fixture.dylib"}], "errors": []}
        self.members = {m.IDENTITY: self.encode(self.marker), "target-metadata.json": self.encode(self.metadata),
                        "plan.json": self.encode(self.plan), "execution.json": self.encode(self.exec),
                        self.stem + ".json": self.raw, self.stem + ".tar.gz": self.blob,
                        self.n + "-source-audit.json": self.encode(completed),
                        self.n + "-poured-audit.json": self.encode(completed)}
        self.seal = {**self.marker, "status": m.PASSED,
                     "plan_sha256": m.p.digest(self.members["plan.json"]),
                     "execution_sha256": m.p.digest(self.members["execution.json"]),
                     "bottles": {self.n: {"version": self.version, "archive_sha256": self.bsha,
                                          "original_metadata_sha256": m.p.digest(self.raw)}}}
        self.members[m.SEALED] = self.encode(self.seal)
        self.members["host-tools.txt"] = b""

    def mock(self, obj):
        self.addCleanup(obj.stop)
        return obj.start()

    @staticmethod
    def encode(value):
        return json.dumps(value).encode()

    def put(self, path, value):
        path.write_bytes(self.encode(value))

    @staticmethod
    def git(repo, *args):
        return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()

    def run_export(self, *, group=None, prefix="", stale=False, wrong_attempt=False, failed=False, old_id=False, ci_id="303"):
        original, run, art, lock = (self.root / n for n in ("original.zip", "run.json", "artifact.json", "lock.json"))
        with zipfile.ZipFile(original, "w") as z:
            for n, value in self.members.items():
                z.writestr(prefix + n, value)
        sha = m.p.hash_file(original)
        repo = {"full_name": m.strict.REPO}
        self.put(run, {"id": 101, "run_attempt": 1 if wrong_attempt else 2, "head_sha": self.head,
                       "status": "completed", "conclusion": "failure" if failed else "success",
                       "head_branch": "dot/monterey-rollback", "path": m.WORKFLOW, "repository": repo, "head_repository": repo})
        self.put(art, {"id": 600, "expired": False, "name":
            f"monterey-matrix-source-evidence-NOT-PUBLISHABLE-{group or self.group}-101-2",
            "workflow_run": {"id": 101, "head_sha": self.head}, "digest": "sha256:" + ("d"*64 if stale else sha)})
        self.put(lock, {**self.pin, "artifact_sha256": "d"*64 if stale else sha})
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "GITHUB_RUN_ID": ci_id}):
            return m.export(SimpleNamespace(output=self.root / "output", review=lock, archive=original, run=run,
                     artifact=art, build_checkout=self.repo, core=self.core, run_id=101 if old_id else 303))

    def test_exact_artifact_seal_and_unchanged_exporter_under_new_run_id(self):
        got = self.run_export(prefix="results/")
        layout = self.root / "output/release-layout"
        self.assertEqual(got["postflight_run_id"], 303)
        self.assertFalse(got["release_admitted"])
        manifest = m.read(layout / "assets/manifest.json")
        self.assertEqual(manifest["run_id"], 303)
        self.assertEqual(set(manifest["bottles"]), {self.n})
        self.assertIn("/monterey-arm64-batch-303", (layout / "core" / self.rels[self.n]).read_text())

    def test_incompatible_attempt_failed_run_and_stale_zip_rejected(self):
        for opt, text in (({"wrong_attempt": True}, "matrix workflow attempt"), ({"stale": True}, "ZIP hash mismatch"),
                          ({"failed": True}, "completed successful"), ({"old_id": True}, "separate later postflight")):
            with self.subTest(opt=opt), self.assertRaisesRegex(ValueError, text):
                self.run_export(**opt)

    def test_unknown_matrix_diagnostic_is_not_admitted(self):
        self.members["unreviewed-tools.txt"] = b"unexpected"
        with self.assertRaisesRegex(ValueError, "unexpected matrix sibling/archive members"):
            self.run_export()

    def test_hosted_run_identity_cannot_be_replaced(self):
        with self.assertRaisesRegex(ValueError, "own exact run ID"):
            self.run_export(ci_id="304")

    def test_sibling_artifact_name_and_substituted_internal_markers_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "named group artifact"):
            self.run_export(group="sibling-cohort")
        self.seal["group"] = self.groups["sibling-cohort"]
        self.members[m.SEALED] = self.encode(self.seal)
        with self.assertRaisesRegex(ValueError, "sibling or another attempt"):
            self.run_export()

    def test_corrupted_raw_archive_and_metadata_even_if_zip_pin_matches(self):
        self.members[self.stem + ".tar.gz"] = b"diff"
        with self.assertRaisesRegex(ValueError, "Original bottle checksum"):
            self.run_export()
        self.members[self.stem + ".tar.gz"] = self.blob
        self.members[self.stem + ".json"] += b" "
        with self.assertRaisesRegex(ValueError, "original JSON hash mismatch"):
            self.run_export()

    def test_dependency_graph_substitution_detected_even_if_seal_rehashed(self):
        self.plan["jobs"][0]["host_tools"] = ["m4"]
        self.members["plan.json"] = self.encode(self.plan)
        self.seal["plan_sha256"] = m.p.digest(self.members["plan.json"])
        self.members[m.SEALED] = self.encode(self.seal)
        with self.assertRaisesRegex(ValueError, "locked dependency graph"):
            self.run_export()


if __name__ == "__main__":
    unittest.main()
