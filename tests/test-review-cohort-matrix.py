#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("matrix", ROOT / "scripts/review-cohort-matrix.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)


class Matrix(unittest.TestCase):
    def setUp(self):
        self.matrix = json.loads((ROOT / "locks/monterey-matrix-smoke-example.json").read_text())
        self.files = {g["lock"]: (ROOT / g["lock"]).read_bytes() for g in self.matrix["groups"]}

    def update_group(self, i, cb):
        g = self.matrix["groups"][i]
        lock = json.loads(self.files[g["lock"]])
        cb(lock)
        raw = json.dumps(lock).encode()
        self.files[g["lock"]] = raw
        g["sha256"] = m.p.digest(raw)

    def check(self):
        return m.check(self.matrix, self.files.__getitem__)

    def test_two_exact_isolated_source_groups_and_distinct_evidence_identity(self):
        out = self.check()
        self.assertEqual(out["smoke-compression"]["formulas"], ["bzip2"])
        self.assertEqual(out["smoke-gnu-leaves"]["formulas"], ["gnu-which", "gperf"])
        manifest = m.p.digest(json.dumps(self.matrix).encode())
        ids = [m.fingerprint(out, g, manifest, 99, 1, "e"*40) for g in out]
        self.assertNotEqual(ids[0], ids[1])
        self.assertTrue(all(not x["release_admitted"] for x in ids))

    def test_overlapping_formula_refused(self):
        first = json.loads(self.files[self.matrix["groups"][0]["lock"]])
        def overlap(lock):
            lock["roots"].extend(first["roots"])
            lock["formulas"].update(first["formulas"])
        self.update_group(1, overlap)
        with self.assertRaisesRegex(ValueError, "Overlapping formulas"):
            self.check()

    def test_path_traversal_and_unreviewed_lock_bytes_refused(self):
        group = self.matrix["groups"][0]
        prev = group["lock"]
        group["lock"] = "locks/monterey-matrix/../expansion-reviewed-cohort.json"
        with self.assertRaisesRegex(ValueError, "unreviewed matrix path"):
            self.check()
        group["lock"] = prev
        self.files[prev] += b" "
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.check()

    def test_unapproved_recipe_path_and_runtime_cross_contamination(self):
        self.update_group(0, lambda x: x["formulas"]["bzip2"].update(dependencies=["gperf"]))
        with self.assertRaisesRegex(ValueError, "Cross-group"):
            self.check()
        self.update_group(0, lambda x: x["formulas"]["bzip2"].update(dependencies=[], path="Formula/lib/libfoo.rb"))
        with self.assertRaisesRegex(ValueError, "Unreviewed recipe path"):
            self.check()

    def test_a_host_tool_cannot_be_target_formula_in_another_group(self):
        self.update_group(0, lambda x: x["formulas"]["bzip2"].update(host_tools=["pkgconf"]))
        def add_target(lock):
            lock["roots"].append("pkgconf")
            lock["formulas"]["pkgconf"] = {"path": "Formula/p/pkgconf.rb", "sha256": "d"*64,
                                          "version": "1.2", "dependencies": [], "host_tools": []}
        self.update_group(1, add_target)
        with self.assertRaisesRegex(ValueError, "Cross-group host/target"):
            self.check()

    def test_non_source_inputs_are_rejected_even_with_a_correctly_pinned_lock(self):
        self.update_group(0, lambda x: x.update(sources=[{"run_id": 123}]))
        with self.assertRaisesRegex(ValueError, "source-only lane"):
            self.check()

    def test_bounds_are_fixed_system_limits_and_locks_verified_against_git_head(self):
        self.matrix["groups"] *= 3
        with self.assertRaisesRegex(ValueError, "Invalid reviewed matrix scope"):
            self.check()
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d)
            work = repo / "locks/monterey-matrix"
            work.mkdir(parents=True)
            f = work / "smoke-compression.json"
            f.write_bytes(self.files["locks/monterey-matrix/smoke-compression.json"])
            def git(*cmd):
                return subprocess.check_output(["git", "-C", str(repo), *cmd])
            git("init", "-q")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "user.name", "Fixture")
            git("add", ".")
            git("commit", "-qm", "reviewed matrix lock")
            rel = f.relative_to(repo).as_posix()
            m.exact_file(repo, rel)
            f.write_bytes(f.read_bytes() + b" ")
            with self.assertRaisesRegex(ValueError, "differs from pinned checkout"):
                m.exact_file(repo, rel)


if __name__ == "__main__":
    unittest.main()
