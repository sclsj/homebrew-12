#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("report", ROOT / "scripts/report-foundation-catalog.py")
r = importlib.util.module_from_spec(s)
s.loader.exec_module(r)


class Foundation(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.home = Path(td.name)
        self.inv = {"schema": 1, "core_revision": r.CORE, "formula_count": 9, "formulae": [
            {"formula": n, "path": s["path"]} for n, s in r.RECIPES.items()] +
            [{"formula": "random-unmeasured", "path": "Formula/r/random-unmeasured.rb"}]}
        self.rows = {}
        self.outcomes = {}
        self.files = {"inventory.json": self.encode(self.inv), "evidence.json": b'{"schema":1}',
                      "quarantine.json": b'{"schema":1}'}
        for n in r.ROOTS:
            recipe = r.RECIPES[n]
            row = {"full_name": f"homebrew/core/{n}", "name": n, "tap": "homebrew/core", "tap_git_head": r.CORE,
                   "ruby_source_path": recipe["path"], "ruby_source_checksum": {"sha256": recipe["sha256"]},
                   "versions": {"stable": "1.2.3"}, "revision": 0, "disabled": False, "deprecated": False}
            row.update({k: [] for k in r.collector.FIELDS})
            self.rows[n] = row
            self.outcomes[n] = {"state": "metadata-measured"}
            self.files[f"measurements/{n}.stderr.txt"] = b"FAKE SECRET curl URL; must not enter public projection"
        self.rows["python@3.12"]["dependencies"] = ["sqlite", "openssl@3", "random-unmeasured", "unknown-outside-core"]
        self.rows["python@3.12"]["build_dependencies"] = ["pkgconf"]
        self.rows["python@3.12"]["test_dependencies"] = ["xz"]
        self.rows["openssl@3"]["dependencies"] = ["ca-certificates"]
        self.rows["xz"]["uses_from_macos"] = ["secret-raw-text-hidden"]
        self.rows.pop("ca-certificates")
        self.outcomes["ca-certificates"] = {"state": "metadata-invocation-failed", "exit": 1}

    @staticmethod
    def encode(raw):
        return json.dumps(raw).encode()

    def build(self, *, fresh_index=True, root="", bad_row=False):
        catalog = {"schema": 1, "status": "measured-brew-info-catalog", "target": r.p.TARGET,
                   "invocation": r.collector.INVOCATION, "core_revision": r.CORE, "brew_sha": r.collector.BREW,
                   "brew_version": r.collector.VERSION, "measurement_run_id": r.RUN, "collector_commit": r.HEAD,
                   "measurement_scope": "metadata only; no install/build/test/compatibility conclusion",
                   "requested": list(r.ROOTS), "outcomes": self.outcomes, "formulae": list(self.rows.values())}
        self.files["catalog.json"] = self.encode(catalog)
        for n, row in self.rows.items():
            raw = row if not (bad_row and n=="sqlite") else {**row, "tap_git_head": "0"*40}
            self.files[f"measurements/{n}.brew-info.json"] = self.encode({"formulae": [raw], "casks": []})
        index = {k: r.p.digest(self.files[k+".json"]) for k in r.DOCUMENTS}
        context = {k: index[k] for k in ("evidence","quarantine")}
        if fresh_index:
            self.files["input-sha256.json"] = self.encode(index)
        archive = self.home / "fixture.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for key, val in self.files.items():
                z.writestr(root + key, val)
        return archive, context

    def test_projection_is_bounded_and_exposes_only_typed_public_metadata(self):
        archive, ctx = self.build(root="measured-brew-catalog/")
        rows, states = r.actual_catalog(archive, self.inv, ctx)
        public = r.public_jobs(rows, states, {f["formula"] for f in self.inv["formulae"]})
        labels = [d["public"] for d in public["include"]]
        self.assertEqual(len(labels), 8)
        self.assertTrue(all(len(x) <= r.MAX_LABEL for x in labels))
        self.assertIn("r=openssl@3,random-unmeasured,sqlite,other:1", labels[0])
        self.assertIn("b=pkgconf", labels[0])
        self.assertIn("t=xz", labels[0])
        self.assertIn("r-failed:ca-certificates", labels[0])
        self.assertIn("r-absent:other", labels[0])
        self.assertIn("no-stable", r.RAW.values())
        self.assertNotIn("FAKE SECRET", "".join(labels))
        self.assertNotIn("unknown-outside-core", "".join(labels))
        self.assertNotIn("secret-raw-text-hidden", "".join(labels))

    def test_compact_field_omissions_and_cycles_are_explicit(self):
        self.assertEqual(r.bounded(["long-token", "next-long-token"], 8), "+2")
        self.rows["sqlite"]["dependencies"] = ["python@3.12"]
        archive, ctx = self.build()
        rows, states = r.actual_catalog(archive, self.inv, ctx)
        projection = r.public_jobs(rows, states, {f["formula"] for f in self.inv["formulae"]})
        self.assertIn("cycle:sqlite", projection["include"][0]["public"])

    def test_rehashed_payload_is_not_a_substitute_for_tracked_evidence(self):
        archive, pinned_ctx = self.build()
        self.files["quarantine.json"] = b'{"schema":1,"mutated":true}'
        archive, _ = self.build(fresh_index=False)
        with self.assertRaisesRegex(ValueError, "Pinned catalog/inventory/evidence/quarantine"):
            r.actual_catalog(archive, self.inv, pinned_ctx)
        archive, _ = self.build()
        with self.assertRaisesRegex(ValueError, "Pinned catalog/inventory/evidence/quarantine"):
            r.actual_catalog(archive, self.inv, pinned_ctx)

    def test_raw_row_and_complete_inventory_are_verified_independently(self):
        archive, ctx = self.build(bad_row=True)
        with self.assertRaisesRegex(ValueError, "reviewed formula recipe"):
            r.actual_catalog(archive, self.inv, ctx)
        archive, ctx = self.build()
        with self.assertRaisesRegex(ValueError, "Full inventory differs"):
            r.actual_catalog(archive, {}, ctx)

    def test_unknown_paths_and_unsupported_outcomes_are_never_displayed(self):
        self.files["unreviewed/raw.json"] = b'{}'
        archive, ctx = self.build()
        with self.assertRaisesRegex(ValueError, "Unsupported or missing"):
            r.actual_catalog(archive, self.inv, ctx)
        self.files.pop("unreviewed/raw.json")
        self.outcomes["ca-certificates"] = {"state": "unsupported-or-invalid-metadata", "reason": "token=secret private message"}
        archive, ctx = self.build()
        rows, states = r.actual_catalog(archive, self.inv, ctx)
        public = self.encode(r.public_jobs(rows, states, {f["formula"] for f in self.inv["formulae"]}))
        self.assertNotIn(b"token=secret", public)
        self.assertIn(b"ca-certificates unsupported", public)

    def test_origin_refuses_other_attempt_failed_or_replaced_archive(self):
        a, _ = self.build()
        self.sha = r.p.hash_file(a)
        repo = {"full_name": r.strict.REPO}
        run = {"id": r.RUN, "head_sha": r.HEAD, "status": "completed", "conclusion": "success", "run_attempt": 1,
               "event": "push", "head_branch": "dot/monterey-rollback", "path": r.WORKFLOW,
               "repository": repo, "head_repository": repo}
        artifact = {"id": r.ARTIFACT, "digest": "sha256:"+self.sha, "name": r.ARTIFACT_NAME,
                    "expired": False, "size_in_bytes": a.stat().st_size,
                    "workflow_run":{"head_sha":r.HEAD,"id":r.RUN}}
        with patch.object(r, "SIZE", a.stat().st_size), patch.object(r, "SHA", self.sha):
            r.origin(run,artifact,a)
            with self.assertRaisesRegex(ValueError,"independently reviewed successful catalog"):
                r.origin(dict(run,run_attempt=2),artifact,a)
            with self.assertRaisesRegex(ValueError,"completed successful"):
                r.origin(dict(run,conclusion="failure"),artifact,a)
            with a.open("ab") as stream:
                stream.write(b"changed archive")
            with self.assertRaisesRegex(ValueError,"independently reviewed successful catalog"):
                r.origin(run,artifact,a)


if __name__ == "__main__":
    unittest.main()
