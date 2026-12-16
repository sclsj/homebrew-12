#!/usr/bin/env python3
"""Fixed-Cellar route's fail-closed regression checks (no network)."""
import copy
import importlib.util
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

s = importlib.util.spec_from_file_location(
    "pkg", Path(__file__).resolve().parents[1] / "scripts/package-fixed-ncurses.py")
p = importlib.util.module_from_spec(s)
s.loader.exec_module(p)
SHA = "1" * 64
RECIPE = (f"class Ncurses < Formula\n  bottle do\n    root_url \"{p.LOOP}\"\n"
          f'    sha256 cellar: "{p.fixed.CELLAR}", {p.fixed.TARGET}: "{SHA}"\n  end\nend\n').encode()


class FixedPackage(unittest.TestCase):
    def m(self, release):
        return dict(schema=1, status="ci-only-candidate-layout", target=p.fixed.TARGET,
                    core_revision=p.fixed.CORE, run_id=p.BUILD["run"], release_root_url=p.ROOT,
                    external_dependencies={}, verification=p.verification(), bottles={p.fixed.NAME: {
                        "version": p.fixed.VERSION, "filename": p.fixed.CONVENTIONAL,
                        "sha256": SHA, "dependencies": {}, "bottle_constraints": dict(p.FIXED),
                        "source_recipe_sha256": p.fixed.RECIPE, "hosted_tested_recipe_sha256": p.public.digest(RECIPE),
                        "release_recipe_sha256": p.public.digest(release)}})

    def test_only_exact_runtime_location_and_no_override(self):
        self.assertIsNone(p.test_environment("/opt/homebrew", "/opt/homebrew/Cellar"))
        for prefix, cellar, relocation in [
            ("/usr/local", "/opt/homebrew/Cellar", None),
            ("/tmp/homebrew", "/tmp/homebrew/Cellar", None),
            ("/opt/homebrew", "/tmp/Cellar", None),
            ("/opt/homebrew", "/opt/homebrew/Cellar", "/opt/homebrew"),
            ("/opt/homebrew", "/opt/homebrew/Cellar", "0"),
        ]:
            with self.subTest(prefix=prefix, cellar=cellar, relocation=relocation), self.assertRaises(ValueError):
                p.test_environment(prefix, cellar, relocation)

    def test_exact_root_change_and_rejects_unsupported_cellars(self):
        result = p.recipe_change(RECIPE, SHA)
        self.assertEqual(result.replace(p.ROOT.encode(), p.LOOP.encode()), RECIPE)
        for invalid in (b":any", b":any_skip_relocation", b'"/tmp/Cellar"'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                p.recipe_change(RECIPE.replace(b'"/opt/homebrew/Cellar"', invalid), SHA)

    def test_preview_not_fooled_by_hashing_a_nonfixed_recipe(self):
        valid = p.recipe_change(RECIPE, SHA)
        with TemporaryDirectory() as t:
            r = Path(t) / "ncurses.rb"
            r.write_bytes(valid)
            m = self.m(valid)
            p.preview(m, r, p.fixed.PREFIX, p.fixed.CELLAR)
            changed = valid.replace(b'"/opt/homebrew/Cellar"', b":any")
            r.write_bytes(changed)
            m["bottles"]["ncurses"]["release_recipe_sha256"] = p.public.digest(changed)
            m["bottles"]["ncurses"]["hosted_tested_recipe_sha256"] = p.public.digest(
                changed.replace(p.ROOT.encode(), p.LOOP.encode()))
            with self.assertRaises(ValueError):
                p.preview(m, r, p.fixed.PREFIX, p.fixed.CELLAR)

    def test_preview_rejects_claimed_relocation_native_or_unreviewed_dependency(self):
        release = p.recipe_change(RECIPE, SHA)
        with TemporaryDirectory() as t:
            r = Path(t) / "ncurses.rb"
            r.write_bytes(release)
            for update in (
                lambda m: m["verification"].update(native_runtime_verified=True),
                lambda m: m["verification"].update(monterey_abi_verified=True),
                lambda m: m["bottles"]["ncurses"]["bottle_constraints"].update(relocation_allowed=True),
                lambda m: m["bottles"]["ncurses"]["dependencies"].update(gettext="a" * 64),
            ):
                m = self.m(release)
                update(m)
                with self.assertRaises(ValueError):
                    p.preview(m, r, p.fixed.PREFIX, p.fixed.CELLAR)

    def test_nonfresh_proof_build_and_archive_rejected(self):
        with TemporaryDirectory() as t:
            archive = Path(t) / "original.zip"
            archive.write_bytes(b"synthetic")
            for frozen in (p.BUILD, p.PROOF):
                pin = dict(frozen, size=9, sha=p.public.hash_file(archive))
                run = dict(id=pin["run"], status="completed", conclusion="success", head_sha=pin["head"],
                           repository={"full_name": p.stage.REPO}, head_repository={"full_name": p.stage.REPO},
                           path=pin["workflow"], head_branch="dot/monterey-rollback", event="push")
                meta = dict(id=pin["id"], name=pin["name"], expired=False, digest="sha256:" + pin["sha"],
                            size_in_bytes=9, workflow_run={"id": pin["run"], "head_sha": pin["head"]})
                p.check_origin(pin, run, meta, archive)
                for target, overrides in (("run", {"id": 49818130175}), ("run", {"head_sha": "1"*40}),
                    ("run", {"event": "workflow_dispatch"}), ("run", {"conclusion": "failure"}),
                    ("artifact", {"id": pin["id"]-1}), ("artifact", {"expired": True}),
                    ("artifact", {"name": "stale-publishable-layout"}), ("artifact", {"digest":"sha256:"+"a"*64})):
                    r, a = copy.deepcopy(run), copy.deepcopy(meta)
                    (r if target == "run" else a).update(overrides)
                    with self.subTest(target=target, overrides=overrides), self.assertRaises(ValueError):
                        p.check_origin(pin, r, a, archive)
                archive.write_bytes(b"tamper123")
                with self.assertRaises(ValueError):
                    p.check_origin(pin, run, meta, archive)
                archive.write_bytes(b"synthetic")

    def test_legacy_json_must_retain_exact_named_cellar(self):
        payload = {"formulae": [{"name": "ncurses", "versions": {"stable": "6.6"}, "revision": 0,
            "dependencies": [], "recommended_dependencies": [],
            "bottle": {"stable": {"root_url": p.ROOT, "files": {p.fixed.TARGET: {
                "sha256": SHA, "cellar": p.fixed.CELLAR}}}}}]}
        p.metadata_row(SHA, p.ROOT, payload)
        for c in (":any", ":any_skip_relocation", "/tmp/Cellar"):
            payload["formulae"][0]["bottle"]["stable"]["files"][p.fixed.TARGET]["cellar"] = c
            with self.assertRaises(ValueError):
                p.metadata_row(SHA, p.ROOT, payload)


if __name__ == "__main__":
    unittest.main()
