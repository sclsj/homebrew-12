#!/usr/bin/env python3
import hashlib
import importlib.util
import io
import json
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "attach", Path(__file__).resolve().parents[1] / "scripts/attach-leaf-sources.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class SourceTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.core = root / "core"
        self.core.mkdir()
        self.sources = root / "source"
        self.sources.mkdir()
        self.layout = root / "layout"
        self.output = root / "deliverable"
        self.lock = root / "lock.json"
        self.archive = self.sources / "fixture-1.0-source.tar.gz"
        note = b"synthetic fixture license\n"
        with tarfile.open(self.archive, "w:gz") as t:
            member = tarfile.TarInfo("fixture-1.0/LICENSE")
            member.size = len(note)
            t.addfile(member, io.BytesIO(note))
        url = "https://example.invalid/fixture-1.0.tar.gz"
        source_hash = mod.sha(self.archive)
        self.recipe = f'class Fixture < Formula\n  url "{url}"\n  sha256 "{source_hash}"\nend\n'
        self.relative = Path("Formula/f/fixture.rb")
        self.entry = {"version": "1.0", "url": url, "sha256": source_hash,
                      "recipe": self.relative.as_posix(),
                      "notices": {"fixture-GPL.txt": "fixture-1.0/LICENSE"}}
        self.write_input()

    def write_input(self):
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.core), *args], text=True).strip()
        git("init", "-q")
        original = self.core / self.relative
        original.parent.mkdir(parents=True, exist_ok=True)
        original.write_text(self.recipe)
        git("add", ".")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "fixture")
        revision = git("rev-parse", "HEAD")
        assets = self.layout / "assets"
        assets.mkdir(parents=True, exist_ok=True)
        rendered = self.layout / "core" / self.relative
        rendered.parent.mkdir(parents=True, exist_ok=True)
        rendered.write_text(self.recipe)
        filename = "fixture-1.0.arm64_monterey.bottle.tar.gz"
        (assets / filename).write_bytes(b"bottle bytes")
        (assets / "SHA256SUMS").write_text("")
        (assets / "manifest.json").write_text(json.dumps({
            "schema": 1, "run_id": 10, "target": "arm64_monterey",
            "core_revision": revision, "status": "ci-only-candidate-layout",
            "bottles": {"fixture": {"version":"1.0", "filename":filename,
                "sha256":mod.sha(assets / filename), "dependencies":{},
                "source_recipe_sha256":mod.sha(original), "release_recipe_sha256":mod.sha(rendered)}}}))
        self.lock.write_text(json.dumps({"schema":1, "run_id":10, "core_revision":revision,
                                         "sources":{"fixture":self.entry}}))

    def test_complete_notice_recipe_and_source(self):
        mod.stage(self.layout, self.lock, self.core, self.sources, self.output)
        self.assertEqual(mod.sha(self.output / self.archive.name), mod.sha(self.archive))
        self.assertEqual((self.output / "fixture-GPL.txt").read_bytes(), b"synthetic fixture license\n")
        self.assertIn("fixture-1.0-build-recipe.rb.txt", (self.output / "SHA256SUMS").read_text())

    def test_modified_corresponding_source_rejected(self):
        self.archive.write_bytes(b"not the locked source")
        with self.assertRaisesRegex(ValueError, "changed source"):
            mod.stage(self.layout, self.lock, self.core, self.sources, self.output)
        self.assertFalse(self.output.exists())

    def test_reject_recipe_with_undelivered_patch(self):
        self.recipe = self.recipe.replace("\nend", "\n  patch :DATA\nend")
        self.write_input()
        with self.assertRaisesRegex(ValueError, "Additional corresponding-source"):
            mod.stage(self.layout, self.lock, self.core, self.sources, self.output)

    def test_reject_unsafe_license_asset_path(self):
        self.entry["notices"] = {"../outside.txt": "fixture-1.0/LICENSE"}
        self.write_input()
        with self.assertRaisesRegex(ValueError, "Unexpected notice filename"):
            mod.stage(self.layout, self.lock, self.core, self.sources, self.output)
        self.assertFalse(self.output.exists())


class SourceClosureTest(unittest.TestCase):
    def test_dependency_requires_explicit_review_and_exact_hash(self):
        b = {"lib": {"sha256": "a"*64, "dependencies": {}},
             "app": {"sha256": "b"*64, "dependencies": {"lib":"a"*64}}}
        with self.assertRaisesRegex(ValueError,"explicit dependency review"):
            mod.verify_dependency_closure(b, False)
        mod.verify_dependency_closure(b, True)
        b["lib"]["sha256"]="c"*64
        with self.assertRaisesRegex(ValueError,"Wrong released dependency hash"):
            mod.verify_dependency_closure(b, True)

    def test_reject_missing_and_cyclic_closure(self):
        a = {"app": {"sha256": "b"*64, "dependencies": {"lib":"a"*64}}}
        with self.assertRaisesRegex(ValueError,"Missing or cyclic"):
            mod.verify_dependency_closure(a, True)
        a["lib"] = {"sha256":"a"*64,"dependencies":{"app":"b"*64}}
        with self.assertRaisesRegex(ValueError,"Missing or cyclic"):
            mod.verify_dependency_closure(a, True)

if __name__ == "__main__":
    unittest.main()
