#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "verify", Path(__file__).resolve().parents[1] / "scripts/verify-pilot-release.py")
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.locks = self.root / "locks"
        self.assets = self.root / "assets"
        self.locks.mkdir()
        self.assets.mkdir()
        self.url = "https://github.com/sclsj/homebrew-12/releases/download/monterey-arm64-pilot-42"
        self.manifest = {"schema": 1, "target": "arm64_monterey", "target_min_os": "12.0",
                         "core_revision": "a" * 40, "source_pilot_run": 42,
                         "release_root_url": self.url, "bottles": {}}
        checksum_lines = []
        for name, action in [("jq", "build"), ("lzo", "official"), ("xz", "staged")]:
            filename = f"{name}-1.2.arm64_monterey.bottle.tar.gz"
            archive = self.assets / filename
            archive.write_bytes(name.encode())
            digest = release.sha256(archive)
            recipe = self.root / "core/Formula" / name[0] / (name + ".rb")
            recipe.parent.mkdir(parents=True, exist_ok=True)
            recipe.write_text(f'class Formula\n  bottle do\n    root_url "{self.url}"\n'
                              f'    sha256 cellar: :any, arm64_monterey: "{digest}"\n  end\nend\n')
            self.manifest["bottles"][name] = {
                "filename": filename, "version": "1.2", "sha256": digest, "action": action,
                "mirror_of_official": action == "official", "dependencies": {},
                "release_recipe_sha256": release.sha256(recipe),
            }
            checksum_lines.append(f"{digest}  {filename}\n")
        self.manifest["bottles"]["jq"]["dependencies"] = {
            n: self.manifest["bottles"][n]["sha256"] for n in ("lzo", "xz")
        }
        (self.assets / "SHA256SUMS").write_text("".join(checksum_lines))
        self.save_manifest()
        def pin(name):
            return {k: self.manifest["bottles"][name][k] for k in ("version", "sha256")}
        (self.locks / "pilot-legacy.json").write_text(json.dumps({
            "run_id": 42, "core_revision": "a" * 40, "legacy_core": "b" * 40,
            "roots": ["jq"], "new_bottles": {"jq": pin("jq")},
        }))
        (self.locks / "staging-compression.json").write_text(json.dumps({
            "core_revision": "a" * 40, "target": "arm64_monterey",
            "sources": [{"bottles": {"xz": pin("xz")}}],
            "official_dependencies": {"lzo": pin("lzo")},
        }))

    def save_manifest(self):
        (self.assets / "manifest.json").write_text(json.dumps(self.manifest))

    def check(self):
        return release.verify(self.root, self.locks)

    def test_valid(self):
        self.assertEqual(self.check()["verified_bottles"], 3)

    def test_comatching_manifest_cannot_replace_locked_digest(self):
        r = self.manifest["bottles"]["jq"]
        archive = self.assets / r["filename"]
        archive.write_bytes(b"not the locked bottle")
        r["sha256"] = release.sha256(archive)
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, "incorrect sha256"):
            self.check()

    def test_archive_damage(self):
        (self.assets / self.manifest["bottles"]["jq"]["filename"]).write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "archive SHA-256"):
            self.check()

    def test_rehashed_recipe_cannot_redirect_download(self):
        recipe = self.root / "core/Formula/j/jq.rb"
        recipe.write_text(recipe.read_text().replace(self.url, "http://127.0.0.1:8765"))
        self.manifest["bottles"]["jq"]["release_recipe_sha256"] = release.sha256(recipe)
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, "root URL"):
            self.check()

    def test_dependency_cycle_rejected(self):
        self.manifest["bottles"]["lzo"]["dependencies"] = {
            "jq": self.manifest["bottles"]["jq"]["sha256"],
        }
        self.save_manifest()
        with self.assertRaisesRegex(ValueError, "dependency graph"):
            self.check()

    def test_extra_asset(self):
        (self.assets / "extra").touch()
        with self.assertRaisesRegex(ValueError, "files in assets"):
            self.check()

    def test_symlink_fails(self):
        (self.assets / "extra").symlink_to("manifest.json")
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.check()

    def test_readback_disallows_http_redirects_and_checks_each_asset(self):
        seen = set()

        def download(cmd, check):
            self.assertTrue(check)
            self.assertEqual(cmd[cmd.index("--proto-redir") + 1], "=https")
            self.assertNotIn("--header", cmd)
            self.assertTrue(cmd[-1].startswith(self.url + "/"))
            asset = cmd[-1].rsplit("/", 1)[-1]
            seen.add(asset)
            Path(cmd[cmd.index("--output") + 1]).write_bytes((self.assets / asset).read_bytes())

        with patch.object(release.subprocess, "run", side_effect=download):
            release.verify_public_assets(self.assets, self.url)
        self.assertEqual(seen, {p.name for p in self.assets.iterdir()})

    def test_readback_fails_for_different_bytes(self):
        def download(cmd, check):
            Path(cmd[cmd.index("--output") + 1]).write_bytes(b"wrong bytes")

        with patch.object(release.subprocess, "run", side_effect=download):
            with self.assertRaisesRegex(ValueError, "Public bytes differ"):
                release.verify_public_assets(self.assets, self.url)

    def test_duplicate_manifest_field(self):
        text = (self.assets / "manifest.json").read_text()
        (self.assets / "manifest.json").write_text('{"schema": 2, ' + text[1:])
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            self.check()


if __name__ == "__main__":
    unittest.main()
