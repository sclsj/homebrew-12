import hashlib
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "record", Path(__file__).resolve().parents[1] / "scripts" / "record-leaf-inputs.py")
record = importlib.util.module_from_spec(spec)
spec.loader.exec_module(record)


class ObserveTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.cwd = Path(temp.name)
        self.source = self.cwd / "upstream.tar.gz"
        self.source.write_bytes(b"the source tarball")
        self.pin = {"url": "https://example.test/source.tgz",
                    "sha256": hashlib.sha256(self.source.read_bytes()).hexdigest()}
        self.raw = ('class Demo < Formula\n  url "{}"\n  sha256 "{}"\nend\n'
                    .format(self.pin["url"], self.pin["sha256"]).encode())
        self.pin["recipe_sha256"] = hashlib.sha256(self.raw).hexdigest()

    def test_reviewed_recipe_and_source(self):
        record.verify_recipe(self.raw, self.pin, self.source)
        with self.assertRaisesRegex(ValueError, "Recipe hash mismatch"):
            record.verify_recipe(self.raw + b"\n", self.pin, self.source)
        self.source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Source archive hash mismatch"):
            record.verify_recipe(self.raw, self.pin, self.source)

    def test_additional_recipe_materials_fail_even_when_hashed(self):
        for extra in (b'  patch :DATA\n', b'  resource "nested" do\n  end\n'):
            changed = self.raw + extra
            pin = {**self.pin, "recipe_sha256": record.digest(changed)}
            with self.assertRaisesRegex(ValueError, "additional recipe materials"):
                record.verify_recipe(changed, pin, self.source)

    def test_host_tool_closure_changes_with_dependency_payload(self):
        (self.cwd / "opt").mkdir()
        for name, deps in (("cmake", [{"full_name": "homebrew/core/liba"}]), ("liba", [])):
            keg = self.cwd / "Cellar" / name / "1"
            keg.mkdir(parents=True)
            (keg / "executable").write_bytes(name.encode())
            (keg / "INSTALL_RECEIPT.json").write_text(json.dumps({"runtime_dependencies": deps}))
            (self.cwd / "opt" / name).symlink_to(keg)
        first = record.host_fingerprint("cmake", prefix=self.cwd)
        self.assertEqual(set(first["closure"]), {"cmake", "liba"})
        (self.cwd / "Cellar/liba/1/executable").write_bytes(b"changed")
        second = record.host_fingerprint("cmake", prefix=self.cwd)
        self.assertNotEqual(first["closure_sha256"], second["closure_sha256"])

    def test_host_tool_external_symlink_rejected(self):
        keg = self.cwd / "keg"
        keg.mkdir()
        (keg / "escape").symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, "Undeclared host"):
            record.owned_bytes(keg)

    def test_no_environment_probe_outside_hosted_guard(self):
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "false"}, clear=True), patch.object(record, "output") as out:
            with self.assertRaisesRegex(ValueError, "disposable hosted"):
                record.collect({}, {}, core=self.cwd, sources=self.cwd, brew_rev="")
            out.assert_not_called()


if __name__ == "__main__":
    unittest.main()
