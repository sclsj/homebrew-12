#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "macho", Path(__file__).resolve().parents[1] / "scripts/macho-paths.py")
macho = importlib.util.module_from_spec(spec)
spec.loader.exec_module(macho)


class PathsTest(unittest.TestCase):
    def classify(self, path, runpath=False):
        keg = "/opt/homebrew/Cellar/jq/1.8.2"
        return macho.classify(path, keg + "/bin/jq", keg, ["jq", "oniguruma"], runpath=runpath)

    def test_relative_within_keg(self):
        self.assertEqual(self.classify("@loader_path/../lib", True), "loader-relative")

    def test_executable_and_rpath_refs_not_proven(self):
        for p in ("@executable_path/../lib/libjq.dylib", "@rpath/libjq.dylib"):
            self.assertIn("needs runtime check", self.classify(p))

    def test_recursive_and_escaping_runpaths_rejected(self):
        self.assertIsNone(self.classify("@rpath/lib", True))
        self.assertIsNone(self.classify("@loader_path/../../../../lib", True))
        self.assertIsNone(self.classify("@rpath/../libx.dylib"))

    def test_absolute_deps_bounded_exactly(self):
        self.assertEqual(self.classify("/opt/homebrew/opt/oniguruma/lib/libonig.dylib"), "absolute")
        self.assertEqual(self.classify("/usr/lib/libSystem.B.dylib"), "absolute")
        for p in ("/opt/homebrew/opt/openssl/lib/libssl.dylib",
                  "/opt/homebrew/opt/oniguruma2/lib/libonig.dylib",
                  "/opt/homebrew/opt/oniguruma/../openssl/lib/libssl.dylib",
                  "/tmp/build/lib", "/Library/Developer/usr/lib"):
            self.assertIsNone(self.classify(p))

    def test_load_command_parser(self):
        text = """x:
Load command 0
      cmd LC_RPATH
  cmdsize 56
     path @loader_path/../lib (offset 12)
Load command 1
      cmd LC_LOAD_DYLIB
     name /usr/lib/libSystem.B.dylib (offset 24)
Load command 2
      cmd LC_RPATH
     path /tmp/directory with spaces (offset 12)
"""
        self.assertEqual(macho.rpaths(text), ["@loader_path/../lib", "/tmp/directory with spaces"])
        with self.assertRaisesRegex(ValueError, "Unparseable"):
            macho.rpaths("Load command 0\n  cmd LC_RPATH\n")


if __name__ == "__main__":
    unittest.main()
