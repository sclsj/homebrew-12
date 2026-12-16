#!/usr/bin/env python3
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "inventory", Path(__file__).resolve().parents[1] / "scripts/inventory-core.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class CoreInventoryTest(unittest.TestCase):
    def test_counts_core_formula_files_including_lib_but_not_casks_or_aliases(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

            git("init", "-q")
            for name in ("Formula/t/tree.rb", "Formula/lib/libexample.rb", "Formula/l/llvm@14.rb",
                         "Casks/t/tree.rb", "Aliases/another", "Formula/README.md"):
                p = root / name
                p.parent.mkdir(exist_ok=True, parents=True)
                p.write_text("test fixture\n")
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
            result = mod.inventory(root, git("rev-parse", "HEAD"))
            self.assertEqual(result["formula_count"], 3)
            self.assertEqual([v["formula"] for v in result["formulae"]],
                             ["libexample", "llvm@14", "tree"])
            with self.assertRaises(ValueError):
                mod.inventory(root, "HEAD")


if __name__ == "__main__":
    unittest.main()
