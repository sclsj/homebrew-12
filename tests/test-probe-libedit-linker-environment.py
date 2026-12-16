#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("p",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-linker-environment.py")
p=importlib.util.module_from_spec(s);s.loader.exec_module(p)


class EnvPreflight(unittest.TestCase):
    def test_plain_env_no_linker_or_toolchain_overrides(self):
        x=p.summarize({"PATH","GITHUB_RUN_ID"}, {"PATH"}, {"PATH"}, {"PATH"})
        self.assertEqual(x["original_direct_guard"],"clear")
        self.assertEqual(x["allowlisted_child_guard"],"clear")
        self.assertEqual(x["direct"],"0000000")
        self.assertEqual(x["xcrun_added"],"0000000")

    def test_child_added_and_shell_removed_are_separately_measured(self):
        x=p.summarize({"DYLD_LIBRARY_PATH"},{"DYLD_PRINT_TO_FILE"},{"PATH"},{"PATH","SDKROOT"})
        self.assertEqual(x["shell_only"],p.project({"DYLD_LIBRARY_PATH"}))
        self.assertEqual(x["child_added"],p.project({"DYLD_PRINT_TO_FILE"}))
        self.assertEqual(x["xcrun_added"],"4000002")
        self.assertEqual(x["original_direct_guard"],"refused")
        self.assertEqual(x["allowlisted_child_guard"],"clear")

    def test_unknown_dynamic_names_are_only_family_bits(self):
        y=p.summarize({"DONT_EXPOSE_KEY","DYLD_PRINT_SECRET_PRIVATE"}, {"DYLD_PRINT_SECRET_PRIVATE"}, set(),set())
        self.assertEqual(y["shell"],"0d00000")
        self.assertEqual(y["direct"],"0d00000")
        self.assertEqual(y["bash_reviewed_names"],"clear")
        self.assertNotIn("SECRET",str(y))

    def test_clean_launcher_can_itself_acquire_toolchain_override(self):
        x=p.summarize(set(),set(),{"DEVELOPER_DIR"},{"DEVELOPER_DIR","SDKROOT"})
        self.assertEqual(x["allowlisted_child_guard"],"refused")
        self.assertEqual(x["allowlisted_direct"],"2000001")
        self.assertEqual(x["xcrun_added"],"4000002")

    def test_rejects_value_like_input(self):
        with self.assertRaisesRegex(ValueError,"private key shape"):
            p.checked(["DYLD_PRINT_TO_FILE=/private/raw-value"])


if __name__=="__main__":
    unittest.main()
