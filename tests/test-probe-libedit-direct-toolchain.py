#!/usr/bin/env python3
import importlib.util
import io
import json
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

s=importlib.util.spec_from_file_location("probe",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-direct-toolchain.py")
p=importlib.util.module_from_spec(s);s.loader.exec_module(p)


def commands(*rows):
    text="".join(f"Load command {i}\n  cmd {k}\n{extra}\n" for i,(k,extra) in enumerate(rows))
    return text


class Toolchain(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name).resolve()/"Xcode_16.4.app"
        self.root.mkdir()
        self.version=self.root/p.FRAMEWORK/"Versions/3.9"
        self.version.mkdir(parents=True)
        (self.version.parent/"Current").symlink_to("3.9")
        self.py=self.version/"bin/python3.9"
        self.py.parent.mkdir()
        self.py.write_bytes(b"mock interpreter");self.py.chmod(0o755)
        (self.py.parent/"python3").symlink_to(self.py.name)
        self.fw=self.version/"Python3"
        self.fw.write_bytes(b"mock framework")
        self.sdk=self.root/p.SDK
        self.sdk.mkdir(parents=True)
        (self.sdk/"SDKSettings.json").write_text(json.dumps({"Version":"15.5","CanonicalName":"macosx15.5"}))
        self.build=self.root/"Contents/version.plist"
        self.build.write_bytes(plistlib.dumps({"ProductBuildVersion":"16F6"}))

    def test_exact_xcode_and_framework_and_sdk_pins(self):
        self.assertEqual(p.select_xcode(self.root),self.root)
        self.assertEqual(p.select_direct(self.root),(self.py,self.fw))
        self.assertTrue(p.SHA.fullmatch(p.sdk_checked(self.root)[1]))
        self.build.write_bytes(plistlib.dumps({"ProductBuildVersion":"17C529"}))
        with self.assertRaisesRegex(p.Refused,"xcode-not-reviewed-build"):
            p.select_xcode(self.root)

    def test_refuses_unknown_sdk_and_framework_escape(self):
        (self.sdk/"SDKSettings.json").write_text(json.dumps({"Version":"26.2","CanonicalName":"macosx26.2"}))
        with self.assertRaisesRegex(p.Refused,"sdk-not-reviewed"):
            p.sdk_checked(self.root)
        direct=self.py.parent/"python3"
        direct.unlink()
        direct.symlink_to("/usr/bin/python3")
        with self.assertRaisesRegex(p.Refused,"direct-python-framework-unavailable"):
            p.select_direct(self.root)

    def test_load_surface_exact_rpath_framework_and_system_only(self):
        known_dir=self.fw.parents[3]
        good=commands(("LC_RPATH",f" path {known_dir} (offset 12)"),
              ("LC_LOAD_DYLIB"," name @rpath/Python3.framework/Versions/3.9/Python3 (offset 24)"),
              ("LC_LOAD_DYLIB"," name /usr/lib/libSystem.B.dylib (offset 24)"))
        p.load_surface(good,self.py,self.py,self.fw)
        for text in (good.replace(str(known_dir),"/tmp/lib"),good+"Load command 3\n cmd LC_DYLD_ENVIRONMENT\n",
                     good.replace("/usr/lib/libSystem.B.dylib","/opt/homebrew/lib/libSystem.B.dylib"),
                     good.replace("Versions/3.9/Python3","Versions/3.13/Python3"),
                     good.replace("LC_RPATH","LC_UUID")):
            with self.subTest(text=text),self.assertRaisesRegex(p.Refused,"load-surface"):
                p.load_surface(text,self.py,self.py,self.fw)

    def test_same_strict_target_filter_does_not_ignore_sdkroot_or_unknown_dyld(self):
        self.assertEqual(p.forbidden_keys({"PATH","SDKROOT","DYLD_ARBITRARY_PRIVATE"}),{"SDKROOT","DYLD_ARBITRARY_PRIVATE"})
        self.assertEqual(p.forbidden_keys(p.CLEAN),set())
        with patch.dict(p.os.environ, {"SDKROOT": "not-public"}, clear=True):
            with self.assertRaisesRegex(p.Refused,"direct-python-not-exact-zero"):
                p.child(self.py)

    def test_host_gate_rejects_daily_compute_even_if_darwin_arm(self):
        e={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"sclsj/homebrew-12",
           "GITHUB_REF":"refs/heads/dot/monterey-libedit-direct-toolchain-preflight","GITHUB_SHA":"a"*40}
        self.assertTrue(p.is_host(e,"Darwin","arm64","15.8"))
        for update in ({"RUNNER_ENVIRONMENT":"self-hosted"},{"GITHUB_REF":"refs/heads/main"},{"GITHUB_ACTIONS":"false"}):
            self.assertFalse(p.is_host({**e,**update},"Darwin","arm64","15.8"))
        with patch.dict(p.os.environ, {**e,"RUNNER_ENVIRONMENT":"self-hosted"}, clear=True):
            with self.assertRaisesRegex(p.Refused,"not-hosted-reviewed-arm64"):
                p.measure(io.BytesIO(b"PATH\n"))

    def test_codesign_requires_strict_apple_anchor(self):
        with patch.object(p,"fail_call") as mocked:
            p.require_apple_signature(self.py,"interpreter-not-apple-signed")
        argv=mocked.call_args.args[0]
        self.assertEqual(argv[:5],["/usr/bin/codesign","--verify","--strict","-R","=anchor apple"])


if __name__=="__main__":
    unittest.main()
