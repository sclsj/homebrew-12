import hashlib
import json
from pathlib import Path
import plistlib
from runpy import run_path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/probe-monterey-private-inputs.py"
M = run_path(str(SCRIPT))
C = run_path(str(Path(__file__).with_name("test-monterey-cache-exports.py")))
S = run_path(str(Path(__file__).with_name("test-monterey-sdk-probe.py")))


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    raw = json.dumps(value).encode()
    path.write_bytes(raw)
    return digest(raw)


class PrivateSmokeTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name).resolve()
        self.args = SimpleNamespace(**{k: self.work/k for k in (
            "policy", "sdk_lock", "cache_lock", "system_version", "compiler",
            "scratch", "sdk_dir", "cache_dir")})
        self.args.scratch.mkdir(mode=0o700)
        self.args.cache_dir.mkdir()
        self.args.sdk_dir.mkdir()
        self.args.compiler.write_bytes(b"synthetic compiler witness -- never executed")
        self.args.compiler.chmod(0o700)
        self.clang = digest(self.args.compiler.read_bytes())
        self.cache_lock, bufs = C["cache_fixture"](split=True)
        for f, b in zip(self.cache_lock["files"], bufs):
            b = bytearray(b)
            struct.pack_into("<Q", b, 104, 1)
            f["sha256"] = digest(b)
            (self.args.cache_dir/f["name"]).write_bytes(b)
        self.product = {"ProductName": "macOS", "ProductVersion": "12.6.7",
                        "ProductBuildVersion": "21G651"}
        self.sdk_files = {"SDKSettings.json": b'{"Version":"12.3","CanonicalName":"macosx12.3"}',
                          "usr/include/Availability.h": b"fixture only",
                          "usr/lib/libSystem.tbd": b"fixture only"}
        self.sdk_lock = {"schema": 1, "authorization": "authorized-local-apple-sdk",
                         "sdk_version": "12.3", "clang_sha256": self.clang}
        self.policy = {"schema": 1, "mode": "private-authorized-read-only-smoke",
                       "snapshot": {"product_version": "12.6.7", "product_build": "21G651"},
                       "sdk": {"version": "12.3", "clang_sha256": self.clang},
                       "cache": {"arch": "arm64e", "main_uuid": C["UUID1"],
                                 "provider": C["IMAGE"], "direct_export": "_entry"}}
        self.calls = []
        self.linked = S["exe"]()
        self.bad_diagnostic = None
        self.seal()

    def seal(self):
        raw = plistlib.dumps(self.product)
        self.args.system_version.write_bytes(raw)
        self.policy["snapshot"]["system_version_plist_sha256"] = digest(raw)
        for p, b in self.sdk_files.items():
            path = self.args.sdk_dir/p
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b)
        self.sdk_lock["witnesses"] = {p: digest(b) for p, b in self.sdk_files.items()}
        self.policy["sdk"]["lock_sha256"] = write_json(self.args.sdk_lock, self.sdk_lock)
        self.policy["cache"]["lock_sha256"] = write_json(self.args.cache_lock, self.cache_lock)
        self.args.policy_sha256 = write_json(self.args.policy, self.policy)

    def runner(self, work):
        def run(compiler, argv, source=None):
            self.calls.append(argv)
            self.assertEqual(compiler, self.args.compiler)
            if argv == ["--version"]:
                return S["result"](out="Apple clang version 17.0.0")
            self.assertIn("arm64-apple-macos12.0", argv)
            if "-fsyntax-only" in argv:
                if "__builtin_available" in source:
                    return S["result"]()
                return S["result"](rc=1, err=self.bad_diagnostic or
                    "fixture_after_monterey only available in macOS 13.0 [-Wunguarded-availability]")
            self.assertIn(str(self.args.sdk_dir), argv)
            self.assertTrue(work.is_relative_to(self.args.scratch))
            Path(argv[argv.index("-o")+1]).write_bytes(self.linked)
            return S["result"](err=f". {self.args.sdk_dir}/usr/include/Availability.h\n")
        return run

    def refuse(self, subtype, before_compiler=True):
        with self.assertRaisesRegex(M["Refused"], "^"+subtype+"$"):
            M["smoke"](self.args, self.runner)
        if before_compiler:
            self.assertEqual(self.calls, [])

    def test_real_synthetic_cache_and_macho_with_mocked_apple_compiler(self):
        M["smoke"](self.args, self.runner)
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(list(self.args.scratch.iterdir()), [])

    def test_same_snapshot_os_build_must_match_pinned_plist(self):
        self.product["ProductBuildVersion"] = "21G652"
        self.seal()
        self.refuse("snapshot-origin-refused")

    def test_wrong_cache_platform_with_independently_pinned_hash(self):
        f = self.args.cache_dir/self.cache_lock["files"][0]["name"]
        b = bytearray(f.read_bytes())
        struct.pack_into("<I", b, 216, 2)
        f.write_bytes(b)
        self.cache_lock["files"][0]["sha256"] = digest(b)
        self.seal()
        self.refuse("cache-provenance-or-export-refused")

    def test_stock_production_lane_refuses_simulator_locally_built_and_development(self):
        part = self.cache_lock["files"][1]
        f = self.args.cache_dir/part["name"]
        original = f.read_bytes()
        for offset, kind, value in ((220, "<I", 1 << 9), (220, "<I", 1 << 10), (104, "<Q", 0)):
            with self.subTest(offset=offset, value=value):
                b = bytearray(original)
                struct.pack_into(kind, b, offset, value)
                f.write_bytes(b)
                part["sha256"] = digest(b)
                self.seal()
                self.refuse("cache-provenance-or-export-refused")

    def test_wrong_main_uuid_in_cache_bytes_with_correct_sha(self):
        f = self.args.cache_dir/self.cache_lock["files"][0]["name"]
        b = bytearray(f.read_bytes())
        b[88:104] = b"\x33"*16
        f.write_bytes(b)
        self.cache_lock["files"][0]["sha256"] = digest(b)
        self.seal()
        self.refuse("cache-provenance-or-export-refused")

    def test_wrong_cache_machine_architecture_with_agreeing_locks(self):
        self.cache_lock["arch"] = self.policy["cache"]["arch"] = "arm64"
        self.seal()
        self.refuse("cache-provenance-or-export-refused")

    def test_absent_expected_direct_export_is_not_a_pass(self):
        self.policy["cache"]["direct_export"] = "_not_present"
        self.seal()
        self.refuse("cache-provenance-or-export-refused")

    def test_wrong_sdk_platform_with_independently_pinned_settings(self):
        self.sdk_files["SDKSettings.json"] = (
            b'{"Version":"12.3","CanonicalName":"macosx12.3",'
            b'"DefaultProperties":{"PLATFORM_NAME":"iphonesimulator"}}')
        self.seal()
        self.refuse("sdk-provenance-refused")

    def test_wrong_compiler_hash_refused_before_first_subprocess(self):
        self.args.compiler.write_bytes(b"private secret changed")
        self.refuse("compiler-pin-refused")

    def test_unrelated_negative_diagnostic_and_newer_sdk_link_are_refused(self):
        self.bad_diagnostic = "unrelated error containing private path"
        self.refuse("availability-diagnostics-refused", False)
        self.bad_diagnostic = None
        self.linked = S["exe"](sdk=0x000f0000)
        self.refuse("pinned-sdk-link-refused", False)

    def test_cli_does_not_disclose_private_values(self):
        self.args.compiler.write_bytes(b"private secret changed")
        argv = [sys.executable, str(SCRIPT)]
        for key, value in vars(self.args).items():
            argv.extend(["--"+key.replace("_", "-"), str(value)])
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "compiler-pin-refused\n")
        self.assertEqual(proc.stderr, "")


if __name__ == "__main__":
    unittest.main()
