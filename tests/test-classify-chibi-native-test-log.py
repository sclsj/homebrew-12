#!/usr/bin/env python3
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
SCRIPT=ROOT/"scripts/classify-chibi-native-test-log.py"
s=importlib.util.spec_from_file_location("classifier",SCRIPT)
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)


class NativeTestGuard(unittest.TestCase):
    def test_permission_and_formula_failure_classifications_never_echo_data(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"log"
            for raw,expected in (
                (b"sandbox-exec: sandbox_apply: Operation not permitted /Users/private/secret","sandbox-apply-refused"),
                (b"CHIBI_NATIVE_NETWORK_FAIL=control-loopback-network-permitted\r\nprivate path!","control-loopback-network-permitted"),
                (b"Minitest::Assertion: actual SECRET token","formula-test-assertion-failed"),
                (b"CHIBI_NATIVE_NETWORK_FAIL=ATTACKER_SUPPLIED\n","unclassified"),
                (b"Errno::ENOTTY\nexecution expired\n","multiple-failure-signals"),
            ):
                with self.subTest(expected=expected):
                    p.write_bytes(raw)
                    out=subprocess.check_output([sys.executable,str(SCRIPT),str(p)],text=True)
                    self.assertEqual(out,expected+"\n")

    def test_no_unknown_value_from_missing_symlink_or_large_log(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/"data"
            self.assertIsNone(m.read_local(p))
            p.write_bytes(b"x"*(m.MAX+1))
            self.assertIsNone(m.read_local(p))
            link=p.with_name("link");link.symlink_to(p)
            self.assertIsNone(m.read_local(link))
            self.assertEqual(m.classify(m.read_local(link)),"empty-or-unavailable")

    def test_runner_enforces_canary_before_one_unwrapped_test_and_keeps_deny_network_install(self):
        flow=(ROOT/"scripts/hosted-fixed-chibi-scheme-public-preview.sh").read_text()
        ruby=(ROOT/"tests/fixed-chibi-native-test-network.rb").read_text()
        self.assertIn('/usr/bin/sandbox-exec -p "$sandbox" "$brew" install chibi-scheme',flow)
        self.assertNotIn('/usr/bin/sandbox-exec -p "$sandbox" "$brew" test chibi-scheme',flow)
        self.assertEqual(flow.count('"$brew" test chibi-scheme'),1)
        self.assertLess(flow.index("fixed-chibi-native-test-network.rb"),flow.index('"$brew" test chibi-scheme'))
        for s in ("Sandbox.available?", ".network_access_allowed?(:test) == false", "sandbox.deny_all_network",
                  "sandbox.run", "Errno::EACCES, Errno::EPERM", "TCPServer.new(\"127.0.0.1\", 0)"):
            self.assertIn(s,ruby)
        self.assertEqual(ruby.count("verify_loopback.call"),2)


if __name__=="__main__":
    unittest.main()
