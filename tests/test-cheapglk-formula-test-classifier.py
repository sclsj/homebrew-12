import json
from pathlib import Path
from runpy import run_path
import subprocess
import sys
import tempfile
import unittest

S = Path(__file__).resolve().parents[1]/"scripts/classify-cheapglk-formula-test.py"
M = run_path(str(S))
PHASE = "ordinary-source-formula-test"


class FormulaTestClassifierTest(unittest.TestCase):
    def run_classify(self, process="", compiler=None, sandbox="", status=1):
        return M["classify"](PHASE,status,process,compiler or [],sandbox,
                             "complete-bounded","sampled-reviewed-log-names")

    def test_brew_timeout_is_not_invented_from_code_one(self):
        row=self.run_classify("Error: cheapglk: failed\nsecret unrelated")
        self.assertEqual(row["observed"],["brew-test-failed-without-specific-error"])
        self.assertEqual(row["test_completion"],"ordinary-nonzero-test-exit")
        self.assertEqual(self.run_classify("execution expired\n")["observed"],["brew-ruby-test-timeout-reported"])
        row=self.run_classify(status=124)
        self.assertEqual(row["observed"],["no-specific-diagnostic-observed"])
        self.assertEqual(row["test_completion"],"exit-124-timeout-convention-only")
        self.assertEqual(self.run_classify(status=143)["test_completion"],"signal-convention-exit-observed")

    def test_formula_compile_and_link_signatures(self):
        cases=(
            ("test.c:1:10: fatal error: 'glk.h' file not found","compiler-header-unavailable"),
            ("test.c:2:2: error: conflicting types for 'glk_main'","compile-error-diagnostic"),
            ('ld: library "cheapglk" not found',"linker-library-or-architecture-diagnostic"),
            ("Undefined symbols for architecture arm64:\n  _glk_main","linker-undefined-symbols"),
            ("ld: symbol(s) not found for architecture arm64","linker-undefined-symbols"),
            ("clang: error: linker command failed with exit code 1","linker-command-rejected"),
            ("dyld[2927]: Library not loaded: /private/private-name","consumer-runtime-loader-error"),
        )
        for error, want in cases:
            with self.subTest(want=want):
                result=self.run_classify("Error: cheapglk: failed\n",compiler=[error])
                self.assertIn(want,result["observed"])
                self.assertNotIn("brew-test-failed-without-specific-error",result["observed"])

    def test_assertion_banner_exit_status_and_tooling(self):
        for log,want in (
            ('Minitest::Assertion\nExpected "private stdout" to match "1.0.7".','version-banner-assertion-rejected'),
            (r'Expected "secret" to match /1\.0\.7/.','version-banner-assertion-rejected'),
            ("Expected: 0\n  Actual: 1","test-executable-nonzero-exit-assertion"),
            ("xcrun: error: invalid active developer path","apple-toolchain-selection-refused"),
            ("Bundler::GemNotFound: private gem path","brew-ruby-or-test-bootstrap-error"),
            ("Error: Testing requires the latest version of cheapglk","brew-test-precondition-refused"),
            ("Failed to fetch test resources.","brew-test-resource-fetch-error"),
            ("sandbox-exec: sandbox_apply: Operation not permitted","sandbox-launch-or-initialization-refused"),
        ):
            self.assertIn(want,self.run_classify(log)["observed"])

    def test_sandbox_event_is_not_promoted_to_cause(self):
        row=self.run_classify("Error: cheapglk: failed",
                              sandbox="Sandbox: clang(189) deny(1) file-read-data private-path\n")
        self.assertEqual(row["sandbox_denial"],"observed-not-attributed")
        self.assertEqual(row["observed"],["brew-test-failed-without-specific-error"])
        self.assertNotIn("private-path",json.dumps(row))

    def test_safe_log_sampling_and_command_output_contains_no_raw_text(self):
        with tempfile.TemporaryDirectory() as d:
            work=Path(d)
            outer=work/"ordinary-source-formula-test.log"
            outer.write_text("Error: cheapglk: failed")
            logs=work/"cheapglk"
            logs.mkdir()
            (logs/"test.01.clang.log").write_text("test.c:99:1: error: DO_NOT_RELAY")
            (logs/"test.sandbox.log").write_text("Sandbox: compiler(3) deny(1) file-read-data /PRIVATE")
            (logs/"unrelated.log").write_text("execution expired")
            alias=work/"log-alias"
            alias.symlink_to(outer)
            self.assertEqual(M["read_sample"](alias)[1],"refused")
            p=subprocess.run([sys.executable,str(S),PHASE,"1",str(outer),str(logs)],
                             text=True,capture_output=True,check=False)
            self.assertEqual(p.returncode,2)
            self.assertNotIn("DO_NOT_RELAY",p.stdout)
            self.assertNotIn("/PRIVATE",p.stdout)
            self.assertEqual(p.stderr,"")
            self.assertEqual(len(p.stdout.splitlines()),1)
            obj=json.loads(p.stdout.rstrip().split("::",2)[-1])
            self.assertEqual(obj["observed"],["compile-error-diagnostic"])
            self.assertEqual(obj["sandbox_denial"],"observed-not-attributed")

    def test_large_log_sample_does_not_create_anchored_fake_error(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"big.log"
            p.write_bytes(b"x"*(M["CHUNK"]*2+1)+b"Undefined symbols:\n")
            s,status=M["read_sample"](p)
            self.assertEqual(status,"sampled-head-tail")
            row=self.run_classify(s)
            self.assertNotIn("linker-undefined-symbols",row["observed"])


if __name__=="__main__":
    unittest.main()
