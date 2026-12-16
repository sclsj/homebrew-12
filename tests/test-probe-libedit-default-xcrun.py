#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("default_xcrun_probe",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-default-xcrun.py")
a=importlib.util.module_from_spec(sp);sp.loader.exec_module(a)
SDK=Path("/Applications/Xcode_16.4.app/ReviewedSDK/SDKSettings.json")
CLANG=Path("/Applications/Xcode_16.4.app/ReviewedToolchain/clang")
FILE_SAMPLE=("a"*64,b"",("stamp",))
PINS=({"clang_sha256":CLANG},{"clang_sha256":FILE_SAMPLE},SDK,"b"*64,("sdk-stamp",))
REPORT={"status":"pinned-app-fixed-apple-provider-observed","scope":"macos-fifteen-hosted-no-build",
        "python_app_sha256":"af6437511753f01fee16cfab68d092dfb207a68e78b8b330bb5408488d0465e2",
        "direct_mask":"0000000","libedit_built_or_loaded":False,"curses_function_executed":False,
        "monterey_abi_verified":False,"native_monterey_verified":False,"publication_admitted":False}

class Rejected(Exception):
    pass

class DefaultXcrun(unittest.TestCase):
    def helper(self, responses={}, drift=False):
        trace=[]
        env={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","MACOSX_DEPLOYMENT_TARGET":"12.0"}
        show={
            tuple(a.BASE+["--show-sdk-path"]):(str(SDK.parent)+"\n").encode(),
            tuple(a.BASE+["--show-sdk-version"]):b"15.5\n",
            tuple(a.BASE+["--find","clang"]):(str(CLANG)+"\n").encode(),
            tuple(a.BASE+["clang","--version"]):b"identical signed clang version\n",
            (str(CLANG),"--version"):b"identical signed clang version\n",
        }
        show.update(responses)
        def call(args,reason,*,capture,explicit_env):
            self.assertIs(explicit_env,env)
            self.assertTrue(capture)
            trace.append(tuple(args))
            value=show[tuple(args)]
            return value.pop(0) if isinstance(value,list) else value
        h=types.SimpleNamespace(Refused=Rejected,CLEAN=env,XCODE=SDK.parents[1],
              fail_call=call, sdk_checked=lambda _:(SDK,"b"*64,("sdk-stamp",)),
              ordinary=lambda *args: (("0"*64,b"",()) if drift else FILE_SAMPLE))
        return h,trace

    def test_full_default_equivalence_and_repeated_default_queries(self):
        h,t=self.helper()
        with patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p):
            a.default_equivalence(h,PINS)
        for sub in (["--show-sdk-path"],["--show-sdk-version"],["--find","clang"]):
            self.assertEqual(t.count(tuple(a.BASE+sub)),2)
        self.assertEqual(t.count(tuple(a.BASE+["clang","--version"])),1)
        self.assertIn((str(CLANG),"--version"),t)

    def test_sdk_and_clang_mismatch_do_not_launch_any_compiler(self):
        for sub,resp,why in ((["--show-sdk-path"],b"/wrong-sdk\n","default-xcrun-sdk-not-exact"),
          (["--show-sdk-version"],b"26.2\n","default-xcrun-sdk-not-exact"),
          (["--find","clang"],b"/wrong/clang\n","default-xcrun-clang-not-exact")):
            h,t=self.helper({tuple(a.BASE+sub):resp})
            with self.subTest(sub=sub),patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p):
                with self.assertRaisesRegex(a.Refused,why):
                    a.default_equivalence(h,PINS)
            self.assertFalse(any(x[-1]=="--version" for x in t))

    def test_dispatch_output_and_after_default_change_refuse(self):
        for response,why in (({tuple(a.BASE+["clang","--version"]):b"new compiler\n"},"default-xcrun-dispatch-not-exact"),
            ({tuple(a.BASE+["--show-sdk-path"]):[(str(SDK.parent)+"\n").encode(),b"/other\n"]},"default-xcrun-sdk-not-exact")):
            h,_=self.helper(response)
            with patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p):
                with self.assertRaisesRegex(a.Refused,why):
                    a.default_equivalence(h,PINS)

    def test_provider_result_is_separate_exact_gate(self):
        a.identity(REPORT)
        with self.assertRaisesRegex(a.Refused,"same-run-provider-not-exact"):
            a.identity(REPORT|{"extra":True})
        v=types.SimpleNamespace(Refused=Rejected,helpers=lambda:(0,0,0),run=lambda *_:{"status":"wrong"})
        with patch.object(a,"default_equivalence") as called:
            with self.assertRaisesRegex(a.Refused,"same-run-provider-not-exact"):
                a.run(v)
            called.assert_not_called()

    def test_forbidden_environment_and_pin_drift_fail(self):
        h,t=self.helper()
        h.CLEAN={"SDKROOT":"/fake"}
        with self.assertRaisesRegex(a.Refused,"fixed-toolchain-not-exact"):
            a.default_equivalence(h,PINS)
        self.assertEqual(t,[])
        h,t=self.helper(drift=True)
        with patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p):
            with self.assertRaisesRegex(a.Refused,"default-xcrun-clang-not-exact"):
                a.default_equivalence(h,PINS)
        self.assertFalse(any(x[-1]=="--version" for x in t))

if __name__=="__main__":
    unittest.main(verbosity=2)
