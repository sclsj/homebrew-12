#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("libedit_preflight",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-direct-provider-witness.py")
gate=importlib.util.module_from_spec(sp)
sp.loader.exec_module(gate)
X=Path("/Applications/Xcode_16.4.app")
P=X/"Contents/Developer/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3"
F=P.parent.parent/"Python3"

class Preflight(unittest.TestCase):
    def test_host_exact_and_launcher_not_fooled_by_alias(self):
        e={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"sclsj/homebrew-12",
           "GITHUB_REF":gate.BRANCH,"GITHUB_SHA":"a"*40}
        self.assertTrue(gate.host(e,"Darwin","arm64","15.5"))
        for changes in ({"GITHUB_REF":gate.BRANCH+"-copy"},{"RUNNER_ENVIRONMENT":"self-hosted"},{"GITHUB_SHA":"unknown"}):
            self.assertFalse(gate.host(e|changes,"Darwin","arm64","15.5"))

    def test_one_apple_image_and_no_competing_images(self):
        images=[(str(P),1),(str(F),2),("/usr/lib/libSystem.B.dylib",3),(gate.APPLE,4)]
        gate.image_gate(images,P,F,require_apple=True)
        gate.image_gate(images[:-1],P,F,require_apple=False)
        for extra in ("/usr/lib/libncurses.dylib",
                      "/usr/lib/libedit.3.dylib",
                      "/opt/homebrew/lib/libcurses.dylib",
                      "/System/Library/Frameworks/Python3.framework/Versions/3.8/Python3"):
            with self.subTest(extra=extra), self.assertRaises(gate.Refused):
                gate.image_gate(images+[(extra,5)],P,F,require_apple=True)
        with self.assertRaises(gate.Refused):
            gate.image_gate(images[:-1],P,F,require_apple=True)
        with self.assertRaises(gate.Refused):
            gate.image_gate(images+[(gate.APPLE,7)],P,F,require_apple=True)

    def test_opaque_or_noncanonical_image_refused(self):
        self.assertEqual(gate.canonical_image(gate.APPLE.encode()),gate.APPLE)
        for raw in (None,b"relative.dylib",b"/usr/lib/../local/source.dylib",b"/usr//lib/ncurses.dylib",b"/usr/lib/\x01"):
            with self.subTest(raw=raw), self.assertRaises(gate.Refused):
                gate.canonical_image(raw)

    def test_hash_drift_refused_before_signature_load_or_execution(self):
        class HelperFailure(Exception):
            pass
        seen=[]
        clang=X/"clang"
        entries={P:"python_sha256",F:"python_framework_sha256",clang:"clang_sha256"}
        bad={"file":None}
        h=types.SimpleNamespace(XCODE=X,CLANG="clang",Refused=HelperFailure,
            select_xcode=lambda p:p,select_direct=lambda p:(P,F),within=lambda p,*args:p,
            sdk_checked=lambda p:(p/"SDKSettings.json",gate.TOOLCHAIN["sdk_settings_sha256_not_full_sdk"],(1,2)),
            require_apple_signature=lambda p,*_:seen.append(("codesign",p)),
            inspect_load_surface=lambda *p:seen.append(("otool",p)))
        h.ordinary=lambda p,*args: ("0"*64 if p==bad["file"] else gate.TOOLCHAIN[entries[p]],b"",(10,20))
        with patch.object(gate.os,"access",return_value=True):
            python,fw,_=gate.exact_toolchain(h)
            self.assertEqual((python,fw),(P,F))
            self.assertTrue(seen)
            for bad_file in entries:
                bad["file"]=bad_file
                seen.clear()
                with self.assertRaisesRegex(gate.Refused,"prelaunch-toolchain-not-exact"):
                    gate.exact_toolchain(h)
                self.assertEqual(seen,[])
            bad["file"]=None
            h.sdk_checked=lambda p:(p/"SDKSettings.json","0"*64,(1,2))
            with self.assertRaisesRegex(gate.Refused,"prelaunch-toolchain-not-exact"):
                gate.exact_toolchain(h)
            self.assertEqual(seen,[])

    def test_failure_transport_reports_fixed_enum_only(self):
        raw=b"PRIVATE-URI-DO-NOT-REPORT"
        self.assertEqual(set(gate.CHILD_EXIT),set(gate.CHILD_FAILURES))
        self.assertEqual(len(set(gate.CHILD_EXIT.values())),len(gate.CHILD_FAILURES))
        for reason, rc in gate.CHILD_EXIT.items():
            with self.subTest(reason=reason):
                with self.assertRaises(gate.Refused) as got:
                    gate.check_child_result(types.SimpleNamespace(returncode=rc,stdout=raw))
                self.assertEqual(str(got.exception),reason)
        for rc, label in ((-11,"direct-launch-no-result"),(1,"direct-launch-no-result"),
                          (255,"direct-launch-no-result"),(0,"direct-launch-result-invalid")):
            with self.subTest(rc=rc), self.assertRaises(gate.Refused) as got:
                gate.check_child_result(types.SimpleNamespace(returncode=rc,stdout=raw))
            self.assertEqual(str(got.exception),label)
        gate.check_child_result(types.SimpleNamespace(returncode=0,stdout=gate.TERMINAL))

    def test_census_exact_reasons(self):
        images=[(str(P),1),(str(F),2),("/usr/lib/libSystem.B.dylib",3),(gate.APPLE,4)]
        cases=[
            (images[1:],"provider-census-pinned-images"),
            (images+[("/usr/lib/libncurses.dylib",5)],"provider-census-curses-not-exclusive"),
            (images[:-1],"provider-census-fixed-image-missing"),
            (images+[("/opt/homebrew/lib/anything.dylib",5)],"provider-census-out-of-scope-image"),
            (images+[("/usr/lib/libedit.3.dylib",5)],"provider-census-libedit-present"),
            (images+[("/System/Library/Frameworks/Python3.framework/Versions/3.8/Python3",5)],
             "provider-census-competing-python"),
            (images+[(gate.APPLE,7)],"provider-census-unavailable"),
        ]
        for rows, reason in cases:
            with self.subTest(reason=reason), self.assertRaises(gate.Refused) as got:
                gate.image_gate(rows,P,F,require_apple=True)
            self.assertEqual(str(got.exception),reason)


if __name__=="__main__":
    unittest.main(verbosity=2)
