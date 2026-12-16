#!/usr/bin/env python3
import contextlib
import hashlib
import importlib.util
import io
from pathlib import Path
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("fixed_app_provider",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-pinned-app-provider.py")
a=importlib.util.module_from_spec(sp)
sp.loader.exec_module(a)
L=a.FRAMEWORK.parent/"bin/python3"
UUID="ab"*16

class FixtureRefused(Exception):
    pass

class FixedAppProvider(unittest.TestCase):
    def mock(self,events,fail=None):
        def f(step,ret=None):
            def call(*args):
                events.append((step,*args))
                if step==fail:
                    raise FixtureRefused("provider-census-fixture-private")
                return ret
            return call
        m=types.SimpleNamespace(Refused=FixtureRefused,candidate_sample=f("hash",(a.APP_SHA,b"",())),
                                child=f("before"),observe=f("after"))
        p=types.SimpleNamespace(Refused=FixtureRefused,live_probe=f("provider",True))
        h=types.SimpleNamespace(Refused=FixtureRefused,launch_blockers=lambda _:[])
        return m,p,h

    def test_current_immutable_helper_and_original_competitor_refusals(self):
        m,p,h=a.helpers()
        self.assertEqual(a.APP,m.APP)
        self.assertEqual(a.FRAMEWORK,m.FRAMEWORK)
        self.assertEqual(a.APPLE,p.APPLE)
        rows=((str(a.APP),1),(str(a.FRAMEWORK),2),(a.APPLE,3))
        p.image_gate(rows,a.APP,a.FRAMEWORK,require_apple=True)
        for extra in ("/usr/lib/libncurses.dylib","/usr/lib/libedit.3.dylib",
                      "/opt/homebrew/lib/libncurses.dylib"):
            with self.subTest(extra=extra),self.assertRaises(p.Refused):
                p.image_gate(rows+((extra,4),),a.APP,a.FRAMEWORK,require_apple=True)
        with self.assertRaises(p.Refused):
            p.image_gate(((str(L),1),*rows[1:]),a.APP,a.FRAMEWORK,require_apple=True)
        for post in (False,True):
            a.provider_snapshot_gate(p.image_gate,rows,L,require_apple=post)
            with self.assertRaisesRegex(a.Refused,"fixed-provider-census-refused"):
                a.provider_snapshot_gate(p.image_gate,rows+((str(L),4),),L,require_apple=post)
            with self.assertRaisesRegex(a.Refused,"fixed-provider-census-refused"):
                a.provider_snapshot_gate(p.image_gate,rows+((str(L),4),),
                                         L.with_name("python3.9"),require_apple=post)

    def test_child_authorizes_only_exact_app_after_main_handshake(self):
        events=[]
        m,p,h=self.mock(events)
        with contextlib.redirect_stdout(io.StringIO()):
            a.proof_child(m,p,h,L,UUID)
        self.assertEqual([e[0] for e in events],["hash","before","provider","after","hash"])
        self.assertEqual(events[1],("before",p,h,L,a.APP_SHA,UUID))
        self.assertEqual(events[2],("provider",a.APP,a.FRAMEWORK))
        self.assertEqual(events[3],("after",p,L,bytes.fromhex(UUID)))

    def test_runtime_snapshot_wrapper_cannot_admit_both_app_and_launcher(self):
        _,p,_=a.helpers()
        rows=((str(a.APP),1),(str(a.FRAMEWORK),2),(a.APPLE,3),(str(L),4))
        seen=[]
        def old_gate(rows,python,framework,*,require_apple):
            seen.append((python,framework,require_apple))
            p.image_gate(rows,python,framework,require_apple=require_apple)
        def synthetic_provider(python,framework):
            # A global injection is how the immutable original function uses its census.
            image_gate(rows,python,framework,require_apple=True)
            return True
        wrap=types.SimpleNamespace(live_probe=synthetic_provider,image_gate=old_gate)
        with self.assertRaisesRegex(a.Refused,"fixed-provider-census-refused"):
            a.provider_probe(wrap,L)
        self.assertEqual(seen,[(a.APP,a.FRAMEWORK,True)])

    def test_pin_or_preflight_failure_never_calls_provider(self):
        for fail in ("hash","before"):
            events=[]
            m,p,h=self.mock(events,fail)
            with self.subTest(fail=fail),self.assertRaisesRegex(a.Refused,"main-identity-before-provider-refused"):
                a.proof_child(m,p,h,L,UUID)
            self.assertNotIn("provider",[e[0] for e in events])
        events=[]
        m,p,h=self.mock(events)
        m.candidate_sample=lambda _:("0"*64,b"",())
        with patch.object(a,"qualify",return_value=(L,None)),patch.object(a.subprocess,"run") as launched:
            with self.assertRaisesRegex(a.Refused,"app-hash-not-exact"):
                a.run(m,p,h)
            launched.assert_not_called()

    def test_provider_and_main_after_failures_do_not_issue_marker(self):
        for fail,code in (("provider","fixed-provider-census-refused"),
                          ("after","main-identity-after-provider-refused")):
            m,p,h=self.mock([],fail)
            with self.subTest(fail=fail),contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaisesRegex(a.Refused,code):
                    a.proof_child(m,p,h,L,UUID)
                self.assertEqual(output.getvalue(),"")

    def test_success_transport_has_exact_three_lines_and_no_private_fallback(self):
        def r(rc,b):
            return types.SimpleNamespace(returncode=rc,stdout=b)
        a.check_child(r(0,a.TERM))
        for c in (0,-11,1,31):
            with self.assertRaisesRegex(a.Refused,
            "app-child-output-not-exact|app-launch-refused|fixed-provider-refused"):
                a.check_child(r(c,b"opaque private data never copied"))

if __name__=="__main__":
    unittest.main(verbosity=2)
