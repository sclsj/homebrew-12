#!/usr/bin/env python3
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("stage2_diagnostic",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-stage-two-preflight-diagnostic.py")
a=importlib.util.module_from_spec(sp)
sp.loader.exec_module(a)

REF="refs/heads/dot/monterey-libedit-runtime-witness"

class F(Exception):
    pass

class Diagnostic(unittest.TestCase):
    def test_only_finite_opaque_environment_categories(self):
        base={"GITHUB_REF":"expected","PATH":"a","other-known":"b"}
        self.assertIsNone(a.env_delta(base,base))
        for key,label in (("SDKROOT","ready-child-sdkroot-present"),("DEVELOPER_DIR","ready-child-developer-dir-present"),
            ("DYLD_TEST","ready-child-dyld-key-present"),("PYTHONPATH","ready-child-python-flag-present"),
            ("__PYVENV_LAUNCHER__","ready-child-pyvenv-launcher-key"),("opaque-name","ready-child-other-extra-env")):
            with self.subTest(key=key):
                self.assertEqual(a.env_delta(base|{key:"opaque-value"},base),label)
        self.assertEqual(a.env_delta({"GITHUB_REF":"expected"},base),"ready-child-required-env-missing")
        self.assertEqual(a.env_delta(base|{"PATH":"drift"},base),"ready-child-env-value-drift")

    def test_narrow_negative_audit_does_not_reach_original_full_path(self):
        def expected(o):
            self.assertEqual(o.archive_sha256,"0"*64)
            self.assertEqual(o.poured_audit.name,"libedit-system-ncurses-proof-review.json")
            raise KeyError("status")
        def old_refused(_):
            raise F("orchestrator-environment-override")
        outer=types.SimpleNamespace(Refused=F,ROOT=Path("/fixed"),WITNESS="pinned",REF=REF,
             READY_CHILD=b"approved-ready-marker\n",real_host=lambda _:None,forwarded=lambda *_:{},
             ready_for_old=lambda *_:None,module=lambda _:types.SimpleNamespace(verify=expected,Refused=F))
        pack=(None,None,None,None,types.SimpleNamespace(CLEAN={}))
        with patch.dict(a.os.environ,{"GITHUB_REF":REF},clear=True), \
             patch.object(a,"env_delta",return_value=None),contextlib.redirect_stdout(io.StringIO()) as output:
            a.ready(outer,pack,Path("/approved"),"0"*32)
        self.assertEqual(output.getvalue(),outer.READY_CHILD.decode())
        outer.module=lambda _:types.SimpleNamespace(verify=old_refused,Refused=F)
        with patch.dict(a.os.environ,{"GITHUB_REF":REF},clear=True),patch.object(a,"env_delta",return_value=None), \
             self.assertRaisesRegex(a.Refused,"old-verifier-env-check-refused"):
            a.ready(outer,pack,Path("/approved"),"0"*32)

    def test_extra_ready_environment_is_never_ignored(self):
        def must_not_run(*_):
            self.fail("production readiness crossed forbidden environment")
        prep=types.SimpleNamespace(Refused=F,REF=REF,real_host=lambda _:None,forwarded=lambda *_:{"GITHUB_REF":REF},
                                  ready_for_old=must_not_run)
        pack=(None,None,None,None,types.SimpleNamespace(CLEAN={}))
        with patch.dict(a.os.environ,{"GITHUB_REF":REF,"__PYVENV_LAUNCHER__":"opaque-value"},clear=True):
            with self.assertRaisesRegex(a.Refused,"ready-child-pyvenv-launcher-key"):
                a.ready(prep,pack,Path("/approved"),"0"*32)

    def test_app_digest_and_sdk_version_are_not_the_same_refusal(self):
        app=Path("/fixed/python")
        sdk=Path("/fixed/SDK/SDKSettings.json")
        x=types.SimpleNamespace(Refused=F,BASE=["xcrun"],query=lambda _,opt:b"99.0\n",
             exact_path=lambda *args:None,only_line=lambda raw,why:raw.decode().strip(),
             default_equivalence=lambda *_:self.fail("unexpected later stage"))
        v=types.SimpleNamespace(Refused=F,APP=app,FRAMEWORK=Path("/fixed/framework"))
        def bad_app(*_):
            raise F("app-hash-not-exact")
        v.pinned_app=bad_app
        m=types.SimpleNamespace(Refused=F,disk_uuid=lambda _:bytes.fromhex("1"*32))
        p=types.SimpleNamespace(Refused=F,clean_shell=lambda *_:None,
           exact_toolchain=lambda _:(Path("/fixed/launcher"),v.FRAMEWORK,({"clang_sha256":Path("/fixed/clang")},None,sdk,None,None)))
        h=types.SimpleNamespace(Refused=F,require_apple_signature=lambda *_:None,fail_call=lambda *_,**__:b"bounded")
        with self.assertRaisesRegex(a.Refused,"app-fixed-digest-refused"):
            a.measured(None,(x,v,m,p,h),b"")
        v.pinned_app=lambda *_:("0"*64,b"",())
        with self.assertRaisesRegex(a.Refused,"default-sdk-version-refused"):
            a.measured(None,(x,v,m,p,h),b"")

    def test_child_transport_discards_private_stdout_on_refusal(self):
        h=types.SimpleNamespace(SYSTEM_ENV="/usr/bin/env",CLEAN={})
        for rc,why in ((-9,"ready-child-invocation-refused"),
                       (a.NUM["ready-child-sdkroot-present"],"ready-child-sdkroot-present"),
                       (0,"ready-child-terminal-refused")):
            with self.subTest(rc=rc),patch.object(a.subprocess,"run",
                                   return_value=types.SimpleNamespace(returncode=rc,stdout=b"PRIVATE-BYTES")):
                with self.assertRaisesRegex(a.Refused,why):
                    a.invoke(h,Path("/fixed"),"a"*32,"ready-child",{},b"ok")

if __name__=="__main__":
    unittest.main(verbosity=2)
