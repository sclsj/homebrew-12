#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("stage2",Path(__file__).resolve().parents[1]/"scripts/launch-libedit-exact-runtime-stage2.py")
a=importlib.util.module_from_spec(sp)
sp.loader.exec_module(a)
HEX="a"*64
REAL={"GITHUB_ACTIONS":"true","RUNNER_ENVIRONMENT":"github-hosted","GITHUB_REPOSITORY":"sclsj/homebrew-12",
      "GITHUB_REF":a.REF,"GITHUB_SHA":"b"*40,"RUNNER_TEMP":"/private/testing"}
CLEAN={"PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C","LC_ALL":"C","TERM":"dumb","MACOSX_DEPLOYMENT_TARGET":"12.0"}
REPORT={"schema":1,"status":"exact-same-process-el-init-and-system-ncurses-hosted-only","formula":"libedit",
        "version":"20260512-3.1","source_sha256":a.SOURCE_SHA,"recipe_sha256":a.RECIPE_SHA,
        "original_archive_sha256":HEX,"audited_poured_binary_sha256":"b"*64,"poured_audit_sha256":"c"*64,
        "original_brew_metadata_sha256":"d"*64,"monterey_abi_verified":False,
        "monterey_native_runtime_verified":False,"release_or_cache_admitted":False}
OPT={"launcher":"/approved/launcher","uuid":"c"*32,"poured":"/scratch/poured","archive":"/scratch/archive",
     "source":"/scratch/source","metadata":"/scratch/metadata","expected":HEX}
ARGS=["--poured-audit","/scratch/poured","--archive","/scratch/archive","--archive-sha256",HEX,
      "--bottle-metadata","/scratch/metadata","--source-archive","/scratch/source"]
class R(Exception):
    pass

def mac():
    return (patch.object(a.platform,"system",return_value="Darwin"),
            patch.object(a.platform,"machine",return_value="arm64"),
            patch.object(a.platform,"mac_ver",return_value=("15.5",(),'')),
            patch.object(Path,"is_dir",return_value=True))

class Stage2(unittest.TestCase):
    def test_genuine_ref_and_forwarded_env_no_spoof(self):
        with contextlib.ExitStack() as stack:
            for p in mac(): stack.enter_context(p)
            a.real_host(REAL)
            for patching in ({"GITHUB_REF":"refs/heads/dot/monterey-libedit-pinned-app-provider"},
                             {"GITHUB_SHA":"unknown"},{"RUNNER_ENVIRONMENT":"self-hosted"}):
                with self.assertRaisesRegex(a.Refused,"not-genuine-runtime-ref"):
                    a.real_host(REAL|patching)
        forwarded=a.forwarded(REAL|{"DYLD_LIBRARY_PATH":"opaque","SDKROOT":"opaque","UNKNOWN":"opaque"},CLEAN)
        self.assertEqual(forwarded,REAL|CLEAN)
        with self.assertRaisesRegex(a.Refused,"default-toolchain-not-exact"):
            a.forwarded(REAL,CLEAN|{"SDKROOT":"fake"})

    def test_old_args_and_strict_original_witness_report(self):
        self.assertEqual(a.original_args(types.SimpleNamespace(**OPT)),ARGS)
        self.assertEqual(a.witness_report(json.dumps(REPORT),HEX),REPORT)
        for r in (REPORT|{"original_archive_sha256":"c"*64},REPORT|{"monterey_abi_verified":True},
                  REPORT|{"source_sha256":"0"*64},REPORT|{"extra":True}):
            with self.assertRaisesRegex(a.Refused,"old-witness-report-refused"):
                a.witness_report(json.dumps(r),HEX)
        with self.assertRaisesRegex(a.Refused,"old-witness-report-refused"):
            a.witness_report(json.dumps(REPORT)[:-1]+',"status":"override"}',HEX)

    def test_provider_before_exact_old_main_and_same_app_after(self):
        seq=[]
        origargv=sys.argv
        def provider(*args):
            seq.append("provider")
            print(a.TERMINAL.decode(),end="")
        def oldmain():
            seq.append("original")
            self.assertEqual(sys.argv[1:],ARGS)
            self.assertEqual(dict(a.os.environ),REAL|CLEAN)
            print(json.dumps(REPORT,sort_keys=True))
        def after(_,launcher,uuid):
            self.assertEqual((launcher,uuid),(Path(OPT["launcher"]),bytes.fromhex(OPT["uuid"])))
            seq.append("after")
        v=types.SimpleNamespace(pinned_app=lambda *_:None,Refused=R)
        m=types.SimpleNamespace(observe=after,Refused=R)
        h=types.SimpleNamespace(CLEAN=CLEAN,Refused=R,launch_blockers=lambda _:[])
        pack=(None,v,m,None,h)
        with contextlib.ExitStack() as stack:
            for plug in (*mac(), patch.dict(a.os.environ,REAL|CLEAN,clear=True),
                        patch.object(a,"provider_child",side_effect=provider),
                        patch.object(a,"verify_inputs",return_value={"immutable":"sample"}),
                        patch.object(a,"module",return_value=types.SimpleNamespace(main=oldmain))):
                stack.enter_context(plug)
            stdout=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            a.witness_child(pack,types.SimpleNamespace(**OPT))
        self.assertIs(sys.argv,origargv)
        self.assertEqual(seq,["provider","original","after"])
        self.assertEqual(json.loads(stdout.getvalue()),REPORT)

    def test_ready_child_accepts_only_negative_audit_reached_after_real_guard(self):
        for key in ("status","unexpected"):
            def guarded_verify(o):
                self.assertEqual(o.archive_sha256,"0"*64)
                self.assertEqual(o.poured_audit.name,"libedit-system-ncurses-proof-review.json")
                raise KeyError(key)
            old=types.SimpleNamespace(verify=guarded_verify)
            with self.subTest(key=key),patch.object(a,"ready_for_old") as ready, \
                 patch.object(a,"module",return_value=old),contextlib.redirect_stdout(io.StringIO()) as out:
                if key=="status":
                    a.witness_ready_child(None,None)
                    self.assertEqual(out.getvalue(),a.READY_CHILD.decode())
                else:
                    with self.assertRaisesRegex(a.Refused,"old-witness-refused"):
                        a.witness_ready_child(None,None)
                    self.assertEqual(out.getvalue(),"")
                ready.assert_called_once()

    def test_stage_outer_refuses_post_attestation_drift_before_result(self):
        h=types.SimpleNamespace(CLEAN=CLEAN)
        pack=(None,None,None,None,h)
        before=(Path(OPT["launcher"]),OPT["uuid"],"candidate","toolchain")
        opts=types.SimpleNamespace(mode="witness",**OPT)
        with contextlib.ExitStack() as stack:
            for plug in (*mac(),patch.dict(a.os.environ,REAL,clear=True),
                        patch.object(a,"verify_inputs",return_value={"x":1}),
                        patch.object(a,"attest",side_effect=[before,before[:-1]+("drift",)]),
                        patch.object(a,"invoke",return_value=types.SimpleNamespace(returncode=0,stdout=json.dumps(REPORT).encode())),
                        patch.object(a.sys,"stdin",types.SimpleNamespace(buffer=io.BytesIO(b"some-valid-list")))):
                stack.enter_context(plug)
            stdout=stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaisesRegex(a.Refused,"default-toolchain-not-exact"):
                a.parent(pack,opts)
            self.assertEqual(stdout.getvalue(),"")

if __name__=="__main__":
    unittest.main(verbosity=2)
