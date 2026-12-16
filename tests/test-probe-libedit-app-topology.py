#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import plistlib
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("libedit_topo",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-app-topology.py")
gate=importlib.util.module_from_spec(sp)
sp.loader.exec_module(gate)


class FakeRefused(Exception):
    pass


class StaticTopology(unittest.TestCase):
    def test_link_missing_wrong_type_never_followed_or_signature_checked(self):
        h=types.SimpleNamespace(Refused=FakeRefused)
        def stat_side(name,**kwargs):
            self.assertIs(kwargs["follow_symlinks"],False)
            if name=="missing": raise FileNotFoundError
            return types.SimpleNamespace(st_mode={"symlink":0o120777,"directory":0o040755,"other":0o010644}[name])
        with patch.object(gate.os,"stat",side_effect=stat_side),patch.object(gate.os,"open") as opn:
            for label in ("symlink","missing","directory","other"):
                self.assertEqual(gate.candidate(17,gate.ROOT,label,h),label)
            opn.assert_not_called()

    def test_apple_signature_identity_is_static_and_exact(self):
        before=types.SimpleNamespace(st_dev=1,st_ino=2,st_mode=0o100755,st_size=9,st_mtime_ns=4,st_ctime_ns=5)
        drift=types.SimpleNamespace(**(vars(before)|{"st_ino":3}))
        for after,signature,label in ((before,True,"regular-apple-exec"),(before,False,"regular-apple-not-proven-exec"),
                                      (drift,True,"regular-changed")):
            def verify(path,_):
                self.assertEqual(path,gate.ROOT/"Python")
                if not signature: raise FakeRefused("opaque raw test secret")
            h=types.SimpleNamespace(Refused=FakeRefused,require_apple_signature=verify)
            fake=types.SimpleNamespace(fileno=lambda:29)
            from contextlib import nullcontext
            with patch.object(gate,"kind",side_effect=[("regular",before),("regular",after)]), \
                 patch.object(gate.os,"open",return_value=29) as opened, \
                 patch.object(gate.os,"fdopen",return_value=nullcontext(fake)), \
                 patch.object(gate.os,"fstat",return_value=before), \
                 patch.object(Path,"lstat",return_value=before), \
                 patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p):
                self.assertEqual(gate.candidate(17,gate.ROOT,"Python",h),label)
                self.assertEqual(opened.call_args.args,("Python",gate.FLAGS))
                self.assertEqual(opened.call_args.kwargs,{"dir_fd":17})

    def test_plist_enum_never_reflects_opaque_cfvalue(self):
        from contextlib import nullcontext
        for val,label in (("Python","Python"),("Python3","Python3"),("Else/opaque","other-value"),(4,"other-value")):
            payload=plistlib.dumps({"CFBundleExecutable":val},fmt=plistlib.FMT_BINARY)
            before=types.SimpleNamespace(st_dev=1,st_ino=2,st_mode=0o100644,st_size=len(payload),st_mtime_ns=4,st_ctime_ns=5)
            fake=types.SimpleNamespace(fileno=lambda:29,read=lambda _:payload)
            with patch.object(gate,"kind",return_value=("regular",before)), \
                 patch.object(gate.os,"open",return_value=29),patch.object(gate.os,"fstat",return_value=before), \
                 patch.object(gate.os,"fdopen",return_value=nullcontext(fake)):
                self.assertEqual(gate.read_info(17),label)

    def test_workflow_topology_stops_at_symlinked_resources(self):
        before=types.SimpleNamespace(st_dev=1,st_ino=2,st_mode=0o040755,st_size=9,st_mtime_ns=4,st_ctime_ns=5)
        with patch.object(Path,"lstat",return_value=before),patch.object(Path,"resolve",autospec=True,side_effect=lambda p,**_:p), \
             patch.object(gate.os,"fstat",return_value=before),patch.object(gate,"open_read",return_value=8) as opened, \
             patch.object(gate,"kind",return_value=("symlink",None)):
            r=gate.topology(None)
            self.assertEqual(r["resources"],"symlink")
            self.assertTrue(all(v=="uninspected" for x,v in r.items() if x!="resources"))
            self.assertEqual(opened.call_count,1)


if __name__=="__main__":
    unittest.main(verbosity=2)
