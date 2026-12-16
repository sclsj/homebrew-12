from pathlib import Path
from runpy import run_path

HERE=Path(__file__).resolve().parent
_b=run_path(str(HERE.parent / "scripts/check-monterey-bound-imports.py"))
bound_audit,identities=[_b[k] for k in ("bound_audit","identities")]
_c=run_path(str(HERE / "test-monterey-cache-exports.py"))
inventory,cache_fixture,IMAGE,UUID1,UUID2=[_c[k] for k in ("inventory","cache_fixture","IMAGE","UUID1","UUID2")]

import copy
import hashlib
import struct
import unittest

def cache_import_root(name, rpaths=()):
    def path_command(op,value,minimum):
        s=value.encode()+b"\0"
        n=(minimum+len(s)+7)&~7
        return struct.pack("<III",op,n,minimum)+b"\0"*(minimum-12)+s.ljust(n-minimum,b"\0")
    cmds=path_command(0xc,name,24)
    cmds+=b"".join(path_command(0x8000001c,folder,12) for folder in rpaths)
    cmds+=struct.pack("<6I",0x32,24,1,0xc0000,0xf0000,0)
    bind=b"\x11\x40_entry\0\x70\0\x90\0"
    cmds+=struct.pack("<12I",0x80000022,48,0,0,32+len(cmds)+48,len(bind),0,0,0,0,0,0)
    return struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,3+len(rpaths),len(cmds),0x80,0)+cmds+bind

def cache_bound_fixture(*,raw=IMAGE,rpaths=(),split=True):
    lock,buffers=cache_fixture(split=split)
    db=inventory(lock,buffers)
    cacheid=identities.from_cache_record(db["providers"][IMAGE],db["provenance"])
    img=cache_import_root(raw,rpaths)
    h=hashlib.sha256(img).hexdigest()
    root="/fixture/bin/app"
    inv={"schema":1,"namespace":"two-level","inventory_complete":True,"root":root,
         "system_cache_policy":identities.CACHE_POLICY,"expected_root_sha256":h,
         "images":{
             root:{"type":"executable","sha256":h,"rpaths":list(rpaths),
                   "dependencies":[{"name":raw,"kind":"load","expected_cache_identity":copy.deepcopy(cacheid)}]},
             IMAGE:{"type":"dylib","path_kind":"system-cache","cache_identity":cacheid,
                    "rpaths":[],"dependencies":[]},
         }}
    return img,inv,db

class CacheBoundTest(unittest.TestCase):
    def test_real_parsed_cache_record_does_not_claim_standalone_sha(self):
        img,inv,db=cache_bound_fixture()
        out=bound_audit(img,inv,db)
        self.assertEqual(out["status"],"pass_bound_import_slice")
        witness=out["verified_imports"][0]
        self.assertNotIn("selected_sha256",witness)
        self.assertNotIn("sha256",witness["resolved_export"])
        typed=witness["selected_identity"]
        self.assertEqual(typed["kind"],identities.CACHE)
        self.assertEqual(len(typed["files"]),2)
        self.assertEqual(typed["files"][0]["uuid"],UUID1)
        self.assertEqual(typed["files"][1]["uuid"],UUID2)
        self.assertEqual(typed["export_trie_sha256"],db["providers"][IMAGE]["export_trie_sha256"])
        self.assertEqual(typed,witness["resolved_export"]["provider_identity"])

    def test_changed_subcache_uuid_or_hash_cannot_pass(self):
        for key,wrong in (("uuid","ff"*16),("sha256","ff"*32)):
            img,inv,db=cache_bound_fixture()
            db["provenance"]["files"][1][key]=wrong
            out=bound_audit(img,inv,db)
            self.assertEqual(out["status"],"fail")
            self.assertIn("provenance differs",out["errors"][0])

    def test_changed_per_image_trie_or_load_command_hash_cannot_pass(self):
        for key in ("export_trie_sha256","load_commands_sha256"):
            img,inv,db=cache_bound_fixture()
            db["providers"][IMAGE][key]="dd"*32
            out=bound_audit(img,inv,db)
            self.assertEqual(out["status"],"fail")
            self.assertIn("provenance differs",out["errors"][0])

    def test_cache_export_cannot_impersonate_standalone_even_with_sha(self):
        img,inv,db=cache_bound_fixture()
        sha="12"*32
        inv["images"][IMAGE]={"type":"dylib","sha256":sha,"dependencies":[]}
        inv["images"][inv["root"]]["dependencies"][0]={"name":IMAGE,"kind":"load","expected_sha256":sha}
        db["providers"][IMAGE]["sha256"]=sha
        out=bound_audit(img,inv,db)
        self.assertEqual(out["status"],"unverified")
        self.assertIn("cannot substitute",out["unverified_reasons"][0])

    def test_standalone_export_record_cannot_satisfy_typed_cache(self):
        img,inv,db=cache_bound_fixture()
        db["providers"][IMAGE]={"complete":True,"exports":["_entry"],"sha256":"12"*32}
        out=bound_audit(img,inv,db)
        self.assertEqual(out["status"],"unverified")
        self.assertIn("typed cache",out["unverified_reasons"][0])

    def test_rpath_or_missing_explicit_cache_policy_never_certifies_binding(self):
        img,inv,db=cache_bound_fixture(raw="@rpath/libFixture.dylib",rpaths=["/usr/lib"])
        out=bound_audit(img,inv,db)
        self.assertEqual(out["status"],"unverified")
        self.assertIn("direct absolute selection",out["unverified_reasons"][0])
        img,inv,db=cache_bound_fixture()
        del inv["system_cache_policy"]
        self.assertEqual(bound_audit(img,inv,db)["status"],"unverified")

    def test_measured_cache_load_commands_must_match_declared_graph(self):
        img,inv,db=cache_bound_fixture()
        db["providers"][IMAGE]["loader_metadata"]["rpaths"]=["/invented"]
        out=bound_audit(img,inv,db)
        self.assertEqual(out["status"],"unverified")
        self.assertIn("load metadata differs",out["unverified_reasons"][0])


if __name__=="__main__":
    unittest.main()
