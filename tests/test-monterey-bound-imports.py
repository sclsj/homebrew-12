from pathlib import Path
from runpy import run_path
classic_image=run_path(str(Path(__file__).with_name('monterey-classic-fixtures.py')))["classic_image"]

_b=run_path(str(Path(__file__).resolve().parents[1] / "scripts/check-monterey-bound-imports.py"))
bound_audit,edge_index,Unverified,hashlib,json,main=[_b[k] for k in ("bound_audit","edge_index","Unverified","hashlib","json","main")]

import struct
import unittest

LOAD="@rpath/libfixture.dylib"
FIRST="/first/libfixture.dylib"
SECOND="/second/libfixture.dylib"
LEAF="/transitive/libfixture.dylib"
H1="1"*64
H2="2"*64
H3="3"*64

def loadcmd(op,string,base):
    s=string.encode()+b"\0"
    size=(base+len(s)+7)&~7
    return struct.pack("<III",op,size,base)+b"\0"*(base-12)+s.ljust(size-base,b"\0")

def root_fixture(search,dyld_environment=None):
    cmds=loadcmd(0xc,LOAD,24)
    for folder in search:
        cmds+=loadcmd(0x8000001c,folder,12)
    cmds+=struct.pack("<6I",0x32,24,1,0xc0000,0xf0000,0)
    bind=b"\x11\x40_need\0\x51\x71\0\x90\0"
    if dyld_environment is not None:
        cmds+=loadcmd(0x27,dyld_environment,12)
    return classic_image(cmds,2+len(search)+int(dyld_environment is not None),bind)

def declare(root,search,first=True):
    image=root_fixture(search)
    h=hashlib.sha256(image).hexdigest()
    selected=H1 if first else H2
    inv={"schema":1,"namespace":"two-level","inventory_complete":True,"root":root,
         "expected_root_sha256":h,"images":{
             root:{"sha256":h,"type":"executable","rpaths":search,
                   "dependencies":[{"name":LOAD,"kind":"load","expected_sha256":selected}]},
             FIRST:{"sha256":H1,"type":"dylib","dependencies":[]},
             SECOND:{"sha256":H2,"type":"dylib","dependencies":[]},
         }}
    db={"schema":1,"providers":{
        LOAD:{"sha256":H2,"complete":True,"exports":["_need"]}, # misleading raw spelling
        FIRST:{"sha256":H1,"complete":True,"exports":[]},
        SECOND:{"sha256":H2,"complete":True,"exports":["_need"]},
    }}
    return image,inv,db

def provider_fixture(path, symbol, terminal, dependency=None, rpaths=(), *,
                     target=(1,0xc0000)):
    """Thin ARM64 MH_DYLIB with measured ordered load commands + export trie."""
    commands=[loadcmd(0xd,path,24)]
    if target is not None:
        commands.append(struct.pack("<6I",0x32,24,*target,0xf0000,0))
    if dependency is not None:
        commands.append(loadcmd(0xc,dependency,24))
    commands.extend(loadcmd(0x8000001c,item,12) for item in rpaths)
    label=symbol.encode()+b"\0"
    trie=b"\x00\x01"+label+bytes([3+len(label),len(terminal)])+terminal+b"\0"
    commands.extend((struct.pack("<II16s4Q4I",0x19,72,b"__LINKEDIT",0x100001000,4096,
                                 4096,len(trie),1,1,0,0),
                     struct.pack("<4I",0x80000033,16,4096,len(trie))))
    binary=b"".join(commands)
    return (struct.pack("<8I",0xfeedfacf,0x0100000c,0,6,len(commands),len(binary),0x80,0)+binary).ljust(4096,b"\0")+trie


def measured_reexport(explicit_alias, measured_order, declared_order):
    app,inv,db=declare("/A/bin/app",["/first","/second"])
    raw="@rpath/libterminal.dylib"
    right="/right/libterminal.dylib"
    wrong="/wrong/libterminal.dylib"
    imported="_renamed" if explicit_alias else "_need"
    encode=_b["macho"].linked_provider_record
    records={
        FIRST:encode(provider_fixture(FIRST,"_need",
                      b"\x08\x01"+(imported.encode() if explicit_alias else b"")+b"\0",raw,measured_order)),
        right:encode(provider_fixture(right,imported,b"\x00\x01")),
        wrong:encode(provider_fixture(wrong,"_unrelated",b"\x00\x01")),
    }
    db["providers"].update(records)
    inv["images"][inv["root"]]["dependencies"][0]["expected_sha256"]=records[FIRST]["sha256"]
    for path,record in records.items():
        inv["images"][path]={"sha256":record["sha256"],"type":"dylib","dependencies":[]}
    selected=declared_order[0]+"/libterminal.dylib"
    inv["images"][FIRST]["rpaths"]=list(declared_order)
    inv["images"][FIRST]["dependencies"]=[{"name":raw,"kind":"load","expected_sha256":records[selected]["sha256"]}]
    return app,inv,db,right,wrong,imported


class BoundImportTest(unittest.TestCase):
    def test_actual_standalone_reexport_cannot_be_redirected_by_unmeasured_runpath(self):
        for explicit_alias in (False,True):
            with self.subTest(explicit_alias=explicit_alias):
                wrong_first=("/wrong","/right")
                right_first=("/right","/wrong")
                args=measured_reexport(explicit_alias,wrong_first,wrong_first)
                faithful=bound_audit(*args[:3])
                self.assertEqual(faithful["status"],"fail")
                self.assertEqual(faithful["missing_mandatory"][0]["symbol"],"_need")
                args=measured_reexport(explicit_alias,right_first,right_first)
                positive=bound_audit(*args[:3])
                self.assertEqual(positive["status"],"pass_bound_import_slice")
                resolution=positive["verified_imports"][0]["resolved_export"]
                self.assertEqual((resolution["provider"],resolution["symbol"]),(args[3],args[5]))
                args=measured_reexport(explicit_alias,wrong_first,right_first)
                mismatch=bound_audit(*args[:3])
                self.assertEqual(mismatch["status"],"unverified")
                self.assertIn("standalone re-export loader metadata",mismatch["unverified_reasons"][0])
                self.assertFalse(mismatch["verified_imports"])

    def test_selected_ordinary_transitive_provider_target(self):
        # The root uses only the first dylib's export; the ordinary transitive
        # load still selects a provider with independently pinned bytes.
        encode=_b["macho"].linked_provider_record
        app,inv,db=declare("/A/bin/app",["/first","/second"])
        first=encode(provider_fixture(FIRST,"_need",b"\x00\x01",LEAF))
        inv["images"][inv["root"]]["dependencies"][0]["expected_sha256"]=first["sha256"]
        db["providers"][FIRST]=first
        for target,status in (((1,0xc0000),"pass_bound_import_slice"),
                              ((1,0xd0000),"fail"),((2,0xc0000),"fail"),
                              (None,"unverified")):
            with self.subTest(target=target):
                leaf=encode(provider_fixture(LEAF,"_unrelated",b"\x00\x01",target=target))
                db["providers"][LEAF]=leaf
                inv["images"][FIRST]={"type":"dylib","sha256":first["sha256"],"dependencies":[
                    {"name":LEAF,"kind":"load","expected_sha256":leaf["sha256"]}]}
                inv["images"][LEAF]={"type":"dylib","sha256":leaf["sha256"],"dependencies":[]}
                report=bound_audit(app,inv,db,require_standalone_targets=True)
                self.assertEqual(report["status"],status)
                self.assertEqual(report["verified_imports"][0]["selected_provider"],FIRST)
                self.assertEqual(report["standalone_deployment_targets"].get(LEAF),
                                 dict(zip(("platform","minimum"),target)) if target else None)
                self.assertEqual(report["unmeasured_standalone_deployment_targets"],
                                 [] if target else [LEAF])
                if status=="fail":
                    self.assertIn("macOS 12.0-compatible deployment target",report["errors"][0])
        db["providers"][LEAF].pop("deployment_target")
        self.assertEqual(bound_audit(app,inv,db)["status"],"pass_bound_import_slice")
        strict=bound_audit(app,inv,db,require_standalone_targets=True)
        self.assertEqual(strict["status"],"unverified")
        self.assertIn("no measured standalone provider deployment target",strict["unverified_reasons"][0])
        inv["images"][FIRST]["dependencies"]=[]
        omitted=bound_audit(app,inv,db,require_standalone_targets=True)
        self.assertEqual(omitted["status"],"unverified")
        self.assertIn("needs matching measured loader metadata",omitted["unverified_reasons"][0])

    def test_executable_embedded_path_override_is_not_a_bound_ordinal_proof(self):
        search=["/second","/first"]
        ordinary,inv,db=declare("/B/bin/app",search,False)
        control=bound_audit(ordinary,inv,db)
        self.assertEqual(control["status"],"pass_bound_import_slice")
        self.assertEqual(control["verified_imports"][0]["selected_provider"],SECOND)
        # Actual LC_DYLD_ENVIRONMENT layout (lc_str offset 12) and an
        # otherwise identical executable. Re-pin actual bytes, not a hash
        # mismatch; the modeled @rpath and dependent ordinal are unchanged.
        embedded="DYLD_LIBRARY_PATH=/first"
        modified=root_fixture(search,embedded)
        digest=hashlib.sha256(modified).hexdigest()
        inv["expected_root_sha256"]=digest
        inv["images"][inv["root"]]["sha256"]=digest
        msg="LC_DYLD_ENVIRONMENT executable path overrides not verified"
        for audit,image_db in ((bound_audit,(inv,db)),(_b["macho"].audit,(db,))):
            with self.subTest(audit=audit.__name__):
                with self.assertRaisesRegex(ValueError,msg) as failure:
                    audit(modified,*image_db)
                self.assertNotIn(embedded,str(failure.exception))

    def test_unbound_audit_refuses_relative_name_even_if_present_in_database(self):
        data=root_fixture(["/first","/second"])
        report=_b["macho"].audit(data,{"schema":1,"providers":{
            LOAD:{"complete":True,"exports":["_need"]}}})
        self.assertEqual(report["status"],"unverified")
        self.assertTrue(any("unresolved relative install name" in x for x in report["unverified_reasons"]))
        self.assertEqual(report["verified_imports"],[])

    def test_two_root_macho_binaries_bind_same_raw_name_differently(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        negative=bound_audit(img,inv,db)
        self.assertEqual(negative["status"],"fail")
        self.assertEqual(negative["missing_mandatory"][0]["selected_provider"],FIRST)
        self.assertEqual(negative["missing_mandatory"][0]["selected_sha256"],H1)
        img,inv,db=declare("/B/bin/app",["/second","/first"],False)
        positive=bound_audit(img,inv,db)
        self.assertEqual(positive["status"],"pass_bound_import_slice")
        witness=positive["verified_imports"][0]
        self.assertEqual(witness["name"],LOAD)
        self.assertEqual(witness["selected_provider"],SECOND)
        self.assertEqual(witness["selected_sha256"],H2)
        self.assertEqual(witness["resolved_export"]["sha256"],H2)

    def test_root_inventory_cannot_lie_about_ordered_rpaths(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        inv["images"][inv["root"]]["rpaths"].reverse()
        with self.assertRaisesRegex(ValueError,"ordered|runpaths"):
            bound_audit(img,inv,db)

    def test_raw_provider_db_key_cannot_rescue_unmapped_export_record(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        del db["providers"][FIRST]
        r=bound_audit(img,inv,db)
        self.assertEqual(r["status"],"unverified")
        self.assertIn("selected provider",r["unverified_reasons"][0])

    def test_selected_provider_export_hash_is_bound(self):
        img,inv,db=declare("/B/bin/app",["/second","/first"],False)
        db["providers"][SECOND]["sha256"]=H1
        r=bound_audit(img,inv,db)
        self.assertEqual(r["status"],"fail")
        self.assertIn("hash differs",r["errors"][0])

    def test_deep_reexport_uses_bound_terminal_and_sha(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        inv["images"][FIRST]["dependencies"].append(
            {"name":LEAF,"kind":"reexport","expected_sha256":H3})
        inv["images"][LEAF]={"sha256":H3,"type":"dylib","dependencies":[]}
        db["providers"][FIRST]["reexport_libraries"]=[LEAF]
        db["providers"][FIRST]["loader_metadata"]={"dependencies":[{"name":LEAF,"kind":"reexport"}],"rpaths":[]}
        db["providers"][LEAF]={"sha256":H3,"complete":True,"exports":["_need"]}
        r=bound_audit(img,inv,db)
        self.assertEqual(r["status"],"pass_bound_import_slice")
        witness=r["verified_imports"][0]
        self.assertEqual(witness["selected_sha256"],H1)
        self.assertEqual(witness["resolved_export"]["sha256"],H3)
        self.assertEqual([n["provider"] for n in witness["resolved_export"]["path"]],[FIRST,LEAF])
        del db["providers"][FIRST]["reexport_libraries"]
        self.assertEqual(bound_audit(img,inv,db)["status"],"unverified")

    def test_missing_explicit_alias_edge_remains_unverified(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        db["providers"][FIRST]["reexports"]={"_need":{"library":LOAD}}
        db["providers"][FIRST]["loader_metadata"]={"dependencies":[],"rpaths":[]}
        r=bound_audit(img,inv,db)
        self.assertEqual(r["status"],"unverified")
        self.assertIn("unbound",r["unverified_reasons"][0])

    def test_loader_graph_hash_failure_cannot_pass_bound_check(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        inv["images"][inv["root"]]["dependencies"][0]["expected_sha256"]=H2
        self.assertEqual(bound_audit(img,inv,db)["loader_status"],"fail")

    def test_duplicate_ordinal_with_different_provider_cannot_be_guessed(self):
        with self.assertRaisesRegex(Unverified,"ambiguous"):
            edge_index([{"loader":"/one","ordinal":1,"provider":FIRST},
                        {"loader":"/one","ordinal":1,"provider":SECOND}])

    def test_cli_requires_both_independent_pins(self):
        import contextlib
        import io
        import sys
        from unittest.mock import patch
        img,inv,db=declare("/B/bin/app",["/second","/first"],False)
        a=json.dumps(inv).encode()
        b=json.dumps(db).encode()
        supplied={"app":img,"inv.json":a,"exports.json":b}
        argv=["audit","app","--inventory","inv.json","--inventory-sha256",hashlib.sha256(a).hexdigest(),
              "--exports","exports.json","--exports-sha256",hashlib.sha256(b).hexdigest()]
        with patch.object(Path,"open",lambda path,*args,**kw:io.BytesIO(supplied[str(path)])):
            for wrong in (False,True):
                flags=argv[:] if not wrong else [*argv[:-1],"0"*64]
                out=io.StringIO()
                with patch.object(sys,"argv",flags),contextlib.redirect_stdout(out):
                    self.assertEqual(main(),1 if wrong else 0)
                data=json.loads(out.getvalue())
                self.assertEqual(data["status"],"fail" if wrong else "pass_bound_import_slice")



    def test_deep_reexport_uses_measured_provider_from_inherited_root_runpath(self):
        img,inv,db=declare("/A/bin/app",["/first","/second"])
        raw="@rpath/libterminal.dylib"
        path="/first/libterminal.dylib"
        inv["images"][FIRST]["dependencies"]=[{"name":raw,"kind":"reexport","expected_sha256":H3}]
        inv["images"][path]={"sha256":H3,"type":"dylib","dependencies":[]}
        db["providers"][FIRST]["reexport_libraries"]=[raw]
        db["providers"][FIRST]["loader_metadata"]={"dependencies":[{"name":raw,"kind":"reexport"}],"rpaths":[]}
        db["providers"][path]={"sha256":H3,"complete":True,"exports":["_need"]}
        r=bound_audit(img,inv,db)
        self.assertEqual(r["status"],"pass_bound_import_slice")
        found=r["verified_imports"][0]["resolved_export"]
        self.assertEqual(found["provider"],path)
        self.assertEqual(found["sha256"],H3)


if __name__ == "__main__":
    unittest.main()
