import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location(
    'audit_module', Path(__file__).resolve().parents[1] / 'scripts/check-monterey-imports.py')
audit_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_module)
ARM64 = audit_module.ARM64
CHAIN = audit_module.CHAIN
audit = audit_module.audit
Unsupported = audit_module.Unsupported
import struct
import unittest

def lc(command, payload):
    n=8+len(payload)
    return struct.pack("<II",command,(n+7)&~7)+payload+b"\0"*((-n)%8)

def library(name):
    return lc(0xc,struct.pack("<4I",24,0,0,0)+name.encode()+b"\0")

def image(stream=b"", fixups=b"", minos=0xc0000):
    cmds=library("/usr/lib/libPilot.dylib")+library("/usr/lib/libOther.dylib")
    cmds+=lc(0x32,struct.pack("<4I",1,minos,0xf0000,0))
    if fixups:
        cmds+=lc(CHAIN,struct.pack("<II",32+len(cmds)+16,len(fixups)))
    else:
        cmds+=lc(0x80000022,struct.pack("<10I",0,0,32+len(cmds)+48,len(stream),0,0,0,0,0,0))
    return struct.pack("<8I",0xfeedfacf,ARM64,0,2,4,len(cmds),0x80,0)+cmds+stream+fixups

def bind(symbol,ordinal=1,weak=False):
    return bytes((0x10|ordinal,0x40|weak))+symbol.encode()+b"\0\x70\x00\x90\x00"

def chains(symbol,ord=1,weak=False):
    return struct.pack("<9I",0,28,32,36,1,1,0,0,ord|(weak<<8))+symbol.encode()+b"\0"

def db():
    return {"schema":1,"providers":{
        "/usr/lib/libPilot.dylib":{"complete":True,"exports":["_old"],"reexports":{
            "_alias":{"library":"/usr/lib/libOther.dylib","symbol":"_also"}}},
        "/usr/lib/libOther.dylib":{"complete":True,"exports":["_too_new","_also"]}
    }}

class ImportsTest(unittest.TestCase):
    def test_older_required_symbol(self):
        self.assertEqual(audit(image(bind("_old")),db())["status"],"pass_import_slice")

    def test_same_symbol_in_wrong_ordinal_does_not_rescue(self):
        self.assertEqual(audit(image(bind("_too_new")),db())["status"],"fail")
        self.assertEqual(audit(image(bind("_too_new",2)),db())["status"],"pass_import_slice")

    def test_weak_is_distinct(self):
        self.assertEqual(audit(image(bind("_too_new",weak=True)),db())["missing_weak"],
                         ["/usr/lib/libPilot.dylib: _too_new"])

    def test_explicit_reexport(self):
        self.assertEqual(audit(image(bind("_alias")),db())["status"],"pass_import_slice")

    def test_bogus_ordinal(self):
        self.assertEqual(audit(image(bind("_old",3)),db())["status"],"fail")
        self.assertEqual(audit(image(bind("_old",0)),db())["status"],"unverified")

    def test_partial_and_chained_negative(self):
        self.assertEqual(audit(image(fixups=chains("_old")),db())["status"],"unverified")
        self.assertEqual(audit(image(fixups=chains("_too_new")),db())["status"],"fail")

    def test_zero_bytes_without_done_do_not_pass(self):
        with self.assertRaisesRegex(ValueError,"missing bind DONE"):
            audit(image(bind("_old")[: -1]),db())

    def test_new_os_even_with_old_import(self):
        with self.assertRaisesRegex(ValueError,"above 12.0"):
            audit(image(bind("_old"),minos=0xd0000),db())

    def test_truncated_binary_and_archive(self):
        with self.assertRaises(ValueError): audit(image(bind("_old"))[:-4],db())
        with self.assertRaises(Unsupported): audit(b"!<arch>\n",db())

    def test_unknown_complete_map_is_not_weak_pass(self):
        d=db()
        del d["providers"]["/usr/lib/libPilot.dylib"]
        self.assertEqual(audit(image(bind("_old",weak=True)),d)["status"],"unverified")

decode_export_trie = audit_module.decode_export_trie

class ExportsTest(unittest.TestCase):
    def test_trie_direct_symbol(self):
        b=b"\x00\x01_a\0\x06"+b"\x02\x00\x01\x00"
        self.assertEqual(decode_export_trie(b,[])[0],{"_a"})

    def test_trie_reexported_alias(self):
        b=b"\x00\x01_a\0\x06"+b"\x05\x08\x01_b\0\x00"
        self.assertEqual(decode_export_trie(b,["/usr/lib/a"])[1],
                         {"_a":{"library":"/usr/lib/a","symbol":"_b"}})
        with self.assertRaisesRegex(ValueError,"invalid re-export ordinal"):
            decode_export_trie(b,[])

    def test_trie_cycle_and_bad_string(self):
        with self.assertRaisesRegex(ValueError,"cycle"):
            decode_export_trie(b"\0\x01_a\0\0",[])
        with self.assertRaisesRegex(ValueError,"NUL"):
            decode_export_trie(b"\0\x01_a",[])


if __name__ == "__main__":
    unittest.main()
