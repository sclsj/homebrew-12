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


chained_bind_walk = audit_module.chained_bind_walk

import unittest

def format6_image(words,*,fmt=6,start=0,segment_offset=4096,page_size=4096):
    page=bytearray(4096)
    for p,w in words.items():
        struct.pack_into("<Q",page,p,w)
    blob=struct.pack("<7I",0,28,68,76,2,1,0)
    blob+=struct.pack("<4I",3,0,16,0)
    blob+=struct.pack("<IHHQIHH",24,page_size,fmt,segment_offset,0,1,start)
    blob+=struct.pack("<2I",1,(5<<9)|0x100|2)+b"_old\0_optional\0"
    def seg(name,offset,vm_size,file_size):
        return struct.pack("<II16s4Q4I",0x19,72,name,0x100000000+offset,vm_size,
                           offset,file_size,7,5,0,0)
    cmds=seg(b"__TEXT",0,4096,4096)+seg(b"__DATA",4096,4096,4096)
    cmds+=seg(b"__LINKEDIT",8192,4096,len(blob))+struct.pack("<4I",0x80000034,16,8192,len(blob))
    head=struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,4,len(cmds),0x80,0)+cmds
    return head.ljust(4096,b"\0")+page+blob

class ChainedWalkTest(unittest.TestCase):
    def test_word_walk_uses_24_bit_import_row_not_provider_ordinal(self):
        img=format6_image({0:(1<<63)|(2<<51)|1,8:4})
        r=chained_bind_walk(img)
        self.assertEqual((r["referenced_import_rows"],r["word_count"],
                          r["unverified_rebase_targets"]),([1],2,1))
        self.assertEqual(r["imports"][1],(2,"_optional",True))

    def test_chain_can_have_no_starts(self):
        r=chained_bind_walk(format6_image({},start=0xffff))
        self.assertEqual((r["word_count"],r["referenced_import_rows"]),(0,[]))

    def test_ordinal_out_of_range_and_not_narrowed_to_16_bits(self):
        for row in (2,65536):
            with self.assertRaisesRegex(ValueError,"ordinal out of range"):
                chained_bind_walk(format6_image({0:(1<<63)|row}))

    def test_distinct_bind_and_rebase_reserved_bits(self):
        for bad in ((1<<63)|(1<<32),1<<44):
            with self.assertRaisesRegex(ValueError,"reserved"):
                chained_bind_walk(format6_image({0:bad}))

    def test_next_cannot_overlap_or_escape(self):
        for step in (1,1024):
            with self.assertRaisesRegex(ValueError,"overlaps pointer or crosses"):
                chained_bind_walk(format6_image({0:(1<<63)|(step<<51)}))

    def test_out_of_bounds_first_start(self):
        with self.assertRaisesRegex(ValueError,"outside page"):
            chained_bind_walk(format6_image({},start=4092))

    def test_multi_start_and_other_format_unverified(self):
        for options in ({"start":0x8001},{"fmt":2},{"page_size":8192}):
            with self.assertRaises(Unsupported):
                chained_bind_walk(format6_image({},**options))

    def test_segment_offset_lies_are_rejected(self):
        with self.assertRaisesRegex(ValueError,"segment offset"):
            chained_bind_walk(format6_image({},segment_offset=0))

    def test_truncated_file_is_rejected(self):
        with self.assertRaises(ValueError):
            chained_bind_walk(format6_image({0:1<<63})[:-4])


if __name__ == "__main__":
    unittest.main()
