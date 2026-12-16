import importlib.util
from pathlib import Path
from runpy import run_path
spec = importlib.util.spec_from_file_location(
    'audit_module', Path(__file__).resolve().parents[1] / 'scripts/check-monterey-imports.py')
audit_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_module)
ARM64 = audit_module.ARM64
CHAIN = audit_module.CHAIN
audit = audit_module.audit
Unsupported = audit_module.Unsupported
classic_image=run_path(str(Path(__file__).with_name('monterey-classic-fixtures.py')))["classic_image"]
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
        return classic_image(cmds,3,stream)
    return struct.pack("<8I",0xfeedfacf,ARM64,0,2,4,len(cmds),0x80,0)+cmds+fixups

def bind(symbol,ordinal=1,weak=False):
    return bytes((0x10|ordinal,0x40|weak))+symbol.encode()+b"\0\x51\x71\x00\x90\x00"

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


class ClassicPointerStructureTest(unittest.TestCase):
    def mapped(self, bind=b"", lazy=b"", **kwargs):
        return classic_image(library("/usr/lib/libPilot.dylib")+lc(0x32,struct.pack("<4I",1,0xc0000,0xf0000,0)),
                             2,bind,lazy,**kwargs)

    def test_ordinary_and_lazy_prove_real_pointer_destinations(self):
        regular=b"\x11\x40_old\0\x51\x71\x08\x90\0"
        lazy1=b"\x11\x40_old\0\x71\x10\x90\0"
        r=audit(self.mapped(regular,lazy1),db())
        self.assertEqual((r["status"],r["missing_mandatory"]),("pass_import_slice",[]))
        self.assertEqual(audit(self.mapped(lazy=lazy1+lazy1.replace(b"\x71\x10",b"\x71\x18")+b"\0\0"),db())["status"],"pass_import_slice")

    def test_requires_ordinal_type_and_writable_data_before_linkedit(self):
        good=b"\x11\x40_old\0\x51\x71\x00\x90\0"
        for wrong,msg in ((good[1:],"incomplete classic bind state"),
                          (good.replace(b"\x51",b""),"incomplete classic bind state"),
                          (good.replace(b"\x71",b"\x72"),"does not precede"),
                          (good.replace(b"\x71",b"\x70"),"nonwritable or non-data")):
            with self.assertRaisesRegex(ValueError,msg):
                audit(self.mapped(wrong),db())
        with self.assertRaisesRegex(ValueError,"nonwritable"):
            audit(self.mapped(good,data_prot=1),db())

    def test_actual_pointer_slots_and_linkedit_mapping_are_bounded(self):
        # Offset 16 does not contain an eight-byte pointer in a 16-byte data segment.
        with self.assertRaisesRegex(ValueError,"exceeds segment VM bounds"):
            audit(self.mapped(b"\x11\x40_old\0\x51\x71\x10\x90\0",data_size=16),db())
        # Three repeated pointers at offsets 0, 16, 32 exceed a 32-byte segment.
        repeat=b"\x11\x40_old\0\x51\x71\0\xc0\x03\x08\0"
        with self.assertRaisesRegex(ValueError,"exceeds segment VM bounds"):
            audit(self.mapped(repeat,data_size=32),db())
        self.assertEqual(audit(self.mapped(repeat,data_size=40),db())["status"],"pass_import_slice")
        for kw,msg in (({"bind_off":4096},"outside __LINKEDIT"),
                       ({"alias_segments":True},"overlapping classic bind segment")):
            with self.assertRaisesRegex(ValueError,msg):
                audit(self.mapped(bind("_old"),**kw),db())

    def test_lazy_records_do_not_inherit_state_and_other_encoding_stays_unverified(self):
        lazy=b"\x11\x40_old\0\x71\0\x90\0"
        with self.assertRaisesRegex(ValueError,"incomplete classic bind state"):
            audit(self.mapped(lazy=lazy+b"\x71\x08\x90\0"),db())
        unsupported=b"\x11\x40_old\0\x71\0\xb0\0"
        r=audit(self.mapped(lazy=unsupported),db())
        self.assertEqual(r["status"],"unverified")
        self.assertIn("unsupported lazy bind opcode",str(r["unverified_reasons"]))

    def test_missing_mappings_never_pass_even_with_known_import(self):
        cmds=library("/usr/lib/libPilot.dylib")+lc(0x32,struct.pack("<4I",1,0xc0000,0xf0000,0))
        stream=bind("_old")
        cmds+=lc(0x80000022,struct.pack("<10I",0,0,32+len(cmds)+48,len(stream),0,0,0,0,0,0))
        ill=struct.pack("<8I",0xfeedfacf,ARM64,0,2,3,len(cmds),0x80,0)+cmds+stream
        r=audit(ill,db())
        self.assertEqual(r["status"],"unverified")
        self.assertIn("__LINKEDIT",str(r["unverified_reasons"]))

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
        for options in ({"start":0x8001},{"fmt":9},{"page_size":8192}):
            with self.assertRaises(Unsupported):
                chained_bind_walk(format6_image({},**options))

    def test_segment_offset_lies_are_rejected(self):
        with self.assertRaisesRegex(ValueError,"segment offset"):
            chained_bind_walk(format6_image({},segment_offset=0))

    def test_truncated_file_is_rejected(self):
        with self.assertRaises(ValueError):
            chained_bind_walk(format6_image({0:1<<63})[:-4])


weak_bind_structure = audit_module.weak_bind_structure
weak_bind_structure_image = audit_module.weak_bind_structure_image

import unittest

def weak_image(stream,*,prot=3,target_va_size=4096,weak_offset=8192):
    import struct
    def seg(name,offset,vm_size,file_size,prot):
        return struct.pack("<II16s4Q4I",0x19,72,name,0x100000000+offset,vm_size,
                           offset,file_size,7,prot,0,0)
    cmds=seg(b"__TEXT",0,4096,4096,5)+seg(b"__DATA",4096,target_va_size,4096,prot)
    cmds+=seg(b"__LINKEDIT",8192,4096,len(stream),1)
    cmds+=struct.pack("<12I",0x80000022,48,0,0,0,0,weak_offset,len(stream),0,0,0,0)
    head=struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,4,len(cmds),0x80,0)+cmds
    return head.ljust(8192,b"\0")+stream

class WeakBindTest(unittest.TestCase):
    def test_strong_declaration_is_not_a_bind_or_weak_import(self):
        r=weak_bind_structure(b"\x48_definition\0\0")
        self.assertEqual(r["strong_declarations"],["_definition"])
        self.assertEqual(r["coalesced_targets"],[])
        self.assertEqual(r["status"],"unverified")

    def test_both_flags_are_independent_and_bind_has_weak_lookup_ordinal(self):
        r=weak_bind_structure_image(weak_image(b"\x49_symbol\0\x71\x08\x60\x7f\x90\0"))
        self.assertEqual(r["strong_declarations"],["_symbol"])
        self.assertEqual(r["coalesced_targets"],[{
            "ordinal":-3,"symbol":"_symbol","weak_import":True,
            "segment":1,"vm_offset":8,"pointer_width":8,"addend":-1,
        }])
        self.assertEqual(r["status"],"unverified")
        self.assertNotIn("mappings unavailable",str(r["unverified_reasons"]))

    def test_unflagged_lookup_is_not_weak_import(self):
        r=weak_bind_structure(b"\x40_symbol\0\x70\0\x90\0")
        self.assertEqual((r["coalesced_targets"][0]["ordinal"],
                          r["coalesced_targets"][0]["weak_import"]),(-3,False))
        self.assertIn("mappings unavailable",str(r["unverified_reasons"]))

    def test_add_and_repeat_strides(self):
        r=weak_bind_structure_image(weak_image(
            b"\x40_symbol\0\x71\0\x80\x08\xb2\xa0\x10\xc0\x02\x08\x90\0"))
        self.assertEqual([e["vm_offset"] for e in r["coalesced_targets"]],[8,32,56,72,88])

    def test_explicit_ordinal_in_any_encoding_is_malformed(self):
        for opcode in (b"\x11",b"\x20\x01",b"\x3d"):
            with self.assertRaisesRegex(ValueError,"explicit dylib ordinal"):
                weak_bind_structure(opcode+b"\0")

    def test_unknown_opcodes_flags_and_text_relocations_unverified(self):
        for s in (b"\xd0\0",b"\xe0\0",b"\x42_symbol\0\0",b"\x52\0"):
            with self.assertRaises(Unsupported):
                weak_bind_structure(s)

    def test_linkedit_and_missing_segment_are_not_valid_targets(self):
        for s in (b"\x40_symbol\0\x72\0\x90\0",b"\x40_symbol\0\x90\0"):
            with self.assertRaises(ValueError):
                weak_bind_structure_image(weak_image(s))

    def test_bad_stream_extent_and_non_writable_segment(self):
        s=b"\x40_symbol\0\x71\0\x90\0"
        with self.assertRaisesRegex(ValueError,"outside __LINKEDIT"):
            weak_bind_structure_image(weak_image(s,weak_offset=4096))
        with self.assertRaisesRegex(ValueError,"non-writable"):
            weak_bind_structure_image(weak_image(s,prot=1))

    def test_truncated_missing_done_and_vm_extent_fail(self):
        cases=(b"\x40_symbol",b"\x40_symbol\0",
               b"\x40_symbol\0\x71\xfc\x1f\x90\0")
        for s in cases:
            with self.assertRaises(ValueError):
                weak_bind_structure_image(weak_image(s))

    def test_absent_weak_stream_does_not_add_unverified_status(self):
        r=weak_bind_structure_image(weak_image(b""))
        self.assertEqual(r["status"],"absent")

    def test_target_repetition_budget(self):
        with self.assertRaisesRegex(Unsupported,"repetition"):
            weak_bind_structure(b"\x40_symbol\0\x70\0\xc0\xa1\x8d\x06\0\0")


resolve_export = audit_module.resolve_export
linked_provider_record = audit_module.linked_provider_record
main = audit_module.main

import contextlib
import io
import json
import struct
import sys
import unittest
from unittest.mock import patch

class WholeReexportTest(unittest.TestCase):
    def db(self):
        def img(xs=(),alias=None,whole=()):
            return {"complete":True,"exports":list(xs),"reexports":alias or {},
                    "reexport_libraries":list(whole)}
        return {
            "/umbrella":img(["_direct"],{"_alias":{"library":"/first","symbol":"_renamed"}},
                            ["/first","/second"]),
            "/first":img(["_both","_renamed"],whole=["/transitive"]),
            "/second":img(["_both","_second","_alias"]),
            "/transitive":img(["_deep"]),
        }

    def test_ordered_umbrella_and_transitive_search(self):
        db=self.db()
        self.assertEqual(resolve_export(db,"/umbrella","_both")["library"],"/first")
        self.assertEqual(resolve_export(db,"/umbrella","_second")["library"],"/second")
        r=resolve_export(db,"/umbrella","_deep")
        self.assertEqual([x["library"] for x in r["path"]],["/umbrella","/first","/transitive"])

    def test_explicit_alias_precedes_umbrella_and_never_falls_back(self):
        db=self.db()
        r=resolve_export(db,"/umbrella","_alias")
        self.assertEqual((r["library"],r["symbol"]),("/first","_renamed"))
        db["/first"]["exports"].remove("_renamed")
        self.assertIsNone(resolve_export(db,"/umbrella","_alias"))

    def test_missing_first_map_may_shadow_later_map(self):
        db=self.db()
        del db["/first"]
        with self.assertRaisesRegex(Unsupported,"missing complete provider"):
            resolve_export(db,"/umbrella","_both")

    def test_db_conflict_cycle_and_verified_absence(self):
        db=self.db()
        self.assertIsNone(resolve_export(db,"/umbrella","_missing"))
        db["/transitive"]["reexport_libraries"].append("/umbrella")
        with self.assertRaisesRegex(Unsupported,"cycle"):
            resolve_export(db,"/umbrella","_missing")
        db["/umbrella"]["exports"].append("_alias")
        with self.assertRaisesRegex(Unsupported,"ambiguous"):
            resolve_export(db,"/umbrella","_alias")

    def provider(self,trie,extent=4096):
        def load(op,path):
            name=path.encode()+b"\0"
            size=(len(name)+24+7)&~7
            return struct.pack("<6I",op,size,24,0,0,0)+name.ljust(size-24,b"\0")
        cmds=load(0xd,"/umbrella")+load(0xc,"/ordinary")+load(0x8000001f,"/transitive")
        cmds+=struct.pack("<II16s4Q4I",0x19,72,b"__LINKEDIT",0x100001000,4096,
                          4096,len(trie),1,1,0,0)
        cmds+=struct.pack("<4I",0x80000033,16,extent,len(trie))
        return (struct.pack("<8I",0xfeedfacf,ARM64,0,6,5,len(cmds),0x80,0)+cmds).ljust(4096,b"\0")+trie

    def test_extract_alias_ordinal_counts_ordinary_loads_and_umbrella(self):
        img=self.provider(b"\x00\x01_a\0\x06"+b"\x05\x08\x02_b\0\x00")
        r=linked_provider_record(img)
        self.assertEqual(r["reexport_libraries"],["/transitive"])
        self.assertEqual(r["reexports"],{"_a":{"library":"/transitive","symbol":"_b"}})
        self.assertEqual(r["install_name"],"/umbrella")
        self.assertEqual(len(r["sha256"]),64)

    def test_extract_bad_trie_extent_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"outside __LINKEDIT"):
            linked_provider_record(self.provider(b"\0\0",extent=32))
        with self.assertRaisesRegex(Unsupported,"no export trie"):
            linked_provider_record(self.provider(b""))

    def test_emit_provider_cli_has_distinct_evidence_status(self):
        img=self.provider(b"\x00\x01_a\0\x06"+b"\x02\x00\x01\x00")
        out=io.StringIO()
        with patch.object(sys,"argv",["check-monterey-imports.py","x.dylib","--emit-linked-provider"]), \
             patch.object(Path,"read_bytes",return_value=img), contextlib.redirect_stdout(out):
            self.assertEqual(main(),0)
        self.assertEqual(json.loads(out.getvalue())["status"],"export_record_extracted")

    def test_import_audit_reports_terminal_and_keeps_original_ordinal(self):
        db={"schema":1,"providers":{
            "/usr/lib/libPilot.dylib":{"complete":True,"exports":[],
                                      "reexport_libraries":["/usr/lib/libOther.dylib"]},
            "/usr/lib/libOther.dylib":{"complete":True,"exports":["_whole"]}}}
        r=audit(image(bind("_whole")),db)
        self.assertEqual(r["status"],"pass_import_slice")
        witness=r["verified_imports"][0]
        self.assertEqual((witness["provider"],witness["ordinal"]),
                         ("/usr/lib/libPilot.dylib",1))
        self.assertEqual(witness["resolved_export"]["library"],"/usr/lib/libOther.dylib")


class FormatTwoWalkTest(unittest.TestCase):
    def test_format_two_uses_64bit_stride_four_and_sorts_import_rows(self):
        # Word at page+4 is available because the format has a 4-byte stride;
        # the next link is +8 bytes, so the two 8-byte words do not overlap.
        a=format6_image({4:(1<<63)|(2<<51)|1,12:1<<63},fmt=2,start=4)
        r=chained_bind_walk(a)
        self.assertEqual(r["format"],"DYLD_CHAINED_PTR_64")
        self.assertEqual(r["rebase_target_encoding"],"preferred-unslid-vm-address")
        self.assertEqual(r["referenced_import_rows"],[0,1])
        self.assertEqual(r["word_count"],2)

    def test_rebase_encoding_label_tag_count_does_not_certify_target(self):
        target=0x100000018
        for fmt,semantic in ((2,"preferred-unslid-vm-address"),(6,"image-relative-vm-offset")):
            r=chained_bind_walk(format6_image({0:target|(0xA5<<36)},fmt=fmt))
            self.assertEqual(r["rebase_target_encoding"],semantic)
            self.assertEqual(r["tagged_rebase_targets"],1)
            self.assertEqual(r["unverified_rebase_targets"],1)

    def test_format_two_rejects_malformed_bind_or_start(self):
        for args,message in [
            (({0:(1<<63)|2},), "ordinal out of range"),
            (({0:(1<<63)|(1<<50)},), "reserved"),
            (({0:(1<<63)|(1<<51)},), "overlaps pointer"),
        ]:
            with self.assertRaisesRegex(ValueError,message):
                chained_bind_walk(format6_image(*args,fmt=2))
        with self.assertRaises(Unsupported):
            chained_bind_walk(format6_image({},fmt=2,start=0x8001))

    def test_walk_drives_real_import_row_selection_but_leaves_runtime_unverified(self):
        a=bytearray(format6_image({0:1<<63},fmt=2))
        count,size=struct.unpack_from("<2I",a,16)
        extra=(library("/usr/lib/libPilot.dylib")+library("/usr/lib/libOther.dylib")+
               lc(0x32,struct.pack("<4I",1,0xc0000,0xf0000,0)))
        a[32+size:32+size+len(extra)]=extra
        struct.pack_into("<2I",a,16,count+3,size+len(extra))
        verified=audit(bytes(a),db())
        self.assertEqual(verified["status"],"unverified")
        self.assertEqual(verified["import_count"],1)  # unused weak row not promoted
        self.assertEqual(verified["verified_imports"][0]["symbol"],"_old")
        self.assertIn("DYLD_CHAINED_PTR_64 chain traversal checked",
                      " ".join(verified["unverified_reasons"]))
        missing=db()
        missing["providers"]["/usr/lib/libPilot.dylib"]["exports"].remove("_old")
        self.assertEqual(audit(bytes(a),missing)["status"],"fail")

    def test_mixed_format_segments_rejected(self):
        blob=struct.pack("<7I",0,28,96,100,1,1,0)
        blob+=struct.pack("<5I",4,0,20,44,0)
        for fmt,offset in ((2,4096),(6,8192)):
            blob+=struct.pack("<IHHQIHH",24,4096,fmt,offset,0,1,0)
        blob+=struct.pack("<I",1)+b"_old\0"
        def seg(name,offset,file_size):
            return struct.pack("<II16s4Q4I",0x19,72,name,0x100000000+offset,4096,
                               offset,file_size,7,5,0,0)
        cmds=(seg(b"__TEXT",0,4096)+seg(b"__DATA",4096,4096)+
              seg(b"__DATA_CONST",8192,4096)+seg(b"__LINKEDIT",12288,len(blob))+
              struct.pack("<4I",0x80000034,16,12288,len(blob)))
        head=struct.pack("<8I",0xfeedfacf,ARM64,0,2,5,len(cmds),0x80,0)+cmds
        with self.assertRaisesRegex(ValueError,"uniform across all segments"):
            chained_bind_walk(head.ljust(12288,b"\0")+blob)

    def test_row_count_budget_applies_before_allocation(self):
        blob=struct.pack("<7I",0,28,32,36,1_000_001,1,0)
        with self.assertRaisesRegex(Unsupported,"audit budget"):
            audit_module.chained_imports(blob)


if __name__ == "__main__":
    unittest.main()
