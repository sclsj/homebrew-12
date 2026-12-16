import importlib.util
from pathlib import Path
import struct
import unittest

spec=importlib.util.spec_from_file_location(
    "linked_chain_checks",Path(__file__).with_name("monterey-linked-chains-check.py"))
check=importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
macho=check.import_checker()

def lc(cmd,data):
    n=8+len(data)
    return struct.pack("<II",cmd,(n+7)&~7)+data+b"\0"*((-n)%8)

def dylib_cmd(cmd,name):
    return lc(cmd,struct.pack("<4I",24,0,0,0)+name.encode()+b"\0")

def seg(name,offset,size,prot):
    return struct.pack("<II16s4Q4I",0x19,72,name,0x100000000+offset,4096,
                       offset,size,7,prot,0,0)

def header(cnt,data):
    return struct.pack("<8I",0xfeedfacf,0x0100000c,0,6,cnt,len(data),0x80,0)+data

def provider_fixture(name,symbol):
    label=symbol.encode()+b"\0"
    trie=bytes([0,1])+label+bytes([len(label)+3])+b"\2\0\1\0"
    cmds=(dylib_cmd(0xd,name)+seg(b"__LINKEDIT",4096,len(trie),1)+
          struct.pack("<4I",0x80000033,16,4096,len(trie)))
    return header(3,cmds).ljust(4096,b"\0")+trie

def consumer_fixture(fmt=6,allow_second=True):
    first_name=check.ALPHA.encode()+b"\0"
    pool=first_name+check.BETA.encode()+b"\0"
    blob=struct.pack("<7I",0,28,68,76,2,1,0)
    blob+=struct.pack("<4I",3,0,16,0)
    blob+=struct.pack("<IHHQIHH",24,4096,fmt,4096,0,1,0)
    blob+=struct.pack("<2I",1,2|(len(first_name)<<9))+pool
    cmds=(seg(b"__TEXT",0,4096,5)+seg(b"__DATA",4096,4096,3)+seg(b"__LINKEDIT",8192,len(blob),1)+
          dylib_cmd(0xc,check.A)+dylib_cmd(0xc,check.B)+dylib_cmd(0xc,check.SYSTEM)+
          struct.pack("<6I",0x32,24,1,0x000c0000,0x000f0500,0)+
          struct.pack("<4I",0x80000034,16,8192,len(blob)))
    words=struct.pack("<3Q",(1<<63)|(2<<51), ((1<<63)|1|(2<<51)) if allow_second else (2<<51),
                      16 if fmt==6 else 0x100000010)
    return header(8,cmds).ljust(4096,b"\0")+words.ljust(4096,b"\0")+blob

class LinkedChainCheckerTests(unittest.TestCase):
    def argument_pair(self):
        return (provider_fixture(check.A,check.ALPHA),provider_fixture(check.B,check.BETA))

    def test_test_logic_consumes_exact_rows_and_wrong_db_ordinal_is_detected(self):
        for fmt in (2,6):
            r=check.verify(macho,consumer_fixture(fmt),*self.argument_pair())
            self.assertEqual(r["actual_import_ordinals"],[(1,check.ALPHA,False),(2,check.BETA,False)])
            self.assertEqual(r["unverified_rebases"],1)
            self.assertEqual(r["status"],"real_apple_linker_chained_fixtures_passed")
            self.assertIn("no macOS 12 guest",r["scope"])

    def test_unsupported_pointer_encoding_is_a_gate_not_an_alternate_path(self):
        with self.assertRaises(macho.Unsupported):
            check.verify(macho,consumer_fixture(9),*self.argument_pair())

    def test_missing_second_required_bind_is_rejected(self):
        with self.assertRaisesRegex(ValueError,"unexpected import symbols/ordinals"):
            check.verify(macho,consumer_fixture(allow_second=False),*self.argument_pair())

    def test_swapped_actual_provider_files_are_rejected(self):
        with self.assertRaisesRegex(ValueError,"provider install name"):
            check.verify(macho,consumer_fixture(),*reversed(self.argument_pair()))

if __name__=="__main__":
    unittest.main()
