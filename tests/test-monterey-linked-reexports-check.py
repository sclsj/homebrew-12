import importlib.util
from pathlib import Path
import struct
import unittest

spec=importlib.util.spec_from_file_location(
    "weak_reexports",Path(__file__).with_name("monterey-linked-reexports-check.py"))
check=importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
macho=check.import_checker()

U="/fixture/libUmbrella.dylib"
L="/fixture/libLeaf.dylib"

def lc(cmd, data):
    size=8+len(data)
    return struct.pack("<2I",cmd,(size+7)&~7)+data+b"\0"*((-size)%8)

def path_cmd(cmd,name):
    return lc(cmd,struct.pack("<4I",24,0,0,0)+name.encode()+b"\0")

def segment(name,off,size,prot):
    return struct.pack("<II16s4Q4I",0x19,72,name,0x100000000+off,4096,off,size,7,prot,0,0)

def header(cnt,cmds):
    return struct.pack("<8I",0xfeedfacf,0x0100000c,0,6,cnt,len(cmds),0x80,0)+cmds

def one_export(s):
    label=s.encode()+b"\0"
    return bytes([0,1])+label+bytes([len(label)+3])+b"\2\0\1\0"

def both_exports():
    prefix=b"_fixture_\0"
    root=bytes([0,1])+prefix+bytes([len(prefix)+3])
    r=b"required\0"
    w=b"optional\0"
    terminal=len(root)+2+len(r)+1+len(w)+1
    return root+bytes([0,2])+r+bytes([terminal])+w+bytes([terminal+4])+b"\2\0\1\0\2\0\2\0"

def provider_fixture(name,trie,*,whole=True,declare_leaf=False):
    cmds=path_cmd(0xd,name)
    n=1
    if declare_leaf:
        cmds+=path_cmd(0x8000001f if whole else 0xc,L)
        n+=1
    cmds+=segment(b"__LINKEDIT",4096,len(trie),1)+struct.pack("<4I",0x80000033,16,4096,len(trie))
    return header(n+2,cmds).ljust(4096,b"\0")+trie

def consumer_fixture(*,fmt=6,weak=True):
    req=check.REQUIRED.encode()+b"\0"
    blob=struct.pack("<7I",0,28,68,76,2,1,0)
    blob+=struct.pack("<4I",3,0,16,0)
    blob+=struct.pack("<IHHQIHH",24,4096,fmt,4096,0,1,0)
    blob+=struct.pack("<2I",1,1|(weak<<8)|(len(req)<<9))+req+check.OPTIONAL.encode()+b"\0"
    cmds=(segment(b"__TEXT",0,4096,5)+segment(b"__DATA",4096,4096,3)+
          segment(b"__LINKEDIT",8192,len(blob),1)+path_cmd(0xc,U)+path_cmd(0xc,check.SYSTEM)+
          struct.pack("<6I",0x32,24,1,0xc0000,0xf0700,0)+
          struct.pack("<4I",0x80000034,16,8192,len(blob)))
    words=struct.pack("<2Q",(1<<63)|(2<<51),(1<<63)|1)
    return header(7,cmds).ljust(4096,b"\0")+words.ljust(4096,b"\0")+blob

class WeakReexportFixtureTests(unittest.TestCase):
    def images(self,whole=True):
        return provider_fixture(U,one_export("_own"),whole=whole,declare_leaf=True),provider_fixture(L,both_exports())

    def test_realistic_encoded_chain_walk_and_weak_required_negative_logic(self):
        for fmt in (2,6):
            r=check.verify(macho,consumer_fixture(fmt=fmt),*self.images(),U,L)
            self.assertEqual(r["status"],"apple_linker_weak_reexport_checks_passed")
            self.assertEqual(r["umbrella_ordinal"],1)

    def test_missing_actual_weak_bit_is_not_credited(self):
        with self.assertRaisesRegex(ValueError,"required and weak rows on umbrella ordinal"):
            check.verify(macho,consumer_fixture(weak=False),*self.images(),U,L)

    def test_ordinary_load_does_not_fake_a_reexport(self):
        with self.assertRaisesRegex(ValueError,"LC_REEXPORT_DYLIB"):
            check.verify(macho,consumer_fixture(),*self.images(whole=False),U,L)

    def test_unsupported_chained_encoding_gates_before_provider_lookup(self):
        with self.assertRaises(macho.Unsupported):
            check.verify(macho,consumer_fixture(fmt=9),*self.images(),U,L)

if __name__=="__main__":
    unittest.main()
