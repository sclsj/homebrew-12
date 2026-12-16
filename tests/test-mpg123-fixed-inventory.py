import importlib.util
import json
from pathlib import Path
import struct
import unittest
import tempfile
from unittest.mock import patch

s=importlib.util.spec_from_file_location("mpg",Path(__file__).resolve().parents[1]/"scripts/check-mpg123-fixed-inventory.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

def mach(kind,cpu=m.ARM64):
    return struct.pack("<10I",m.MAGIC,cpu,0,kind,1,8,0,0,0,8)

def ar(obj):
    name="x.o/".ljust(16)
    return b"!<arch>\n"+(name+"0".ljust(12)+"0".ljust(6)+"0".ljust(6)+"644".ljust(8)+str(len(obj)).ljust(10)).encode()+b"\x60\n"+obj

class Fixture(unittest.TestCase):
    def test_only_actual_fixed_original_metadata_and_current_hash(self):
        def doc(cellar,sha="a"*64):
            return json.dumps({"mpg123":{"formula":{"name":"mpg123","pkg_version":"1.34.1"},
                "bottle":{"cellar":cellar,"tags":{m.TARGET:{"sha256":sha,"local_filename":m.STEM+".tar.gz",
                "filename":m.STEM+".tar.gz","cellar":cellar}}}}})
        m.metadata(doc(m.CELLAR),"a"*64)
        for raw in (doc(":any"),doc("/other/Cellar"),doc(m.CELLAR,"b"*64)):
            with self.assertRaises(ValueError): m.metadata(raw,"a"*64)

    def test_modules_are_mach_bundles_or_dylibs(self):
        for kind in (6,8):
            self.assertEqual(m.payload_row(m.ROOT+"/lib/mpg123/output_coreaudio.so",mach(kind))[0],"module")
        for bad in (mach(2),mach(8,0x01000007),b"plain"):
            with self.assertRaises(ValueError): m.payload_row(m.ROOT+"/lib/mpg123/output_coreaudio.so",bad)

    def test_verified_source_fetch_requires_exact_url_keyed_fulfillment(self):
        with tempfile.TemporaryDirectory() as temp:
            cache=Path(temp).resolve()
            target=cache/"downloads"/(m.sha(m.SOURCE_URL.encode())+"--mpg123-1.34.1.tar.bz2")
            target.parent.mkdir(); target.write_bytes(b"fixture")
            log=cache/"log"
            good=b"\x1b[1;34m==> Download locations\x1b[0m\n"+str(target).encode()+b"\n"
            log.write_bytes(good)
            with patch.object(m,"SOURCE",m.sha(b"fixture")):
                m.source_replay(cache,target,log)
                for bad in (good+b"/other\n",good.replace(str(target).encode(),b"/other")):
                    log.write_bytes(bad)
                    with self.assertRaises(ValueError): m.source_replay(cache,target,log)

    def test_archive_link_cycles_and_missing_targets_refuse(self):
        a,b=(m.ROOT+"/lib/"+k for k in ("a","b"))
        m.links_closed({a:"b"},{a,b})
        for links,names in (({a:"b",b:"a"},{a,b}),({a:"b"},{a})):
            with self.assertRaises(ValueError): m.links_closed(links,names)

    def test_static_members_and_escape_refuse(self):
        self.assertEqual(m.static_objects(ar(mach(1))),1)
        for bad in (ar(mach(1,0x01000007)),ar(mach(2)),ar(mach(1))[:-1]):
            with self.assertRaises(ValueError): m.static_objects(bad)
        self.assertEqual(m.link(m.ROOT+"/lib/name","name.0"),"name.0")
        for path in ("/opt/homebrew/lib/other","../../../bad"):
            with self.assertRaises(ValueError): m.link(m.ROOT+"/lib/name",path)

if __name__=="__main__": unittest.main()
