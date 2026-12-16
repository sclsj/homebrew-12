import json
from pathlib import Path
from runpy import run_path
import struct
import tempfile
import unittest
from unittest.mock import patch

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/qualify-autoconf273-prerequisites.py"))


class AutoconfPrereqsTest(unittest.TestCase):
    def metadata(self):
        target={"sha256":M["BLOB"],"url":M["ROOT"]+"/"+M["M4"],"cellar":":any_skip_relocation"}
        row={"tap":"homebrew/core","name":"m4","full_name":"m4","versions":{"stable":"1.4.21"},
             "revision":0,"keg_only":True,"bottle":{"stable":{"root_url":M["ROOT"],"files":{M["TARGET"]:target}}}}
        for n in ("dependencies","recommended_dependencies","optional_dependencies","build_dependencies","uses_from_macos"):
            row[n]=[]
        return {"formulae":[row]}

    def test_metadata_binding_and_no_extra_edge(self):
        d=self.metadata()
        M["metadata"](json.dumps(d).encode())
        d["formulae"][0]["dependencies"]=["ambient"]
        with self.assertRaises(ValueError):
            M["metadata"](json.dumps(d).encode())
        d=self.metadata()
        d["formulae"][0]["bottle"]["stable"]["files"][M["TARGET"]]["url"]="https://example.invalid/other"
        with self.assertRaises(ValueError):
            M["metadata"](json.dumps(d).encode())

    def test_macho_platform_minimum_and_linkage(self):
        def build(version,libs):
            cs=[struct.pack("<8I",0x32,32,1,version,0xf0000,1,3,0x01)]
            for name in libs:
                N=(24+len(name)+1+7)//8*8
                cs.append(struct.pack("<6I",0xc,N,24,0,0,0)+name+b"\0"*(N-24-len(name)))
            out=b"".join(cs)
            return struct.pack("<8I",0xfeedfacf,0x0100000c,0,2,len(cs),len(out),0,0)+out
        M["macho"](build(0xc0000,M["LOADS"]))
        with self.assertRaises(ValueError):
            M["macho"](build(0xd0000,M["LOADS"]))
        with self.assertRaises(ValueError):
            M["macho"](build(0xc0000,M["LOADS"]|{b"/opt/homebrew/ambient.dylib"}))

    def test_cache_guards_original_url_and_bytes(self):
        data=b"F"*284104
        with tempfile.TemporaryDirectory() as d, patch.dict(M["cache"].__globals__,{"BLOB":M["sha"](data)}):
            tmp=Path(d).resolve()
            root=tmp/"downloads"
            root.mkdir()
            original=root/(M["sha"]((M["ROOT"]+"/"+M["M4"]).encode())+"--"+M["M4"])
            original.write_bytes(data)
            first,b=M["cache"](tmp)
            self.assertEqual(b,data)
            wrong=root/"source-fallback"
            wrong.write_bytes(b"irrelevant")
            with self.assertRaises(ValueError):
                M["cache"](tmp)
            wrong.unlink()
            original.write_bytes(b"Q"+data[1:])
            with self.assertRaises(ValueError):
                M["cache"](tmp)

    def test_perl_path_rejects_ambient_or_other_provider(self):
        for p in ("/opt/homebrew/bin/perl","/tmp/perl5.30","/usr/bin/python","/usr/bin/perl/../perl"):
            with self.assertRaises(ValueError):
                M["apple_path"](p)


if __name__=="__main__":
    unittest.main()
