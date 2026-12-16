import struct
from pathlib import Path
from runpy import run_path
import unittest

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/check-html-xml-utils88-apple-iconv-ab.py"))


def image(*,ordinal=2,second=M["ICONV"],minimum=0xc0000):
    def dylib(name):
        n=(24+len(name)+1+7)//8*8
        return struct.pack("<6I",12,n,24,0,0,0)+name+b"\0"*(n-24-len(name))
    cmds=(struct.pack("<6I",0x32,24,1,minimum,0xf0000,0)+
          dylib(b"/usr/lib/libSystem.B.dylib")+dylib(second))
    symoff=32+len(cmds)+24
    strtab=b"\0_iconv_open\0"
    cmds+=struct.pack("<6I",2,24,symoff,1,symoff+16,len(strtab))
    return (struct.pack("<8I",0xfeedfacf,M["ARM64"],0,2,4,len(cmds),0x80,0)+cmds+
            struct.pack("<IBBHQ",1,1,0,ordinal<<8,0)+strtab)


class IconvABTest(unittest.TestCase):
    def test_system_provider_must_be_selected_by_actual_ordinal(self):
        self.assertEqual(M["dylib_ordinals_and_iconv"](image()),{b"_iconv_open"})
        for bad in (image(ordinal=1),image(second=b"/opt/homebrew/lib/libiconv.2.dylib"),
                    image(ordinal=255),image(minimum=0xf0000)):
            with self.assertRaises(ValueError):
                M["dylib_ordinals_and_iconv"](bad)

    def test_only_unrelated_closure_equal_and_one_link_flag(self):
        def config(path,ld="",libs=""):
            return ("configure:20: checking if libidn2 should be used\nconfigure:30: result: no\n"
                    "configure:40: checking if libidn should be used\nconfigure:50: result: no\n"
                    "_libcurl_config=''\nLIBCURL='-lcurl'\nLIBCURL_CPPFLAGS=''\nLIBICONV=''\n"
                    f"CC='/usr/bin/clang'\nCFLAGS='-std=gnu89'\nCPPFLAGS='-I{path}/brew/include'\n"
                    f"LDFLAGS='{ld}'\nLIBS='{libs}'\n")
        def classify(log):
            return {"curl_config":"none","libcurl":"plain-link-switch","libiconv":"empty",
                    "libs":"contains-gnu-idn" if "-lidn2" in log else "available-no-gnu-idn"}
        a,b=Path("/tmp/a"),Path("/tmp/b")
        fixed=M["compare_config"]
        fixed(config(a),config(b,ld="-liconv"),(a,b),classify)
        for x in (config(b,ld="-liconv",libs="-lidn2"),
                  config(b,ld="-liconv -lz"),
                  config(b,ld="-liconv").replace("/usr/bin/clang","/other/clang"),
                  config(b,ld="-liconv").replace("result: no","result: yes")):
            with self.assertRaises(ValueError):
                fixed(config(a),x,(a,b),classify)

    def test_refuses_other_upstream_formula_bytes(self):
        with self.assertRaises(ValueError):
            M["transform"](b"some other recipe")


if __name__=="__main__":
    unittest.main()
