from pathlib import Path
from runpy import run_path
import unittest

M=run_path(str(Path(__file__).resolve().parents[1]/"scripts/classify-html-xml-utils88-linker.py"))


class CatalogedLinkerTest(unittest.TestCase):
    def test_bound_arm64_block_and_actual_make_target(self):
        data=('CCLD hxcount\nCCLD hxnormalize\nUndefined symbols for architecture arm64:\n'
              '  "_curl_multi_perform", referenced from:\n'
              '      secret object/path\nld: symbol(s) not found for architecture arm64\n'
              'make[1]: *** [Makefile:1157: hxnormalize] Error 1\n'
              'make: *** [all] Error 2\n')
        got=M["classify_make"](data)
        self.assertEqual(got,{"link_result":"one-arm64-undefined-block","family":"curl","target":"parser-consumer"})
        self.assertNotIn("secret",str(got))

    def test_unpaired_or_multiple_failures_are_not_assigned(self):
        suffix="ld: symbol(s) not found for architecture arm64\n"
        got=M["classify_make"](suffix)
        self.assertEqual(got["link_result"],"arm64-undefined-header-not-proven")
        self.assertEqual(got["family"],"unverified")
        got=M["classify_make"](suffix+suffix)
        self.assertEqual(got["link_result"],"multiple-parallel-link-blocks")
        self.assertEqual(got["target"],"unverified")

    def test_unknown_symbol_names_are_deliberately_not_relayed(self):
        got=M["classify_make"]('Undefined symbols for architecture arm64:\n'
                               ' "_NotAnAllowlistedPublicFamily", referenced from:\n'
                               'ld: symbol(s) not found for architecture arm64\n')
        self.assertEqual(got["family"],"unclassified-symbol")
        self.assertNotIn("NotAnAllowlistedPublicFamily",str(got))
        self.assertEqual(M["family"]("_fopencookie"),"stdio-fopencookie")
        self.assertEqual(M["family"]("_funopen"),"stdio-funopen")
        self.assertEqual(M["family"]("_iconv_open"),"iconv-public-spelling")
        self.assertEqual(M["family"]("_libiconv_open"),"libiconv-prefixed-spelling")

    def test_config_is_parsed_not_evaled(self):
        want=M["config_vars"]("_libcurl_config='/usr/bin/curl-config'\nLIBCURL='-lcurl'\n"
                              "LIBICONV='-L/opt/homebrew/lib -liconv'\nLIBS='-lidn2'\n")
        self.assertEqual(want,{"curl_config":"apple-absolute","libcurl":"plain-link-switch",
                               "libiconv":"contains-homebrew-path","libs":"contains-gnu-idn"})
        data=M["flag_map"]("#define HAVE_LIBCURL 1\n/* #undef HAVE_FOPENCOOKIE */\n")
        self.assertEqual(data["have_libcurl"],"defined")
        self.assertEqual(data["have_fopencookie"],"not-defined")
        self.assertEqual(data["have_iconv"],"unverified")


if __name__=="__main__":
    unittest.main()
