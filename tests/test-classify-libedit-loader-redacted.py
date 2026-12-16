#!/usr/bin/env python3
import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

path = Path(__file__).resolve().parents[1] / "scripts/classify-libedit-loader-redacted.py"
s = importlib.util.spec_from_file_location("c", path)
c = importlib.util.module_from_spec(s)
s.loader.exec_module(c)
VALID_OWN = sorted(c.OWN)[0]


def native(*paths):
    return "\n".join("dyld[120]: <D28A0133-C8DE-9654-9C8D-778336D9A30C> " + p for p in paths).encode()


class EnumTests(unittest.TestCase):
    def test_unreadable_empty_too_large_and_unrecognized(self):
        self.assertEqual(c.classify(b""), c.unavailable("empty"))
        self.assertEqual(c.classify(b"\x00%raw"), c.unavailable("unreadable"))
        self.assertEqual(c.classify(b"x" * c.LIMIT), c.unavailable("too-large"))
        self.assertEqual(c.classify(b"some format /usr/lib/libncurses.5.4.dylib"), c.unavailable("unrecognized"))
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            self.assertEqual(c.classify_file(p / "absent"), c.unavailable("unreadable"))
            (p/"target").write_bytes(native(c.APPLE, VALID_OWN))
            (p/"wrong").symlink_to(p/"target")
            self.assertEqual(c.classify_file(p/"wrong"), c.unavailable("unreadable"))

    def test_published_shape_supports_original_exact_names(self):
        self.assertEqual(c.classify(native(c.APPLE, VALID_OWN)),
                         {"trace":"recognized","apple":"exact","keg":"exact","brewed":"not-seen"})
        self.assertEqual(c.classify(native(c.APPLE))["keg"], "missing")

    def test_distinguishes_apple_alias_other_libedit_and_brewed_curses(self):
        x=c.classify(native("/System/Cryptexes/OS/usr/lib/libncurses.5.4.dylib", "/usr/lib/libedit.3.dylib"))
        self.assertEqual((x["apple"], x["keg"], x["brewed"]), ("alternate-spelling","other-provider","not-seen"))
        x=c.classify(native("/usr/local/opt/ncurses/lib/libncurses.6.dylib", c.OWN_PARENT[0] + "libedit.dylib"))
        self.assertEqual((x["apple"], x["keg"], x["brewed"]), ("other-provider","alternate-spelling","seen"))
        x=c.classify(native(c.APPLE, "/opt/homebrew/opt/ncurses/lib/libncurses.6.dylib", VALID_OWN))
        self.assertEqual((x["apple"], x["keg"], x["brewed"]), ("mixed","exact","seen"))

    def test_mixed_trace_not_confirmed_by_unrecognized_provider_line(self):
        x=c.classify(native(c.APPLE)+b"\nweird dyld entry: '/opt/homebrew/secret/libedit.0.dylib'")
        self.assertEqual((x["trace"], x["keg"], x["brewed"]), ("mixed-format","missing","unassessed"))

    def test_cli_emits_only_preapproved_enum_keys_not_content(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"trace"
            p.write_bytes(native("/usr/lib/libncurses.5.4.dylib", "/Users/private/local/libedit.0.dylib"))
            out=subprocess.check_output([sys.executable, str(path), "--trace", str(p)], text=True)
            self.assertEqual(out,"trace=recognized\napple=exact\nkeg=other-provider\nbrewed=not-seen\n")
            self.assertNotIn("/Users/",out)


if __name__ == "__main__":
    unittest.main()
