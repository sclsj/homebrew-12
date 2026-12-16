import importlib.util
from pathlib import Path
import types
import unittest
from unittest.mock import patch

sp=importlib.util.spec_from_file_location("diagnose",Path(__file__).resolve().parents[1]/"scripts/diagnose-autoconf273-system-perl.py")
a=importlib.util.module_from_spec(sp);sp.loader.exec_module(a)

class Fixed(unittest.TestCase):
    def test_stock_probe_fails_closed_by_phase(self):
        sha={"sha256":"not-printed","stat":[]}
        for raw,result in ((b"fake caller secret","arm-perl-output-shape"),(None,"arm-perl-command")):
            def run(*_):
                if raw is None: raise ValueError("private")
                return raw
            with patch.object(a,"path_sample",return_value=sha),self.assertRaisesRegex(a.Refused,"^"+result+"$"):
                a.observe(types.SimpleNamespace(run=run))
    def test_entry_and_effective_path_errors_are_distinct(self):
        for group in ("entry","effective"):
            with self.assertRaisesRegex(a.Refused,"^"+group+"-raw-path$"):
                a.path_sample(None,"/opaque/private",group)
    def test_retained_original_method_must_agree(self):
        sha={"sha256":"not-printed","stat":[]}
        with patch.object(a,"path_sample",return_value=sha):
            m=types.SimpleNamespace(run=lambda *_:b"/usr/bin/perl5.34\n5.34.1\n",
                    perl=lambda:{"system":sha,"effective":sha,"version":"wrong"})
            with self.assertRaisesRegex(a.Refused,"^original-perl-cross-check-refused$"):
                a.observe(m)

if __name__=="__main__":
    unittest.main()
