#!/usr/bin/env python3
import importlib.util
from pathlib import Path
import unittest

sp=importlib.util.spec_from_file_location("mask",Path(__file__).resolve().parents[1]/"scripts/probe-libedit-ready-env-mask.py")
m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)

class Mask(unittest.TestCase):
    def test_stable_fixed_positions_and_counts(self):
        base={"PATH":"x"}
        r=m.summarize({"PATH","__CF_USER_TEXT_ENCODING","P0"},
                      base|{"LC_CTYPE":"nope","_":"opaque","P1":"opaque"},base)
        self.assertEqual(r,dict(status="mask-only-unclassified",entry_mask="1000",entry_unknown=1,
                                guard_mask="0011",guard_unknown=1))
        self.assertEqual(m.check_shape(r),r)
        self.assertNotIn("opaque",str(r))

    def test_classification_does_not_remove_extra_from_environment(self):
        base={"PATH":"x"}
        real=base|{"__PYVENV_LAUNCHER__":"marker"}
        r=m.summarize(real,real,base)
        self.assertEqual(r["guard_mask"],"0100")
        self.assertEqual(r["status"],"mask-only-known-extra")
        self.assertNotEqual(real,base)

    def test_protected_and_drift_refuse(self):
        for k in ("DYLD_OPAQUE","SDKROOT","DEVELOPER_DIR","PYTHONPATH"):
            with self.subTest(k=k),self.assertRaisesRegex(m.Refused,"mask-protected-override"):
                m.summarize({},{"F":"x",k:"opaque"},{"F":"x"})
        with self.assertRaisesRegex(m.Refused,"mask-env-drift"):
            m.summarize({},{"F":"drift"},{"F":"x"})
        with self.assertRaisesRegex(m.Refused,"mask-count-overflow"):
            m.classify({str(i) for i in range(33)},set())

if __name__=="__main__":
    unittest.main(verbosity=2)
