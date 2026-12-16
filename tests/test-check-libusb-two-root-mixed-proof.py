import copy
import importlib.util
import unittest
from pathlib import Path

s=importlib.util.spec_from_file_location("mixed",Path(__file__).resolve().parents[1]/"scripts/check-libusb-two-root-mixed-proof.py")
m=importlib.util.module_from_spec(s);s.loader.exec_module(m)

class Mixed(unittest.TestCase):
    def setUp(self):
        self.lock={"core_revision":m.CORE,"target":m.TARGET,"official_dependencies":{},
                   "sources":[{**m.PINS,"bottles":{"libusb":{"version":"1.0.30","sha256":m.LIBUSB,
                             "metadata_sha256":"a"*64,"dependencies":{}}}}]}
        self.plan={"schema":1,"status":"pilot-plan-only","target":m.TARGET,"core_revision":m.CORE,"roots":list(m.ROOTS),
                   "host_tools":[],"reviewed_system_build_tools":{},"counts":{"build":2,"staged":1,"official":0},
                   "jobs":[{"name":"libusb","version":"1.0.30","action":"staged","dependencies":[],
                            "host_tools":[],"run_id":49869998456,"sha256":m.LIBUSB},
                           *[{"name":n,"version":r["version"],"action":"build","dependencies":["libusb"],"host_tools":[]}
                             for n,r in m.ROOTS.items()]]}

    def test_exact_one_predecessor_and_two_roots(self):
        self.assertEqual(m.stage(self.lock)["sha256"],m.LIBUSB)
        self.assertIsNone(m.plan(self.plan))
        self.plan["jobs"][1],self.plan["jobs"][2]=self.plan["jobs"][2],self.plan["jobs"][1]
        self.assertIsNone(m.plan(self.plan))

    def test_no_rebuilt_or_replaced_staged_libusb(self):
        for edit in ({"action":"build"},{"run_id":1},{"sha256":"a"*64},{"dependencies":["other"]}):
            p=copy.deepcopy(self.plan);p["jobs"][0].update(edit)
            with self.subTest(edit=edit), self.assertRaisesRegex(ValueError,"staged-first"):
                m.plan(p)
        lock=copy.deepcopy(self.lock);lock["sources"][0]["artifact_id"]=1
        with self.assertRaisesRegex(ValueError,"producer"):
            m.stage(lock)

    def test_no_extra_dependencies_host_tools_or_bottle_fallback(self):
        for k,v in (("dependencies",["libusb","other"]),("host_tools",["autoconf"]),("action","official"),("version","9.1")):
            p=copy.deepcopy(self.plan);p["jobs"][2][k]=v
            with self.subTest(k=k), self.assertRaisesRegex(ValueError,"source-root"):
                m.plan(p)
        p=copy.deepcopy(self.plan);p["jobs"][0],p["jobs"][1]=p["jobs"][1],p["jobs"][0]
        with self.assertRaisesRegex(ValueError,"staged-first"):
            m.plan(p)
        self.lock["reviewed_system_build_tools"]={"libusb":["m4"]}
        with self.assertRaisesRegex(ValueError,"scope"):
            m.stage(self.lock)

if __name__=="__main__":
    unittest.main()
