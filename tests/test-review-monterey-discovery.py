import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
s = importlib.util.spec_from_file_location("discovery", ROOT/"scripts/review-monterey-discovery.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)

def read(p):
    return (ROOT / p).read_bytes()

def encode(obj):
    return json.dumps(obj).encode()

class Discovery(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads(read("locks/monterey-discovery-reviewed.example.json"))
        self.by = {r["lock"]:json.loads(read(r["lock"])) for r in self.manifest["groups"]}

    def checked(self):
        for r in self.manifest["groups"]:
            r["sha256"] = hashlib.sha256(encode(self.by[r["lock"]])).hexdigest()
        return m.validate(encode(self.manifest), lambda p: encode(self.by[p]))

    def test_exact_public_original_lock_specimens(self):
        want = {"discover-asyncplusplus","discover-oatpp","discover-snooze"}
        self.assertEqual(set(m.validate(encode(self.manifest), read)), want)

    def test_reject_wrong_pin_and_shared_runtime_dependency(self):
        self.manifest["groups"][0]["sha256"]="a"*64
        with self.assertRaises(ValueError):
            m.validate(encode(self.manifest), read)
        lock=next(iter(self.by.values()))
        lock["formulas"]["asyncplusplus"]["dependencies"]=["snooze"]
        with self.assertRaises(ValueError):
            self.checked()

    def test_reject_second_root_or_extra_host_or_reuse(self):
        path=self.manifest["groups"][0]["lock"]
        for which in ("second-root","host","reuse"):
            with self.subTest(which=which), self.assertRaises(ValueError):
                self.by[path]=lock=json.loads(read(path))
                if which=="second-root":
                    snooze=json.loads(read(self.manifest["groups"][2]["lock"]))
                    lock["formulas"].update(snooze["formulas"])
                    lock["roots"].extend(snooze["roots"])
                elif which=="host":
                    lock["formulas"]["asyncplusplus"]["host_tools"]=["pkgconf"]
                else:
                    lock["official_dependencies"]={"asyncplusplus":{}}
                self.checked()

    def test_source_plan_positive_and_wrong_role(self):
        lock=next(iter(self.by.values()))
        row=dict(name="asyncplusplus",version="1.2",action="build",dependencies=[],host_tools=["cmake"])
        plan=dict(status="pilot-plan-only",target=lock["target"],core_revision=lock["core_revision"],
                  host_tools=["cmake"],reviewed_system_build_tools={},jobs=[row])
        m.check_plan(lock,"asyncplusplus",plan)
        for change in ({"action":"staged"},{"dependencies":["snooze"]},{"version":"2"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.check_plan(lock,"asyncplusplus",{**plan,"jobs":[{**row,**change}]})

    def test_workflow_security_edges_and_shell_syntax(self):
        w=read(".github/workflows/monterey-original-stock-discovery.yml").decode()
        self.assertIn("fail-fast: false",w)
        self.assertIn("max-parallel: 2",w)
        self.assertIn("contents: read",w)
        self.assertIn("persist-credentials: false",w)
        self.assertNotRegex(w,r"upload-artifact|download-artifact|actions/cache|contents: write|secrets\.")
        self.assertFalse((ROOT/"locks/monterey-discovery-reviewed.json").exists())
        script=ROOT/"scripts/discover-original-stock-root.sh"
        subprocess.run(["/bin/bash","-n",str(script)],check=True)
        shell=script.read_text()
        self.assertEqual(set(re.findall(r"^phase=\d+ # ([a-z-]+)$",shell,re.M)),
                         {"host-scope","reviewed-lock","pinned-brew-and-core","reviewed-source-plan","real-os-cmake",
                          "ambient-gettext","stock-build-audit-test-and-repour","private-stock-export-check"})
        self.assertNotRegex(shell,r"\s(?:tee|brew trust|gh |git push)\s")
        self.assertIn("exec >/dev/null 2>&1",shell)

if __name__=="__main__":
    unittest.main()
