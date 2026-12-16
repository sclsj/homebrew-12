import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

base=Path(__file__).resolve().parents[1]
s=importlib.util.spec_from_file_location("parent",base/"scripts/cflow-inventory-v4-telemetry.py")
m=importlib.util.module_from_spec(s)
s.loader.exec_module(m)
OK=dict(inventory="known-path-families-only",profiles="source-exact-all",manual="source-exact-all",
        translations="source-exact-all",elisp="absent",notices="source-exact-all",
        other_source_docs="source-exact-or-absent",stock_metadata="required-shape-present")


def raw(d):
    return json.dumps(d).encode()


class Gate(unittest.TestCase):
    def test_actual_worker_channel_closed_and_environment_allowlisted(self):
        with tempfile.TemporaryDirectory() as d, open(os.devnull,"rb") as probe:
            repo=Path(d)
            (repo/"scripts").mkdir()
            fd=probe.fileno()
            os.set_inheritable(fd,True)
            w=repo/"scripts/hosted-cflow-fixed-inventory-v4.sh"
            w.write_text(f'if {{ true <&{fd}; }} 2>/dev/null; then exit 1; fi\n'
                         'test "$GITHUB_SHA" = preserved\n'
                         'test -z "${GITHUB_OUTPUT+x}${GITHUB_ENV+x}${GITHUB_PATH+x}${GITHUB_STATE+x}${GITHUB_STEP_SUMMARY+x}${CFLOW_ACTIVATION_PARENT+x}${GH_TOKEN+x}"\n'
                         'echo "::error::worker must be silent"; echo "stderr also silent" >&2\n')
            private={k:"seeded" for k in ("GITHUB_OUTPUT","GITHUB_ENV","GITHUB_PATH","GITHUB_STATE",
                                        "GITHUB_STEP_SUMMARY","CFLOW_ACTIVATION_PARENT","GH_TOKEN")}
            self.assertEqual(m.run_worker(repo,m.child_env({**private,"GITHUB_SHA":"preserved"})),0)
            with patch.object(subprocess,"run") as proc:
                m.run_worker(repo,m.child_env(private))
                self.assertTrue(proc.call_args.kwargs["close_fds"])
                for name in ("stdin","stdout","stderr"):
                    self.assertEqual(proc.call_args.kwargs[name],subprocess.DEVNULL)

    def test_fixed_invariants_for_codes_and_unknown_data_rejection(self):
        self.assertEqual(m.project(raw(OK),"0"),0)
        self.assertEqual(m.project(raw(OK),"2"),70)
        for field, value, code in (
            ("inventory","unreviewed-members-present",75),("profiles","source-difference",76),
            ("manual","absent",77),("translations","source-exact-partial",78),
            ("elisp","source-difference",79),("other_source_docs","source-difference",79),
            ("notices","absent",80),("stock_metadata","required-shape-missing",81),
        ):
            with self.subTest(field=field):
                bad={**OK,field:value}
                self.assertEqual(m.project(raw(bad),"1"),code)
                self.assertEqual(m.project(raw(bad),"0"),70)
        for modes in (b'{"inventory":"outside-keg","private_path":"secret"}',
                      b'{"inventory":"outside-keg","inventory":"unsafe-shape"}',
                      b'x'*1025,raw({**OK,"translations":"secret"})):
            self.assertEqual(m.project(modes,"1"),70)
        self.assertEqual(m.project(raw({"inventory":"original-source-or-modern-binding-refused"}),"2"),74)
        self.assertEqual(m.project(raw({"inventory":"outside-keg"}),"1"),72)

    def test_private_projection_never_emits_telemetry(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"r.json"
            p.write_bytes(raw({**OK,"inventory":"unreviewed-members-present"}))
            result=subprocess.run([sys.executable,"-I","-B",m.__file__,"--project-inventory",str(p),"1"],
                                  capture_output=True,check=False)
            self.assertEqual((result.returncode,result.stdout,result.stderr),(75,b"",b""))
            link=Path(d)/"alias"
            link.symlink_to(p)
            self.assertEqual(m.project_file(link,"1"),70)

    def test_exact_activation_and_before_pin(self):
        with tempfile.TemporaryDirectory() as d:
            repo=Path(d)
            env=m.child_env({"HOME":d})
            def git(*args):
                return m.git_capture(repo,env,*args)
            git("init","-q")
            git("config","user.name","Fixture")
            git("config","user.email","fixture@example.invalid")
            git("commit","--allow-empty","-qm","base")
            before=git("rev-parse","HEAD").decode().strip()
            marker=repo/m.MARKER
            marker.parent.mkdir()
            marker.write_bytes(m.MARKER_BYTES)
            git("add",m.MARKER)
            git("commit","-qm","marker")
            head=git("rev-parse","HEAD").decode().strip()
            self.assertTrue(m.activation_allowed(git,head,before))
            self.assertFalse(m.activation_allowed(git,head,"a"*40))
            (repo/"unexpected").touch()
            self.assertFalse(m.activation_allowed(git,head,before))
            git("add","unexpected")
            git("commit","--amend","-qm","mixed")
            self.assertFalse(m.activation_allowed(git,git("rev-parse","HEAD").decode().strip(),before))

    def test_code_pins_no_active_marker_and_exact_v2_worker_prefix_cleanup(self):
        self.assertTrue(m.pinned_code(base))
        self.assertFalse((base/m.MARKER).exists())
        worker=base/"scripts/hosted-cflow-fixed-inventory-v4.sh"
        subprocess.run(["/bin/bash","-n",str(worker)],check=True)
        text=worker.read_text()
        start, tail=text.split("phase=70 # after all original v2 gates",1)
        _, cleanup=tail.split("phase=69 # cleanup",1)
        original=start.replace("dot/monterey-fixed-cflow-inventory-v4","dot/monterey-fixed-cflow-readiness-v2")+"phase=69 # cleanup"+cleanup
        comparison=base.parent/"base/scripts/hosted-cflow-fixed-readiness.sh"
        if comparison.exists(): self.assertEqual(original,comparison.read_text())
        # Integration fixture can validate the same immutable v2 worker without the scratch baseline.
        import hashlib
        self.assertEqual(hashlib.sha256(original.encode()).hexdigest(),"4993e5e9529d82301d7797bb140ef6b8a596ea9a1042c00c0b4984034dc50469")
        self.assertGreater(text.index("classify-cflow-fresh-inventory"),text.index('[[ "$state" == fixed-standard ]]'))
        wf=(base/".github/workflows/monterey-cflow-fixed-inventory-v4.yml").read_text()
        self.assertNotRegex(wf,r"workflow_dispatch|upload-artifact|download-artifact|actions/cache|contents: write|actions: write")
        self.assertIn("persist-credentials: false",wf)
        self.assertIn("contents: read",wf)


if __name__=="__main__":
    unittest.main()
