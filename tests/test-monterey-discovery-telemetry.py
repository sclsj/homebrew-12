import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT/"scripts/monterey-discovery-telemetry.py"
s = importlib.util.spec_from_file_location("relay", SCRIPT)
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)
FILES = ("GITHUB_ENV", "GITHUB_OUTPUT", "GITHUB_PATH", "GITHUB_STEP_SUMMARY", "GITHUB_STATE")
VALID = b'{"include":[{"id":"discover-snooze"}]}\n'
PROBE = r"""
import os, sys
commands=("GITHUB_ENV","GITHUB_OUTPUT","GITHUB_PATH","GITHUB_STEP_SUMMARY","GITHUB_STATE","GH_TOKEN","BASH_ENV")
try:
    os.fstat(3)
except OSError:
    pass
else:
    os.write(3,b"DIRECT_FD_LEAK")
    sys.exit(11)
for key in commands:
    if key in os.environ:
        with open(os.environ[key],"ab") as f:
            f.write(b"DIRECT_ENV_LEAK")
        sys.exit(13)
assert os.environ["GITHUB_SHA"]=="a"*40
assert os.environ["RUNNER_ENVIRONMENT"]=="github-hosted"
assert os.environ["DISCOVERY_LANE"]=="discover-snooze"
print("::error::worker-private-stderr",file=sys.stderr)
if sys.argv[1]=="matrix":
    print('{"include":[{"id":"discover-snooze"}]}')
else:
    print("::error::worker-private-stdout")
"""
HARNESS = r"""
import importlib.util,os,sys
from pathlib import Path
spec=importlib.util.spec_from_file_location("relay",sys.argv[1])
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
path=Path(sys.argv[2])
fd=os.open(path/"fd3",os.O_WRONLY|os.O_CREAT,0o600)
if fd!=3:
    os.dup2(fd,3)
    os.close(fd)
os.set_inheritable(3,True)
assert os.get_inheritable(3)
for k in ("GITHUB_ENV","GITHUB_OUTPUT","GITHUB_PATH","GITHUB_STEP_SUMMARY","GITHUB_STATE","GH_TOKEN","BASH_ENV"):
    p=path/k
    p.touch()
    os.environ[k]=str(p)
os.environ["GITHUB_SHA"]="a"*40
os.environ["RUNNER_ENVIRONMENT"]="github-hosted"
os.environ["DISCOVERY_LANE"]="discover-snooze"
kw={"cmd":[sys.executable,"-I","-B","-c",sys.argv[3],sys.argv[4]], "env":r.child_env(os.environ), "cwd":path}
if sys.argv[4]=="matrix":
    raw=r.captured_worker(**kw)
    r.write_matrix(os.environ["GITHUB_OUTPUT"],raw)
else:
    assert r.run_worker(**kw)==0
os.close(3)
"""


class Telemetry(unittest.TestCase):
    def test_real_children_cannot_inherit_open_fd_or_runner_file_env(self):
        for kind in "root", "matrix":
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                p = subprocess.run([sys.executable, "-I", "-B", "-c", HARNESS,
                                    str(SCRIPT), d, PROBE, kind], capture_output=True)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (0,b"",b""))
                for fn in ("fd3", *FILES, "GH_TOKEN", "BASH_ENV"):
                    expected = b"lanes=" + VALID if kind=="matrix" and fn=="GITHUB_OUTPUT" else b""
                    self.assertEqual((root/fn).read_bytes(), expected)

    def test_reject_unbounded_and_noncanonical_json_or_extra_commands(self):
        bad = (
            b"x"*(m.MAX_JSON+1), VALID+b"notice=::error\n",
            b'{"include":[{"id":"discover-snooze","command":"escaped"}]}\n',
            b'{"include":[{"id":"discover-snooze"},{"id":"discover-snooze"}]}\n',
            b'{"include":[{"id":"discover-snooze","id":"discover-ade"}]}\n',
            b'{"include":[]}', b'{"include":[{"id":"discover-a\\nB=1"}]}\n',
            b'{"include":[{"id":"discover-b"},{"id":"discover-a"}]}\n',
        )
        for raw in bad:
            with self.subTest(raw=raw[:45]), self.assertRaises(ValueError):
                m.normalize_matrix(raw)
        with self.assertRaises(ValueError):
            m.captured_worker([sys.executable,"-c","print('x'*10000)"],m.child_env(os.environ),ROOT)

    def test_outputs_not_written_if_invalid_and_parent_refuses_symlink(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"output"
            p.write_bytes(b"existing\n")
            for v in (b"different=variable\n",VALID+b"injected=1\n"):
                with self.assertRaises(ValueError):
                    m.write_matrix(p,v)
                self.assertEqual(p.read_bytes(),b"existing\n")
            l=Path(d)/"symlink"
            l.symlink_to(p)
            with self.assertRaises(OSError):
                m.write_matrix(l,VALID)
            self.assertEqual(p.read_bytes(),b"existing\n")

    def test_supervisor_emits_only_whitelisted_terminal_markers(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            (root/"scripts").mkdir()
            dummy=root/"scripts/discover-original-stock-root.sh"
            for status,want,rc in ((0,b"modern-proof-only-no-bytes-retained",0),
                                   (66,b"stock-build-audit-test-and-repour",1),
                                   (7,b"worker-refused",1)):
                dummy.write_text("echo '::notice::not-an-approved-marker'\necho 'secret' >&2\nexit "+str(status)+"\n")
                p=subprocess.run([sys.executable,"-I","-B",str(SCRIPT),"root"],cwd=root,capture_output=True)
                self.assertEqual(p.returncode,rc)
                self.assertEqual(len(p.stdout.splitlines()),1)
                self.assertTrue(p.stdout.rstrip().endswith(b"::"+want))
                self.assertEqual(p.stderr,b"")


if __name__ == "__main__":
    unittest.main()
