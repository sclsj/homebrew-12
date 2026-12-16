#!/usr/bin/env python3
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

base = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("telemetry", base / "scripts/cflow-readiness-telemetry.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Telemetry(unittest.TestCase):
    def test_no_command_files_or_tokens_child_env(self):
        parent = {key: "sensitive-not-passed" for key in (
            "GITHUB_OUTPUT", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY",
            "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RUNTIME_URL", "GH_TOKEN", "RANDOM_SECRET", "BASH_ENV")}
        parent.update(HOME="/home/runner", GITHUB_ACTIONS="true")
        env = m.child_env(parent)
        self.assertEqual(set(env).intersection(parent), {"HOME", "GITHUB_ACTIONS"})

    def test_silent_worker_no_inherited_fd(self):
        with tempfile.TemporaryDirectory() as root, open(os.devnull, "rb") as canary:
            repo = Path(root)
            (repo / "scripts").mkdir()
            worker = repo / "scripts/hosted-cflow-fixed-readiness.sh"
            fd = canary.fileno()
            os.set_inheritable(fd, True)
            worker.write_text(f'if {{ true <&{fd}; }} 2>/dev/null; then exit 1; fi\n'
                              'test -z "${GITHUB_OUTPUT+x}" || exit 2\n'
                              'echo "::error::stdout test"; echo "::error::stderr test" >&2\n')
            self.assertEqual(m.run_worker(repo, m.child_env({"GITHUB_OUTPUT": "fake"})), 0)
        with patch.object(subprocess, "run") as run:
            m.run_worker(Path("/tmp"), m.child_env({}))
            args = run.call_args.kwargs
            self.assertTrue(args["close_fds"])
            for stream in ("stdin", "stdout", "stderr"):
                self.assertEqual(args[stream], subprocess.DEVNULL)

    def test_exact_added_marker_in_one_clean_head(self):
        with tempfile.TemporaryDirectory() as root:
            repo = Path(root)
            env = m.child_env({"HOME": root})
            def git(*args):
                return m.git_capture(repo, env, *args)
            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            git("commit", "--allow-empty", "-qm", "base")
            marker = repo / m.MARKER
            marker.parent.mkdir()
            marker.write_bytes(m.MARKER_BYTES)
            git("add", m.MARKER)
            git("commit", "-qm", "marker")
            head = git("rev-parse", "HEAD").decode().strip()
            self.assertTrue(m.activation_allowed(git, head))
            (repo / "unexpected").touch()
            self.assertFalse(m.activation_allowed(git, head))
            git("add", "unexpected")
            git("commit", "--amend", "-qm", "marker plus unrelated file")
            self.assertFalse(m.activation_allowed(git, git("rev-parse", "HEAD").decode().strip()))

    def test_wrong_payload_and_symlink_dont_activate(self):
        head, parent = "a" * 40, "b" * 40
        for mode, value in (("100644", b"almost"), ("120000", m.MARKER_BYTES)):
            def git(command, *_):
                return {"rev-parse": (head + "\n").encode(), "status": b"",
                        "rev-list": f"{head} {parent}\n".encode(),
                        "diff-tree": b"A\0" + m.MARKER.encode() + b"\0",
                        "ls-tree": f"{mode} blob {'c'*40}\t{m.MARKER}\0".encode(),
                        "cat-file": value}[command]
            with self.subTest(mode=mode):
                self.assertFalse(m.activation_allowed(git, head))


if __name__ == "__main__":
    unittest.main()
