#!/usr/bin/env python3
from pathlib import Path
import importlib.util
import io
import struct
import unittest
import zipfile

spec = importlib.util.spec_from_file_location(
    "admission", Path(__file__).resolve().parents[1] / "scripts/admit-uthash-header-only.py"
)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def quick_consumer(platform=1, minimum=0x000c0000, cpu=0x0100000c, lib=b"/usr/lib/libSystem.B.dylib", action=0xc):
    lib = lib + b"\0"
    lib += b"\0" * (-len(lib) % 8)
    commands = struct.pack("<6I", 0x32, 24, platform, minimum, 0x000f0000, 0)
    commands += struct.pack("<6I", action, 24 + len(lib), 24, 0, 0, 0) + lib
    return struct.pack("<8I", 0xfeedfacf, cpu, 0, 2, 2, len(commands), 0, 0) + commands


class ProofGate(unittest.TestCase):
    def test_consumer_exact_target(self):
        gate.verify_consumer(quick_consumer())
        for bad in (quick_consumer(platform=2), quick_consumer(minimum=0x000d0000), quick_consumer(cpu=0x01000007),
                    quick_consumer(lib=b"/opt/homebrew/lib/libhack.dylib"), quick_consumer(action=0x80000018),
                    quick_consumer()[:-1]):
            with self.assertRaises(ValueError):
                gate.verify_consumer(bad)

    def test_wrong_or_failed_producer_not_accepted(self):
        baseline = gate.BASE
        good = {"id": baseline["id"], "run_attempt": baseline["attempt"], "head_sha": baseline["head"],
                "head_branch": gate.BRANCH, "path": gate.PRODUCER, "event": "push",
                "status": "completed", "conclusion": "success",
                "repository": {"full_name": gate.REPO}, "head_repository": {"full_name": gate.REPO}}
        check = lambda d: gate.hosted_run(d, baseline["id"], baseline["attempt"], baseline["head"])
        check(good)
        for k,v in (("head_sha", "0"*40), ("head_branch", "main"), ("path", ".github/workflows/other.yml"),
                    ("status", "in_progress"), ("conclusion", "failure"), ("run_attempt", 2),
                    ("head_repository", {"full_name": "fork/homebrew-12"})):
            with self.assertRaisesRegex(ValueError, "not a successful exact"):
                check(good | {k: v})

    def test_extra_and_unsafe_zip_members_rejected(self):
        for bad in ("../result.json", "/result.json", "unexpected/result.json"):
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as w:
                w.writestr(bad, "bad")
            with self.assertRaisesRegex(ValueError, "unsafe evidence ZIP member"):
                gate.evidence_zip(buffer.getvalue())

    def test_no_missing_evidence(self):
        with self.assertRaisesRegex(ValueError, "required producer evidence missing"):
            gate.checked_docs({"result.json": b"{}"})
    
    def test_replay_uses_dedicated_branch_and_workflow(self):
        check = {"id": 60000000001, "run_attempt": 1, "head_sha": "a"*40,
                 "head_branch": gate.REPLAY_BRANCH, "path": gate.REPLAY_WORKFLOW, "event": "push",
                 "status": "completed", "conclusion": "success",
                 "repository": {"full_name": gate.REPO}, "head_repository": {"full_name": gate.REPO}}
        gate.hosted_run(check, 60000000001, 1, "a"*40,
                        branch=gate.REPLAY_BRANCH, workflow=gate.REPLAY_WORKFLOW)
        for changed in ({"head_branch": gate.BRANCH}, {"path": gate.PRODUCER}, {"event": "workflow_dispatch"}):
            with self.assertRaises(ValueError):
                gate.hosted_run(check | changed, 60000000001, 1, "a"*40,
                                branch=gate.REPLAY_BRANCH, workflow=gate.REPLAY_WORKFLOW)

    def test_checked_complete_evidence_and_license_mutation(self):
        audit = gate.audit
        source_members = {"uthash-2.3.0/" + v[0]: {"size": 99, "sha256": v[1]} for v in audit.PAYLOAD.values()}
        source_members[gate.NOTICE]["size"] = 1141
        source = {"formula": "homebrew/core/uthash", "version": "2.3.0",
                  "source_url": audit.SOURCE_URL, "source_commit": audit.SOURCE_COMMIT,
                  "source_sha256": audit.SOURCE, "source_size": 191291, "recipe_sha256": audit.RECIPE,
                  "embedded_recipe_sha256": audit.EMBEDDED_RECIPE, "tap_git_revision": audit.CORE,
                  "brew_git_revision": audit.BREW, "license": "BSD-1-Clause", "source_members": source_members}
        rows = []
        for path in sorted(audit.EXPECTED):
            digest = (audit.PAYLOAD[path][1] if path in audit.PAYLOAD else
                      audit.EMBEDDED_RECIPE if path == ".brew/uthash.rb" else "a"*64)
            rows.append({"path": path, "mode": "0644", "size": 99, "sha256": digest,
                         "kind": "payload" if path in audit.PAYLOAD else "brew-metadata"})
        docs = {"original-metadata.json": b"{}\n", "formula-info.json": b"{}\n",
                "consumer-source-sha256.txt": f"{gate.CONSUMER_SHA}  consumer.c\n".encode(),
                "consumer-binary-sha256.txt": b"b"*64+b"  consumer\n",
                "consumer-run.txt": b"uthash arm64 macOS 12.0 target, hosted consumer passed\n",
                "consumer-build-version.txt": b"cmd LC_BUILD_VERSION\n platform MACOS\n minos 12.0\n",
                "consumer-linked-libraries.txt": b"consumer:\n\t/usr/lib/libSystem.B.dylib (v)\n",
                "compiler.txt": b"Apple clang version 16.0.0\n",
                "sdk-version.txt": b"15.5\n", "host.txt": b"ProductVersion:\t15.6.2\n",
                "formula-test-source.log": b"==> Testing uthash\n",
                "formula-test-poured.log": b"==> Testing uthash\n",
                "pour.log": b"==> Pouring uthash--2.3.0.arm64_monterey.bottle.tar.gz\n",
                "consumer-homebrew-headers.txt": b"\n".join(
                    str(audit.KEG / p).encode() for p in sorted(audit.PAYLOAD) if p.startswith("include/")
                ) + b"\n"}
        orig = {"files": [r for r in rows if r["path"] != "sbom.spdx.json"], "poured_from_bottle": False}
        bottle = {"files": rows, "tag": "arm64_monterey", "reported_cellar": "any_skip_relocation",
                  "archive_size": 70000, "archive_sha256": "b"*64,
                  "metadata_sha256": gate.sha(docs["original-metadata.json"])}
        pour = {"files": rows, "poured_from_bottle": True}
        docs.update({name: gate.canonical(value) for name, value in {
            "source.json": source, "source-install-files.json": orig, "bottle-files.json": bottle,
            "poured-install-files.json": pour, "poured-after-tests-files.json": pour,
            "result.json": audit.final(source, orig, bottle, pour)}.items()})
        self.assertEqual(gate.checked_docs(docs)["bottle"], bottle)
        colored = b"==> \x1b[1mPour\x1b[0ming \x1b[34mut\x1b[39mhash--2.3.0.arm64_monterey.bottle.tar.gz\n"
        result = gate.checked_docs(docs | {"pour.log": colored})
        self.assertEqual(result["docs"]["pour.log"], colored)
        self.assertEqual(gate.sha(result["docs"]["pour.log"]), gate.sha(colored))
        tampered = source | {"license": "MIT"}
        with self.assertRaisesRegex(ValueError, "wrong source"):
            gate.checked_docs(docs | {"source.json": gate.canonical(tampered)})

    def test_pour_marker_accepts_only_visible_brew_sgr_styling(self):
        # Style boundaries deliberately interrupt both words in the exact original regex.
        raw = b"\x1b[34;1m==>\x1b[39m \x1b[1mPour\x1b[0ming \x1b[34mut\x1b[mhash--2.3.0.arm64_monterey.bottle.tar.gz\x1b[0m\r\n"
        self.assertTrue(gate.ordinary_pour_marker(raw))
        self.assertTrue(gate.ordinary_pour_marker(b"==> Pouring uthash--2.3.0.arm64_monterey.bottle.tar.gz\n"))
        self.assertFalse(gate.ordinary_pour_marker(b"\x1b[34;1mDownloading uthash\x1b[0m\n"))

    def test_pour_marker_rejects_dark_or_non_sgr_control_spoofs(self):
        for raw in (
            b"\x1b[8m==> Pouring uthash\x1b[0m\n",               # conceal
            b"\x1b[30;40m==> Pouring uthash\x1b[0m\n",           # foreground equals dark background
            b"\x1b[0;8m==> Pouring uthash\x1b[0m\n",             # conceal in a compound sequence
            b"==> Pouring \x1b[2Kuthash\n",                      # erase-line CSI
            b"==> Pouring \x1b]8;;hidden\x07uthash\x1b]8;;\x07\n",  # OSC hyperlink
            b"==> Pouring uthash\rstill downloading\n",          # bare CR, not CRLF
            b"==> Pouring uthash\x1b[2K\n",                     # erase after an apparent marker
            b"==> Pouring\x08 uthash\n",                        # backspace
            b"==> Pouring \x9b0muthash\n",                        # raw C1 CSI, not accepted SGR spelling
            b"==> Pour\n ing uthash\n",                         # marker cannot span a line
        ):
            with self.subTest(raw=repr(raw)):
                self.assertFalse(gate.ordinary_pour_marker(raw))

    def test_unreviewed_seal_refused_before_layout(self):
        class Args:
            reviewed_seal_sha256 = "0" * 64
        with self.assertRaisesRegex(ValueError, "no independent seal pin or seal mismatch"):
            gate.postrun(Args(), {"kind": "synthetic"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
