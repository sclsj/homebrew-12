#!/usr/bin/env python3
"""Synthetic contract fixtures; no external input and no inferred layout acceptance."""
import gzip
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "uthash_proof", Path(__file__).resolve().parents[1] / "scripts/check-uthash-header-proof.py"
)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
ARCHIVE = Path("uthash--2.3.0.arm64_monterey.bottle.tar.gz")
METADATA = Path("uthash--2.3.0.arm64_monterey.bottle.json")
TAB = {"poured_from_bottle": False, "runtime_dependencies": []}
RECIPE = b"exact fixture recipe\n"
SOURCE_BYTES = {path: f"fixture exact text for {path}\n".encode() for path in proof.PAYLOAD}
SOURCE_MAP = {path: (proof.PAYLOAD[path][0], proof.sha(data)) for path, data in SOURCE_BYTES.items()}
SBOM = json.dumps({"SPDXID": "SPDXRef-DOCUMENT", "spdxVersion": "SPDX-2.3",
                   "name": "SBOM-SPDX-uthash-2.3.0", "packages": [
                       {"SPDXID": "SPDXRef-Archive-uthash-src", "licenseConcluded": "BSD-1-Clause",
                        "downloadLocation": proof.SOURCE_URL,
                        "checksums": [{"algorithm": "SHA256", "checksumValue": proof.SOURCE}]}
                   ], "relationships": []}).encode()
BASE = SOURCE_BYTES | {".brew/uthash.rb": RECIPE, "sbom.spdx.json": SBOM,
                       "INSTALL_RECEIPT.json": json.dumps(TAB).encode()}


def write_archive(entries, extra=(), append=b""):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, content in entries.items():
            file = tarfile.TarInfo(f"uthash/2.3.0/{name}")
            if isinstance(content, tuple):
                file.mode, content = content
            file.size = len(content)
            tar.addfile(file, io.BytesIO(content))
        for file in extra:
            tar.addfile(file)
    return gzip.compress(out.getvalue()+append)


class Audit(unittest.TestCase):
    def convert(self, archive, mutate=None):
        tag = {"sha256": proof.sha(archive), "local_filename": ARCHIVE.name, "path_exec_files": [],
               "tab": {"runtime_dependencies": []}, "all_files": sorted(BASE)}
        meta = {"uthash": {"formula": {"name": "uthash", "pkg_version": "2.3.0", "license": "BSD-1-Clause",
                                      "tap_git_revision": proof.CORE, "tap_git_path": "Formula/u/uthash.rb"},
                           "bottle": {"cellar": ":any_skip_relocation", "rebuild": 0,
                                      "tags": {"arm64_monterey": tag}}}}
        if mutate:
            mutate(meta["uthash"]["bottle"])
        with patch.object(proof, "regular", lambda p: archive if p == ARCHIVE else json.dumps(meta).encode()), \
             patch.object(proof, "PAYLOAD", SOURCE_MAP), patch.object(proof, "EMBEDDED_RECIPE", proof.sha(RECIPE)):
            return proof.bottle_records(ARCHIVE, METADATA)

    def test_positive(self):
        record = self.convert(write_archive(BASE))
        self.assertEqual(record["tag"], "arm64_monterey")
        self.assertEqual({item["path"] for item in record["files"]}, set(BASE))

    def test_wrong_payloads_refused(self):
        h = "include/uthash.h"
        for changed, reason in (
            ({"include/surprise.h": b"header\n"}, "unreviewed file"),
            ({h: b"\xcf\xfa\xed\xfe"}, "executable/binary"),
            ({h: b"MZanything"}, "executable/binary"),
            ({h: b"#! /bin/sh\n"}, "executable/binary"),
            ({h: (0o755, BASE[h])}, "executable or special mode"),
            ({h: b"valid text but wrong digest\n"}, "source-content mismatch"),
            ({".brew/uthash.rb": b"unreviewed recipe"}, "embedded recipe differs"),
            ({"INSTALL_RECEIPT.json": b'{"runtime_dependencies":[{"full_name":"gmp"}]}'},
             "receipt dependency list"),
            ({"INSTALL_RECEIPT.json": b'{"runtime_dependencies":[],"poured_from_bottle":true}'},
             "receipt does not attest"),
        ):
            with self.subTest(reason=reason, changed=list(changed)):
                with self.assertRaisesRegex(ValueError, reason):
                    self.convert(write_archive(BASE | changed))
        with self.assertRaisesRegex(ValueError, "missing reviewed bottle file"):
            self.convert(write_archive({k: v for k, v in BASE.items() if k != "LICENSE"}))

    def test_tar_links_and_paths_refused(self):
        for typ, dest in ((tarfile.SYMTYPE, "../../etc/passwd"), (tarfile.SYMTYPE, "uthash.h"),
                          (tarfile.LNKTYPE, "uthash/2.3.0/include/uthash.h"),
                          (tarfile.FIFOTYPE, "")):
            file = tarfile.TarInfo("uthash/2.3.0/include/surprise.h")
            file.type, file.linkname = typ, dest
            with self.assertRaisesRegex(ValueError, "not allowed"):
                self.convert(write_archive(BASE, [file]))
        for name, reason in (
            ("uthash/2.3.0/../escape", "noncanonical"),
            ("/uthash/2.3.0/include/escape", "noncanonical"),
            ("uthash/2.3.0/LICENSE", "duplicate archive member"),
            ("uthash/2.3.0/bin/escape", "unreviewed file"),
        ):
            with self.assertRaisesRegex(ValueError, reason):
                self.convert(write_archive(BASE, [tarfile.TarInfo(name)]))
        with self.assertRaisesRegex(ValueError, "nonzero data after"):
            self.convert(write_archive(BASE, append=b"hidden data"))
        file = tarfile.TarInfo("uthash/2.3.0/include/pax.h")
        file.pax_headers = {"SCHILY.xattr.hidden": "reject"}
        with self.assertRaisesRegex(ValueError, "unreviewed PAX"):
            self.convert(write_archive(BASE, [file]))

    def test_wrong_metadata_refused(self):
        for name, value, reason in (("rebuild", 1, "not fresh"), ("tags", {"all": {}}, "not fresh")):
            with self.assertRaisesRegex(ValueError, reason):
                self.convert(write_archive(BASE), lambda b: b.update({name: value}))
        for name, value in (("sha256", "0"*64), ("path_exec_files", ["bin/tool"]),
                            ("tab", {"runtime_dependencies": [{"full_name": "gmp"}]})):
            with self.assertRaisesRegex(ValueError, "bottle checksum, filename"):
                self.convert(write_archive(BASE), lambda b: b["tags"]["arm64_monterey"].update({name: value}))

    def test_installed_tree_refused_escaping_or_extra_entries(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(proof, "PAYLOAD", SOURCE_MAP), \
             patch.object(proof, "EMBEDDED_RECIPE", proof.sha(RECIPE)):
            root = Path(tmp).resolve()
            for name, content in BASE.items():
                if name == "sbom.spdx.json":
                    continue
                p = root / name
                p.parent.mkdir(exist_ok=True)
                p.write_bytes(content)
            proof.installed_records(root, poured=False)
            injected = root / "include/unreviewed.h"
            injected.symlink_to("/tmp")
            with self.assertRaisesRegex(ValueError, "link/special file"):
                proof.installed_records(root, poured=False)
            injected.unlink()
            injected.write_text("unreviewed\n")
            with self.assertRaisesRegex(ValueError, "unreviewed file"):
                proof.installed_records(root, poured=False)


if __name__ == "__main__":
    unittest.main(verbosity=2)
