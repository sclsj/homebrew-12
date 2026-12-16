import gzip
import io
from pathlib import Path
from runpy import run_path
import tarfile
import tempfile
import unittest

M = run_path(str(Path(__file__).resolve().parents[1] / "scripts/audit-clitest-text-bottle.py"))
P = M["PREFIX"]
S = M["SCRIPT"]
SHA = M["sha"]
DEFAULT = {S: b"#!/bin/sh\nprintf '%s\\n' ok\n", "LICENSE.txt": b"synthetic test license\n",
           ".brew/clitest.rb": b"# synthetic formula\n", "INSTALL_RECEIPT.json": b"{}\n"}
RECEIPT = b'{"poured_from_bottle":true,"built_as_bottle":true,"runtime_dependencies":[],"source":{"versions":{"stable":"0.5.0"}}}\n'


def pack(files, extra=(), tail=b""):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files.items():
            member = tarfile.TarInfo(P+"/"+name)
            member.mode = 0o755 if name == S else 0o644
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        for entry in extra:
            archive.addfile(entry,io.BytesIO(b""))
    return gzip.compress(buf.getvalue()+tail, mtime=0)


def policy(blob, files):
    return {"schema":1, "formula":"clitest", "version":"0.5.0",
            "bottle_sha256":SHA(blob), "files": {k: SHA(v) for k,v in files.items()}}


def audit(blob, files):
    return M["audit_archive"](blob, policy(blob, files), bottle_pin=SHA(blob),
                              script_pin=SHA(files[S]), license_pin=SHA(files["LICENSE.txt"]))


class ClitestTextBottleTest(unittest.TestCase):
    def test_positive_fixture_and_poured_exact_payload(self):
        verified = audit(pack(DEFAULT),DEFAULT)
        with tempfile.TemporaryDirectory() as directory:
            keg = Path(directory).resolve()/"clitest/0.5.0"
            for name,data in DEFAULT.items():
                target=keg/name
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(RECEIPT if name == "INSTALL_RECEIPT.json" else data)
                target.chmod(0o755 if name==S else 0o644)
            M["audit_poured_keg"](keg,verified)
            target = keg/S
            target.write_bytes(target.read_bytes()+b"# mutation\n")
            with self.assertRaisesRegex(ValueError,"pinned-file-bytes-differ"):
                M["audit_poured_keg"](keg,verified)
            target.unlink()
            target.symlink_to(keg/"LICENSE.txt")
            with self.assertRaises(OSError):
                M["audit_poured_keg"](keg,verified)

    def test_poured_receipt_cannot_credit_source_build_or_new_dependency(self):
        files=audit(pack(DEFAULT),DEFAULT)
        with tempfile.TemporaryDirectory() as directory:
            keg=Path(directory).resolve()/"clitest/0.5.0"
            for name,data in DEFAULT.items():
                f=keg/name
                f.parent.mkdir(parents=True,exist_ok=True)
                f.write_bytes(data)
                f.chmod(0o755 if name==S else 0o644)
            for receipt in (RECEIPT.replace(b"true",b"false"),
                            RECEIPT.replace(b'"runtime_dependencies":[]', b'"runtime_dependencies":[{"full_name":"bash"}]')):
                (keg/"INSTALL_RECEIPT.json").write_bytes(receipt)
                with self.assertRaisesRegex(ValueError,"unproven-poured-receipt"):
                    M["audit_poured_keg"](keg,files)

    def test_wrong_shebang_even_if_manifest_has_same_bytes(self):
        for shebang in (b"#!/bin/bash\n",b"#!/usr/bin/env sh\n",b"#!/bin/sh -e\n",b"#!/bin/sh\r\n"):
            files=DEFAULT|{S:shebang+b"exit 0\n"}
            with self.assertRaises(ValueError):
                audit(pack(files),files)

    def test_binary_or_second_script_even_if_manifest_pinned(self):
        for payload in (b"\x7fELFcode\n",b"\xcf\xfa\xed\xfecode\n",b"!<arch>\n",b"#!/bin/sh\ntrue\n"):
            files=DEFAULT|{"README.md":payload}
            with self.assertRaises(ValueError):
                audit(pack(files),files)

    def test_archive_path_links_and_duplicates_are_refused(self):
        for name,kind in (("bin/alias",tarfile.SYMTYPE),("bin/wrapper",tarfile.LNKTYPE),
                          ("../outside",tarfile.REGTYPE),(S,tarfile.REGTYPE)):
            member=tarfile.TarInfo(P+"/"+name)
            member.type=kind
            member.linkname="../outside"
            with self.assertRaises(ValueError):
                audit(pack(DEFAULT,[member]),DEFAULT)

    def test_generated_payload_metadata_and_compressed_bytes_remain_exact(self):
        blob=pack(DEFAULT)
        lock=policy(blob,DEFAULT)
        for forged in (blob+gzip.compress(bytes(512)), pack(DEFAULT|{".brew/clitest.rb":b"# altered\n"})):
            with self.assertRaisesRegex(ValueError,"compressed-bottle-hash-mismatch"):
                M["audit_archive"](forged,lock,bottle_pin=SHA(blob),script_pin=SHA(DEFAULT[S]),
                                   license_pin=SHA(DEFAULT["LICENSE.txt"]))
        with self.assertRaisesRegex(ValueError,"nonzero-trailing-tar"):
            audit(pack(DEFAULT,tail=b"X"+bytes(511)),DEFAULT)

    def test_no_license_or_hidden_executable(self):
        for files in (dict((k,v) for k,v in DEFAULT.items() if k!="LICENSE.txt"),
                      DEFAULT|{"bin/extra":b"#!/bin/sh\ntrue\n"}):
            with self.assertRaises(ValueError):
                audit(pack(files),files|{"LICENSE.txt":DEFAULT["LICENSE.txt"]})


if __name__=="__main__":
    unittest.main()
