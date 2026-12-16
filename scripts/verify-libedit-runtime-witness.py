#!/usr/bin/env python3
"""Run a bounded fresh hosted libedit witness; print no raw paths or runtime image data."""
import argparse
import hashlib
import importlib.util
import json
import os
import platform
import re
import selectors
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path, PurePosixPath

FORMULA, VERSION = "libedit", "20260512-3.1"
ROOT = Path("/opt/homebrew")
APPLE = "/usr/lib/libncurses.5.4.dylib"
LIBC = "/usr/lib/libSystem.B.dylib"
RECIPE_SHA = "86c31bc314c14e717bbfd349f6910aad982533df8ab00d2b410194d55f0a3407"
SOURCE_SHA = "432d5e7ea8b0116dd39f2eca7bc11d0eed77faa6b77ea526ace89907c23ea4a0"
MEMBER = re.compile(r"lib/libedit\.(?:[0-9]{1,6}\.){1,5}dylib")
EDIT = re.compile(r"libedit(?=[.0-9_-]|$)")
CURSES = re.compile(r"lib(?:ncursesw?|cursesw?|tinfo|termcap)(?=[.0-9_-]|$)")
HEX = re.compile(r"[0-9a-f]+")
SHA = re.compile(r"[0-9a-f]{64}")
UUID = re.compile(r"[0-9a-f]{32}")
MAX_CAPTURE = 9 * 1024**2
MAX_FILE = 50 * 1024**2
MAX_LOADS = 1024**2
MACHO, ARM64, DYLIB, LC_UUID = 0xfeedfacf, 0x0100000c, 6, 0x1b
CALLER_STATUS = {71:"initial-image-set-unavailable", 72:"initial-image-data-opaque", 73:"el-init-owner-initial-opaque",
                 74:"el-init-ambiguous-header", 75:"libedit-el-init-failed", 76:"el-init-owner-changed",
                 77:"loaded-image-set-changed", 78:"loaded-image-order-or-identity-changed",
                 79:"loaded-image-set-changed-during-capture", 80:"private-caller-write-failed"}


class Refused(Exception):
    """Only fixed reason strings should reach the public result."""


def require(ok, label):
    if not ok:
        raise Refused(label)


def same_stamp(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns, s.st_mtime_ns


def image_uuid(data):
    require(len(data) >= 32, "disk-header-invalid")
    magic, cpu, _subtype, kind, n, area, _flags, _reserved = struct.unpack_from("<8I", data)
    require(magic == MACHO and cpu == ARM64 and kind == DYLIB, "disk-not-exact-arm64-dylib")
    require(0 < area <= MAX_LOADS and 0 < n <= area // 8 and 32 + area <= len(data), "disk-header-invalid")
    pos, end, identities = 32, 32 + area, []
    for _ in range(n):
        require(pos + 8 <= end, "disk-header-invalid")
        cmd, size = struct.unpack_from("<2I", data, pos)
        require(size >= 8 and not(size % 8) and pos + size <= end, "disk-header-invalid")
        if cmd == LC_UUID:
            require(size == 24, "disk-uuid-invalid")
            identities.append(data[pos+8:pos+24].hex())
        pos += size
    require(pos == end and len(identities) == 1 and identities[0] != "0"*32, "disk-uuid-invalid")
    return identities[0]


def data_of(fd):
    begin = os.fstat(fd)
    require(stat.S_ISREG(begin.st_mode) and 0 < begin.st_size < MAX_FILE, "file-not-bounded-ordinary")
    os.lseek(fd, 0, os.SEEK_SET)
    data = bytearray()
    while len(data) <= begin.st_size:
        chunk = os.read(fd, min(1024**2, begin.st_size - len(data) + 1))
        if not chunk:
            break
        data.extend(chunk)
    require(len(data) == begin.st_size and same_stamp(begin) == same_stamp(os.fstat(fd)), "file-changed-during-read")
    return bytes(data), same_stamp(begin)


def open_fixed(path):
    require(path.resolve(strict=True) == path, "pin-not-canonical-regular-file")
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)


def checked_location(path, canonical, opt, original_stamp):
    p = Path(path)
    require(p.parent in (canonical.parent, opt) and MEMBER.fullmatch("lib/" + p.name), "loaded-libedit-outside-reviewed-paths")
    require(p.resolve(strict=True) == canonical, "loaded-libedit-not-pinned-file")
    fd = open_fixed(canonical)
    try:
        require(same_stamp(os.fstat(fd)) == original_stamp and same_stamp(p.stat()) == original_stamp,
                "loaded-libedit-file-changed")
    finally:
        os.close(fd)


def decode_path(x):
    require(len(x) % 2 == 0 and 0 < len(x) < 8192 and HEX.fullmatch(x), "opaque-loaded-image-name")
    try:
        p = bytes.fromhex(x).decode("ascii", "strict")
    except UnicodeError:
        raise Refused("opaque-loaded-image-name") from None
    require(p.startswith("/") and str(PurePosixPath(p)) == p and ".." not in PurePosixPath(p).parts and
            all(32 <= ord(ch) <= 126 for ch in p), "opaque-loaded-image-name")
    return p


def parse_protocol(raw):
    require(0 < len(raw) <= MAX_CAPTURE and raw.endswith(b"\n"), "invalid-witness-protocol")
    try:
        head, addr, *lines = raw.decode("ascii", "strict").splitlines()
    except (UnicodeError, ValueError):
        raise Refused("invalid-witness-protocol") from None
    require(head == "LIBEDIT-WITNESS-1" and addr.startswith("A\t") and 0 < len(lines) <= 1024,
            "invalid-witness-protocol")
    path = decode_path(addr[2:])
    images = []
    for row in lines:
        cells = row.split("\t")
        require(len(cells) == 4 and cells[0] == "I" and cells[1] in {"0", "1"} and
                (cells[2] == "-" or UUID.fullmatch(cells[2])), "invalid-witness-protocol")
        images.append((cells[1] == "1", cells[2], decode_path(cells[3])))
    require(len({row[2] for row in images}) == len(images), "duplicate-loaded-image-name")
    return path, images


def verify_observation(raw, canonical, opt, original_stamp, pinned_uuid):
    address_path, images = parse_protocol(raw)
    bound = [r for r in images if r[0]]
    require(len(bound) == 1, "no-exact-el-init-address-owner")
    _b, mapped_uuid, mapped_path = bound[0]
    require(mapped_uuid == pinned_uuid, "loaded-libedit-uuid-mismatch")
    for name in (address_path, mapped_path):
        checked_location(name, canonical, opt, original_stamp)
    edits = [path for _a, _u, path in images if EDIT.match(PurePosixPath(path).name)]
    require(edits == [mapped_path], "competing-or-opaque-loaded-libedit")
    curses = [(u, path) for _b, u, path in images if CURSES.match(PurePosixPath(path).name)]
    require(len(curses) == 1 and curses[0][1] == APPLE and curses[0][0] not in {"-", "0"*32},
            "missing-or-competing-loaded-system-curses")
    return "exact-same-process-el-init-and-system-ncurses-hosted-only"


def bounded(path):
    fd = open_fixed(path)
    try:
        data, _stamp = data_of(fd)
    finally:
        os.close(fd)
    require(len(data) < MAX_LOADS, "evidence-too-large")
    return data


def unique(pairs):
    result = {}
    for k, v in pairs:
        require(k not in result, "invalid-poured-audit")
        result[k] = v
    return result


def audit_member(path):
    raw = bounded(path)
    doc = json.loads(raw, object_pairs_hook=unique)
    require(doc["status"] == "hosted-linkage-and-minimum-metadata-only" and
            doc["publication_admitted"] is False and doc["abi_or_native_verified"] is False,
            "invalid-poured-audit")
    discovered = [(k,v) for k,v in doc["binaries"].items() if MEMBER.fullmatch(k) and
                  v.get("own_install_name") in {str(ROOT / f"Cellar/libedit/{VERSION}/lib/libedit.0.dylib"),
                                               str(ROOT / "opt/libedit/lib/libedit.0.dylib")}]
    require(len(discovered) == 1, "no-unique-reviewed-poured-libedit")
    member, details = discovered[0]
    require(details["architecture"] == "arm64" and details["minimum_macos"] in {"11.0","11.0.0","12.0","12.0.0"} and
            set(details["mandatory_install_names"]) == {APPLE, LIBC} and SHA.fullmatch(details["sha256"]),
            "unreviewed-poured-linkage-or-target")
    return member, details["sha256"], hashlib.sha256(raw).hexdigest()


def capture(caller, env):
    with subprocess.Popen([str(caller)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=env, cwd=caller.parent) as process:
        require(process.stdout is not None, "private-caller-pipe-unavailable")
        data = bytearray()
        try:
            with selectors.DefaultSelector() as select:
                select.register(process.stdout, selectors.EVENT_READ)
                until = time.monotonic() + 15
                while True:
                    remaining = until - time.monotonic()
                    require(remaining > 0 and select.select(remaining), "private-caller-timeout")
                    chunk = os.read(process.stdout.fileno(), 65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    require(len(data) <= MAX_CAPTURE, "private-caller-output-too-large")
            code = process.wait(timeout=1)
            require(code == 0, CALLER_STATUS.get(code, "private-caller-rejected"))
            return bytes(data)
        finally:
            if process.poll() is None:
                process.kill()


def load_reviewed(sourcedir, name, file):
    spec = importlib.util.spec_from_file_location(name, sourcedir / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def verify(x):
    e = os.environ
    require(e.get("GITHUB_ACTIONS") == "true" and e.get("RUNNER_ENVIRONMENT") == "github-hosted" and
            e.get("GITHUB_REPOSITORY") == "sclsj/homebrew-12" and
            e.get("GITHUB_REF") == "refs/heads/dot/monterey-libedit-runtime-witness" and
            platform.system() == "Darwin" and platform.machine() == "arm64" and
            platform.mac_ver()[0].startswith("15.") and bool(re.fullmatch(r"[0-9a-f]{40}", e.get("GITHUB_SHA",""))),
            "not-exact-github-hosted-arm64-witness-ref")
    require(SHA.fullmatch(x.archive_sha256), "missing-exact-original-bottle-sha")
    require(not any(k.startswith("DYLD_") for k in e) and not any(k in e for k in ("DEVELOPER_DIR","SDKROOT")),
            "orchestrator-environment-override")
    member, pinned_hash, audit_hash = audit_member(x.poured_audit)
    keg = ROOT / "Cellar/libedit" / VERSION
    canonical = keg / member
    opt = ROOT / "opt/libedit/lib"
    sourcedir = Path(__file__).resolve().parent
    audit = load_reviewed(sourcedir, "fixed_audit", "audit-libedit-system-ncurses.py")
    record = load_reviewed(sourcedir, "fixed_record", "record-libedit-system-ncurses.py")
    audit.source_notice(x.source_archive)
    metadata_sha = hashlib.sha256(bounded(x.bottle_metadata)).hexdigest()
    require(record.bottle(audit.read(x.bottle_metadata), x.archive)["archive_sha256"] == x.archive_sha256,
            "original-bottle-metadata-mismatch")
    record.receipt(audit.read(keg / "INSTALL_RECEIPT.json"), True)
    audit.host_curses_guard()
    require(audit.scan(keg) == json.loads(bounded(x.poured_audit), object_pairs_hook=unique), "poured-audit-not-current")
    clean = {"PATH":"/usr/bin:/bin:/usr/sbin:/sbin", "LANG":"C", "LC_ALL":"C", "TERM":"dumb", "MACOSX_DEPLOYMENT_TARGET":"12.0"}
    archive_fd = open_fixed(x.archive)
    binary_fd = None
    try:
        binary_fd = open_fixed(canonical)
        original_archive, archive_stamp = data_of(archive_fd)
        original, stamp = data_of(binary_fd)
        require(hashlib.sha256(original_archive).hexdigest() == x.archive_sha256, "exact-original-bottle-mismatch")
        require(hashlib.sha256(original).hexdigest() == pinned_hash, "poured-binary-digest-mismatch")
        pinned_uuid = image_uuid(original)
        with tempfile.TemporaryDirectory(prefix="libedit-loaded-image-witness-", dir=e["RUNNER_TEMP"]) as tmp:
            caller = Path(tmp) / "caller"
            cmd = ["/usr/bin/xcrun","--sdk","macosx","clang","-std=c11","-D_DARWIN_C_SOURCE",
                   "-Wall","-Wextra","-Werror","-arch","arm64","-mmacosx-version-min=12.0",
                   "-I", str(keg/"include"), str(sourcedir/"libedit-loaded-image-witness.c"), str(canonical), "-o", str(caller)]
            subprocess.run(cmd, env=clean, cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=35)
            target = subprocess.check_output(["/usr/bin/lipo","-archs",str(caller)], env=clean, stderr=subprocess.DEVNULL, text=True, timeout=10)
            loads = subprocess.check_output(["/usr/bin/otool","-l",str(caller)], env=clean, stderr=subprocess.DEVNULL, text=True, timeout=10)
            audit.audit_loads(target, loads, smoke=True)
            outcome = verify_observation(capture(caller, clean), canonical, opt, stamp, pinned_uuid)
        audit.host_curses_guard()
        audit.source_notice(x.source_archive)
        record.receipt(audit.read(keg / "INSTALL_RECEIPT.json"), True)
        require(hashlib.sha256(bounded(x.bottle_metadata)).hexdigest() == metadata_sha, "original-bottle-metadata-changed")
        checked_location(str(canonical), canonical, opt, stamp)
        require(same_stamp(x.archive.stat()) == archive_stamp and data_of(archive_fd) == (original_archive, archive_stamp),
                "archive-identity-drift")
        require(data_of(binary_fd) == (original, stamp) and hashlib.sha256(bounded(x.poured_audit)).hexdigest() == audit_hash,
                "poured-binary-or-audit-drift")
    finally:
        if binary_fd is not None:
            os.close(binary_fd)
        os.close(archive_fd)
    return {"schema":1, "status":outcome, "formula":FORMULA, "version":VERSION, "original_archive_sha256":x.archive_sha256,
            "audited_poured_binary_sha256":pinned_hash, "poured_audit_sha256":audit_hash,
            "original_brew_metadata_sha256":metadata_sha, "source_sha256":SOURCE_SHA,
            "recipe_sha256":RECIPE_SHA, "monterey_abi_verified":False, "monterey_native_runtime_verified":False,
            "release_or_cache_admitted":False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--poured-audit", type=Path, required=True)
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--archive-sha256", required=True)
    p.add_argument("--bottle-metadata", type=Path, required=True)
    p.add_argument("--source-archive", type=Path, required=True)
    x = p.parse_args()
    try:
        print(json.dumps(verify(x), sort_keys=True))
    except Refused as fail:
        p.exit(1, f"libedit-runtime-witness-refused:{fail}\n")
    except (OSError, RuntimeError, AttributeError, KeyError, ValueError, TypeError, subprocess.SubprocessError):
        p.exit(1, "libedit-runtime-witness-refused:private-input-or-host-operation-failed\n")


if __name__ == "__main__":
    main()
