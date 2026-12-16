#!/usr/bin/env python3
"""Private, output-minimized smoke for separately authorized Monterey inputs.

Run only in an authorized, isolated, network-disabled runtime against an immutable
read-only snapshot. This command is not an entitlement, an Apple signature check,
a proof of complete SDK/cache provenance, nor a macOS runtime or package ABI test.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import mmap
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import subprocess
import tempfile

BUDGET = 2 * 1024**2
CACHE_BUDGET = 16 * 1024**3


def sibling(module, name):
    spec = importlib.util.spec_from_file_location(module, Path(__file__).with_name(name))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


cache = sibling("private_monterey_cache", "extract-monterey-cache-exports.py")
sdk = sibling("private_monterey_sdk", "probe-monterey-sdk.py")


class Refused(Exception):
    """A fixed output code, never an exception supplied by input data."""


def require(value):
    if not value:
        raise ValueError("invalid private smoke prerequisite")


def pin(value, length=64):
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def stable(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_pinned(path, expected, max_bytes=BUDGET):
    require(pin(expected))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as fp:
        pre = os.fstat(fp.fileno())
        require(stat.S_ISREG(pre.st_mode) and 0 < pre.st_size <= max_bytes)
        raw = fp.read(max_bytes + 1)
        require(len(raw) == pre.st_size and stable(pre) == stable(os.fstat(fp.fileno())))
    require(hashlib.sha256(raw).hexdigest() == expected)
    return raw


def read_lock(path, expected):
    lock = json.loads(read_pinned(path, expected), object_pairs_hook=sdk.unique_json)
    require(isinstance(lock, dict))
    return lock


def private_policy(lock):
    require(set(lock) == {"schema", "mode", "snapshot", "sdk", "cache"} and
            type(lock["schema"]) is int and lock["schema"] == 1 and
            lock["mode"] == "private-authorized-read-only-smoke")
    origin, expected_sdk, expected_cache = lock["snapshot"], lock["sdk"], lock["cache"]
    require(isinstance(origin, dict) and
            set(origin) == {"product_version", "product_build", "system_version_plist_sha256"} and
            isinstance(origin["product_version"], str) and
            re.fullmatch(r"12\.[0-9]{1,3}\.[0-9]{1,3}", origin["product_version"]) and
            sdk.version_tuple(origin["product_version"])[0] == 12 and
            isinstance(origin["product_build"], str) and
            re.fullmatch(r"21[A-Z][0-9]{1,5}[a-z]?", origin["product_build"]) and
            pin(origin["system_version_plist_sha256"]))
    require(isinstance(expected_sdk, dict) and
            set(expected_sdk) == {"lock_sha256", "version", "clang_sha256"} and
            pin(expected_sdk["lock_sha256"]) and pin(expected_sdk["clang_sha256"]) and
            sdk.version_tuple(expected_sdk["version"])[0] == 12)
    require(isinstance(expected_cache, dict) and
            set(expected_cache) == {"lock_sha256", "arch", "main_uuid", "provider", "direct_export"} and
            pin(expected_cache["lock_sha256"]) and
            expected_cache["arch"] in ("arm64", "arm64e") and
            pin(expected_cache["main_uuid"], 32) and
            cache.name_ok(expected_cache["provider"]) and len(expected_cache["provider"]) <= 512 and
            isinstance(expected_cache["direct_export"], str) and
            re.fullmatch(r"_[A-Za-z0-9_.$]{1,128}", expected_cache["direct_export"]))
    return origin, expected_sdk, expected_cache


def verify_origin(system_version, origin):
    raw = read_pinned(system_version, origin["system_version_plist_sha256"], 65536)
    # Require a canonical dictionary with no duplicate keys, including XML forms.
    class StrictDict(dict):
        def __setitem__(self, key, value):
            require(key not in self)
            super().__setitem__(key, value)
    product = plistlib.loads(raw, dict_type=StrictDict)
    require(isinstance(product, dict) and product["ProductName"] == "macOS" and
            product["ProductVersion"] == origin["product_version"] and
            product["ProductBuildVersion"] == origin["product_build"])


def inspect_cache(lock, root, origin, expected_cache):
    require(lock["arch"] == expected_cache["arch"] and lock["os_version"] == origin["product_version"] and
            lock["os_build"] == origin["product_build"] and
            isinstance(lock["files"], list) and 1 <= len(lock["files"]) <= 64 and
            lock["files"][0]["uuid"] == expected_cache["main_uuid"] and
            lock["providers"] == [expected_cache["provider"]])
    with contextlib.ExitStack() as stack:
        rootfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, rootfd)
        buffers, inputs = [], []
        total = 0
        for entry in lock["files"]:
            name = entry["name"]
            require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", name))
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=rootfd)
            stack.callback(os.close, fd)
            pre = os.fstat(fd)
            total += pre.st_size
            require(stat.S_ISREG(pre.st_mode) and pre.st_size >= 456 and total <= CACHE_BUDGET)
            inputs.append((fd, stable(pre)))
            mapped = stack.enter_context(mmap.mmap(fd, 0, access=mmap.ACCESS_READ))
            # dyld-955 header: cacheType at 104; flags at 220 (simulator bit 9,
            # locallyBuiltCache bit 10). This narrow lane is stock production only.
            require(struct.unpack_from("<Q", mapped, 104)[0] == 1 and
                    struct.unpack_from("<I", mapped, 220)[0] & ((1 << 9) | (1 << 10)) == 0)
            buffers.append(mapped)
        report = cache.inventory(lock, buffers)
        require(all(stable(os.fstat(fd)) == identity for fd, identity in inputs))
    path, symbol = expected_cache["provider"], expected_cache["direct_export"]
    provenance, providers = report["provenance"], report["providers"]
    require(provenance["arch"] == expected_cache["arch"] and
            provenance["os_version"] == origin["product_version"] and
            provenance["files"][0]["uuid"] == expected_cache["main_uuid"] and
            not report["missing_or_unverified"] and set(providers) == {path})
    item = providers[path]
    require(item["complete"] is True and item["install_name"] == path and
            item["source_kind"] == "monterey-dyld-cache-image-v1" and
            pin(item["export_trie_sha256"]) and pin(item["load_commands_sha256"]) and
            symbol in item["exports"] and symbol not in item["reexports"])


def private_runner(work):
    def run(compiler, args, source=None):
        # Do not propagate Actions tokens, proxy configuration or SDK/header overrides.
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C",
               "HOME": str(work), "TMPDIR": str(work)}
        return subprocess.run([str(compiler), *args], input=source, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, cwd=work, timeout=60, check=False)
    return run


def smoke(args, runner_factory=private_runner):
    stage = "private-policy-refused"
    try:
        origin, expected_sdk, expected_cache = private_policy(read_lock(args.policy, args.policy_sha256))
        stage = "snapshot-origin-refused"
        verify_origin(args.system_version, origin)
        stage = "cache-provenance-or-export-refused"
        inspect_cache(read_lock(args.cache_lock, expected_cache["lock_sha256"]),
                      args.cache_dir, origin, expected_cache)
        stage = "sdk-provenance-refused"
        sdk_lock = read_lock(args.sdk_lock, expected_sdk["lock_sha256"])
        require(sdk_lock["sdk_version"] == expected_sdk["version"] and
                sdk_lock.get("clang_sha256", expected_sdk["clang_sha256"]) == expected_sdk["clang_sha256"])
        root = args.sdk_dir.resolve(strict=True)
        require(root.is_dir())
        version, _ = sdk.sdk_witnesses(root, sdk_lock)
        stage = "compiler-pin-refused"
        compiler = args.compiler.resolve(strict=True)
        pre = compiler.stat()
        require(stat.S_ISREG(pre.st_mode) and 0 < pre.st_size <= 256*1024**2 and
                os.access(compiler, os.X_OK) and sdk.digest_file(compiler) == expected_sdk["clang_sha256"] and
                stable(compiler.stat()) == stable(pre))
        stage = "private-workspace-refused"
        scratch = args.scratch.resolve(strict=True)
        require(args.scratch == scratch and scratch.is_dir() and
                scratch.stat().st_uid == os.getuid() and not (scratch.stat().st_mode & 0o077) and
                not any(scratch.is_relative_to(x) for x in (root, args.cache_dir.resolve(strict=True))))
        with tempfile.TemporaryDirectory(prefix="monterey-private-smoke-", dir=scratch) as d:
            work = Path(d)
            run = runner_factory(work)
            stage = "availability-diagnostics-refused"
            sdk.verify_diagnostics(compiler, run)
            stage = "pinned-sdk-link-refused"
            sdk.verify_link(compiler, root, version, work/"fixture", run)
            require(stable(compiler.stat()) == stable(pre))
    except (ValueError, OSError, KeyError, TypeError, AttributeError, OverflowError,
            subprocess.SubprocessError, struct.error, plistlib.InvalidFileException, cache.Unsupported, sdk.Unsupported):
        raise Refused(stage) from None


class QuietParser(argparse.ArgumentParser):
    def error(self, _message):
        self.exit(1, "invalid-private-smoke-arguments\n")


def main():
    p = QuietParser(description=__doc__)
    for flag in ("policy", "system-version", "cache-dir", "cache-lock", "sdk-dir",
                 "sdk-lock", "compiler", "scratch"):
        p.add_argument("--"+flag, required=True, type=Path)
    p.add_argument("--policy-sha256", required=True)
    try:
        smoke(p.parse_args())
    except Refused as e:
        print(e.args[0])
        return 2
    except Exception:
        print("private-smoke-internal-error")
        return 2
    print("private-pinned-cache-and-sdk-smoke-passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
