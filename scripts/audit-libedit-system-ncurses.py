#!/usr/bin/env python3
"""Strict read-only audit for one libedit system-ncurses proof; installs nothing."""
import argparse
import hashlib
import json
import re
import subprocess
import tarfile
from pathlib import Path

FORMULA, VERSION = "libedit", "20260512-3.1"
CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
BREW = "b8443ca5951c6e793802490f83ebfab3c45aa338"
RECIPE = "Formula/lib/libedit.rb"
RECIPE_SHA = "86c31bc314c14e717bbfd349f6910aad982533df8ab00d2b410194d55f0a3407"
SOURCE_URL = "https://thrysoee.dk/editline/libedit-20260512-3.1.tar.gz"
SOURCE_SHA = "432d5e7ea8b0116dd39f2eca7bc11d0eed77faa6b77ea526ace89907c23ea4a0"
COPYING = "libedit-20260512-3.1/COPYING"
COPYING_SHA = "9da6c9c74987a36c84302982799d17d2f748ba1c1c0c471425716173c1d07649"
SYSTEM_CURSES = "/usr/lib/libncurses.5.4.dylib"
SYSTEM_LIBC = "/usr/lib/libSystem.B.dylib"
KROOT = f"/opt/homebrew/Cellar/{FORMULA}/{VERSION}"
OWN = {KROOT + "/lib/libedit.0.dylib", "/opt/homebrew/opt/libedit/lib/libedit.0.dylib"}
DYLIBS = {"LC_LOAD_DYLIB", "LC_LOAD_WEAK_DYLIB", "LC_REEXPORT_DYLIB",
          "LC_LOAD_UPWARD_DYLIB", "LC_LAZY_LOAD_DYLIB", "LC_ID_DYLIB"}
MAGIC = {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce",
         b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca", b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for data in iter(lambda: f.read(256 * 1024), b""):
            h.update(data)
    return h.hexdigest()


def unique(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "Duplicate JSON key")
        out[k] = v
    return out


def read(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size < 1024**2,
            "Expected bounded ordinary evidence file")
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def verify_requested_metadata(metadata, recipe, review):
    require(review == expected_review(), "Not the exact independent libedit system dependency review")
    require(recipe.is_file() and not recipe.is_symlink() and sha(recipe) == RECIPE_SHA,
            "Pinned original libedit recipe SHA mismatch")
    f, = metadata["formulae"]
    require(not metadata.get("casks") and f["name"] == FORMULA and
            f["full_name"] in {FORMULA, "homebrew/core/libedit"} and f["tap"] == "homebrew/core" and
            f["tap_git_head"] == CORE and f["ruby_source_path"] == RECIPE and
            f["ruby_source_checksum"]["sha256"] == RECIPE_SHA and f["versions"]["stable"] == VERSION and
            f["revision"] == 0 and all(f[k] == [] for k in ("dependencies", "recommended_dependencies",
                "build_dependencies", "test_dependencies", "optional_dependencies", "requirements")) and
            f["uses_from_macos"] == ["ncurses"] and f.get("uses_from_macos_bounds") in (None, [], [{}]),
            "Unreviewed formula, tap, version, target graph, or nonexact system-fallback semantics")
    return {"status": "pinned-libedit-system-runtime-requirement-reviewed-only",
            "system_requirement": ["ncurses"], "brew_runtime_dependency_pins": {}}


def expected_review():
    return {"schema": 1, "mode": "libedit-20260512-3.1-system-ncurses-proof-review-v1",
            "formula": FORMULA, "version": VERSION, "target": "arm64_monterey", "core_revision": CORE,
            "brew_sha": BREW, "recipe": RECIPE, "recipe_sha256": RECIPE_SHA, "source_url": SOURCE_URL,
            "source_sha256": SOURCE_SHA, "expected_system_install_names": sorted([SYSTEM_LIBC, SYSTEM_CURSES]),
            "brew_runtime_dependency_pins": {}}


def dotted(v):
    require(re.fullmatch(r"[0-9]+(?:\.[0-9]+){0,2}", v), "Malformed target minimum or SDK version")
    return (tuple(map(int, v.split("."))) + (0, 0))[:3]


def parse_commands(text):
    body = list(re.finditer(r"^Load command (\d+)\s*\n", text, re.M))
    require(body and [int(h[1]) for h in body] == list(range(len(body))), "Incomplete or mixed Mach-O load commands")
    for idx, block in enumerate(body):
        part = text[block.end():body[idx+1].start() if idx+1 < len(body) else len(text)]
        cmd = re.findall(r"^\s*cmd\s+(LC_[A-Z0-9_]+)\s*$", part, re.M)
        require(len(cmd) == 1, "Unrecognized load command body")
        yield cmd[0], part


def audit_loads(arch, loads, *, primary=False, smoke=False):
    require(arch.split() == ["arm64"], "Unexpected binary architecture")
    version_min, sdk, identity, links = [], [], [], []
    for command, body in parse_commands(loads):
        if command in {"LC_RPATH", "LC_DYLD_ENVIRONMENT"}:
            raise ValueError("Runpath or loader override outside baseline system-ncurses proof")
        if command == "LC_BUILD_VERSION":
            plat, = re.findall(r"^\s*platform\s+(\S+)\s*$", body, re.M)
            m, = re.findall(r"^\s*minos\s+(\S+)\s*$", body, re.M)
            tag, = re.findall(r"^\s*sdk\s+(\S+)\s*$", body, re.M)
            require(plat.upper() in {"MACOS", "1"}, "Target platform is not macOS")
            version_min.append(m)
            sdk.append(tag)
        elif command == "LC_VERSION_MIN_MACOSX":
            m, = re.findall(r"^\s*version\s+(\S+)\s*$", body, re.M)
            tag, = re.findall(r"^\s*sdk\s+(\S+)\s*$", body, re.M)
            version_min.append(m)
            sdk.append(tag)
        elif command.startswith("LC_VERSION_MIN_"):
            raise ValueError("Wrong legacy minimum-OS target platform")
        elif command in DYLIBS:
            path, = re.findall(r"^\s*name\s+(\S+)\s+\(offset [0-9]+\)\s*$", body, re.M)
            if command == "LC_ID_DYLIB":
                require(path in OWN, "Unexpected exact packaged libedit install ID")
                identity.append(path)
            else:
                require(command == "LC_LOAD_DYLIB", "Additional weak/re-export/upward dependency requires review")
                require(path in ({SYSTEM_CURSES, SYSTEM_LIBC} | OWN if smoke else {SYSTEM_CURSES, SYSTEM_LIBC}),
                        "Outgoing linkage is not an exact reviewed system ncurses/libSystem identity")
                links.append(path)
    require(len(version_min) == len(sdk) == 1 and (11, 0, 0) <= dotted(version_min[0]) <= (12, 0, 0),
            "Missing or too-new exact ARM64 macOS deployment minimum")
    require(dotted(sdk[0]) >= dotted(version_min[0]), "Incoherent SDK/minimum recorded by Mach-O")
    require(len(links) == len(set(links)) and SYSTEM_LIBC in links and len(identity) <= 1,
            "Missing libSystem dependency or ambiguous Mach-O links/self identity")
    if primary:
        require(len(identity) == 1 and SYSTEM_CURSES in links, "Primary libedit did not name Apple system ncurses directly")
    if smoke:
        require(not identity and len(OWN & set(links)) == 1,
                "Caller smoke did not name exactly the newly installed libedit, not Apple or another tap")
    return {"architecture": "arm64", "minimum_macos": version_min[0], "sdk_linker_record": sdk[0],
            "own_install_name": identity[0] if identity else None, "mandatory_install_names": sorted(links)}


def loaded(log):
    # Only assert exact system and keg provider names. DYLD log format and
    # Apple cache implementation are not themselves ABI evidence.
    recognized = set()
    for line in log.splitlines():
        for name in re.findall(r"(?<!\S)(/[^\s]+)", line):
            leaf = Path(name).name
            if re.match(r"^lib(?:edit|ncursesw?|cursesw?|tinfo|termcap)(?:[.\d]|$)", leaf):
                require(name == SYSTEM_CURSES or name in OWN,
                        "Unexpected edit or curses runtime provider, including brewed ncurses")
                recognized.add(name)
    require(SYSTEM_CURSES in recognized and len(OWN & recognized) >= 1,
            "Exact observed Apple curses and new libedit loader identities are both required")
    return sorted(recognized)


def host_curses_guard(prefix=Path("/opt/homebrew")):
    blocked = [prefix / n for n in ("Cellar/ncurses", "opt/ncurses", "include/curses.h", "include/ncurses.h",
              "include/termcap.h", "include/term.h", "include/ncurses", "include/ncursesw")]
    for pattern in ("lib/lib{ncurses,curses,tinfo,termcap}*", "lib/pkgconfig/{ncurses,curses,tinfo,termcap}*.pc",
                    "share/pkgconfig/{ncurses,curses,tinfo,termcap}*.pc"):
        before, extras = pattern.split("{", 1)
        choices, after = extras.split("}", 1)
        for term in choices.split(","):
            blocked.extend(prefix.glob(before + term + after))
    require(all(not (x.exists() or x.is_symlink()) for x in blocked),
            "Brewed or ambient curses keg/header/library/pkg-config path observed")


def scan(keg):
    require(keg.is_dir() and str(keg.resolve()) == KROOT, "Use the one exact installed standard libedit keg")
    host_curses_guard()
    primary = keg / "lib/libedit.0.dylib"
    require(primary.is_file() and primary.resolve().is_relative_to(keg), "Exact primary bottled libedit is missing")
    audit, absentees = {}, []
    for f in sorted(keg.rglob("*")):
        if f.is_symlink():
            require(f.resolve().is_relative_to(keg), "Keg symlink leaves its exact reviewed ownership scope")
            continue
        if not f.is_file():
            continue
        name = f.relative_to(keg).as_posix()
        with f.open("rb") as src:
            signature = src.read(8)
        if signature in {b"!<arch>\n", b"!<thin>\n"} or f.suffix == ".a":
            absentees.append(name)
            continue
        if signature[:4] not in MAGIC:
            continue
        arch = subprocess.check_output(["/usr/bin/lipo", "-archs", str(f)], text=True, stderr=subprocess.DEVNULL)
        load = subprocess.check_output(["/usr/bin/otool", "-l", str(f)], text=True, stderr=subprocess.DEVNULL)
        result = audit_loads(arch, load, primary=f == primary.resolve())
        audit[name] = {**result, "sha256": sha(f)}
    require(primary.resolve().relative_to(keg).as_posix() in audit, "Primary libedit missing from Mach-O audit")
    return {"status": "hosted-linkage-and-minimum-metadata-only", "binaries": audit,
            "static_archives_not_abi_verified": absentees, "abi_or_native_verified": False,
            "publication_admitted": False}


def source_notice(path):
    require(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 20_000_000 and
            sha(path) == SOURCE_SHA, "Wrong original reviewed source archive")
    with tarfile.open(path, "r:gz") as t:
        one = [m for m in t.getmembers() if m.name == COPYING]
        require(len(one) == 1 and one[0].isfile() and not one[0].issparse() and one[0].size == 1615,
                "Expected exact regular COPYING member")
        with t.extractfile(one[0]) as f:
            payload = f.read(1616)
    require(len(payload) == 1615 and hashlib.sha256(payload).hexdigest() == COPYING_SHA,
            "Exact original license bytes changed")
    return {"source_sha256": SOURCE_SHA, "license_member": COPYING, "license_sha256": COPYING_SHA}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    modes = ap.add_subparsers(dest="mode", required=True)
    descriptor = modes.add_parser("metadata")
    for k in ("metadata", "recipe", "review"):
        descriptor.add_argument("--" + k, type=Path, required=True)
    audit = modes.add_parser("keg")
    audit.add_argument("--keg", type=Path, required=True)
    modes.add_parser("host-curses-absence")
    runtime = modes.add_parser("loader")
    runtime.add_argument("--log", type=Path, required=True)
    src = modes.add_parser("source")
    src.add_argument("--archive", type=Path, required=True)
    a = ap.parse_args()
    try:
        if a.mode == "metadata":
            out = verify_requested_metadata(read(a.metadata), a.recipe, read(a.review))
        elif a.mode == "keg":
            out = scan(a.keg)
        elif a.mode == "host-curses-absence":
            host_curses_guard()
            out = {"status": "no-observed-brewed-curses-shadow-paths"}
        elif a.mode == "source":
            out = source_notice(a.archive)
        else:
            require(a.log.is_file() and not a.log.is_symlink() and 0 < a.log.stat().st_size < 2*1024**2,
                    "Expected bounded actual loader log")
            out = {"status": "hosted-loader-identities-observed-only", "providers": loaded(a.log.read_text())}
        print(json.dumps(out, sort_keys=True, indent=2))
    except (AttributeError, KeyError, OSError, TypeError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as e:
        ap.exit(1, f"libedit system ncurses audit refused: {e}\n")
