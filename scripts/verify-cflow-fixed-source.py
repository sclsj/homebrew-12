#!/usr/bin/env python3
"""Read-only exact GNU Cflow source and legal-text preflight, no artifact admission."""
import argparse
import bz2
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import tarfile

CORE = "a3533922a798949706845bbaf0a03f642ef1f7da"
RECIPE = "Formula/c/cflow.rb"
RECIPE_BLOB = "2cccb32de36fbd85efd75a11abe0cff7fdaf3bc0"
RECIPE_SHA = "6e5cb2b64b6c95b082d253e5e4c753c68052243ed5bd456ae280ea2c8c484104"
URL = "https://ftpmirror.gnu.org/cflow/cflow-1.8.tar.bz2"
SOURCE_SHA = "8321627b55b6c7877f6a43fcc6f9f846a94b1476a081a035465f7a78d3499ab8"
SOURCE_SIZE = 938163
TAR_SIZE = 5734400
COUNT = 375
ROOT = "cflow-1.8"
LEGAL = {
    "COPYING": (35068, "fc82ca8b6fdb18d4e3e85cfd8ab58d1bcd3f1b29abe782895abd91d64763f8e7"),
    "AUTHORS": (33, "677b902ef2d05f202ad0773bbec62557593529f6ef7437bd70f0371cb55632d0"),
    "doc/cflow.texi": (59041, "a29d57660b9d46d5019cf31454f56432a33ab3422bd797f63eb7272f3e177a21"),
    "doc/fdl.texi": (20900, "38d6d53b52e130d7b994501922b42d43bf7d9ec69c08c1454ee532becad7456c"),
    "doc/cflow.info": (96575, "0a73aa67fb41255b70b1e122d13555f3600c253a446fe040f9bed73a3407080a"),
}


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def exact_source(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as handle:
        before = os.fstat(handle.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_size == SOURCE_SIZE, "source-shape")
        data = handle.read(SOURCE_SIZE + 1)
        after = os.fstat(handle.fileno())
        require((before.st_mtime_ns, before.st_ctime_ns, before.st_size) ==
                (after.st_mtime_ns, after.st_ctime_ns, after.st_size) and
                len(data) == SOURCE_SIZE and sha(data) == SOURCE_SHA, "source-identity")
    with bz2.BZ2File(io.BytesIO(data)) as zipped:
        raw = zipped.read(TAR_SIZE + 1)
    require(len(raw) == TAR_SIZE, "source-inflate-size")
    return raw


def verify_members(raw, legal=LEGAL, count=COUNT):
    seen = set()
    verified = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for item in archive:
            path = item.name.split("/")
            require(len(seen) < count and path[0] == ROOT and
                    all(part not in {"", ".", ".."} for part in path) and
                    not any(ch == "\\" or not 31 < ord(ch) < 127 for ch in item.name)
                    and item.name not in seen and not item.issparse()
                    and (item.isfile() or item.isdir()), "source-members")
            seen.add(item.name)
            name = "/".join(path[1:])
            if name in legal:
                size, digest = legal[name]
                require(item.isfile() and item.size == size, "source-notice-shape")
                with archive.extractfile(item) as handle:
                    body = handle.read(size + 1)
                require(len(body) == size and sha(body) == digest, "source-notice-digest")
                verified.add(name)
    require(len(seen) == count and verified == set(legal), "source-notice-closure")


def verify_recipe(core):
    def git(*args):
        return subprocess.check_output(["/usr/bin/git", "--no-replace-objects",
                                        "-c", "protocol.allow=never", "-C", str(core), *args],
                                       env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, stderr=subprocess.DEVNULL)
    entry = git("ls-tree", CORE, "--", RECIPE).decode().strip()
    require(entry == f"100644 blob {RECIPE_BLOB}\t{RECIPE}", "recipe-tree")
    recipe = git("cat-file", "blob", RECIPE_BLOB)
    require(sha(recipe) == RECIPE_SHA and f'  url "{URL}"\n'.encode() in recipe and
            f'  sha256 "{SOURCE_SHA}"\n'.encode() in recipe, "recipe-digest")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    args = parser.parse_args()
    try:
        verify_recipe(args.core)
        verify_members(exact_source(args.source))
    except (ValueError, EOFError, OSError, tarfile.TarError, subprocess.SubprocessError):
        parser.exit(1, "cflow-fixed-readiness source-evidence-refused\n")
    print(json.dumps({"state": "exact-public-source-and-notices-only", "source_sha256": SOURCE_SHA,
                      "recipe_sha256": RECIPE_SHA, "publication_admitted": False}, sort_keys=True))


if __name__ == "__main__":
    main()
