"""Bound a Mach-O image's path references to a known package closure."""
import posixpath
import re

SYSTEM = ("/usr/lib", "/System/Library")


def under(path, root):
    return path == root or path.startswith(root + "/")


def rpaths(load_commands):
    paths = []
    blocks = re.split(r"^Load command \d+\s*$", load_commands, flags=re.M)
    for block in blocks:
        if not re.search(r"^\s*cmd LC_RPATH\s*$", block, re.M):
            continue
        found = re.findall(r"^\s*path (.+) \(offset \d+\)\s*$", block, re.M)
        if len(found) != 1:
            raise ValueError("Unparseable LC_RPATH")
        paths.extend(found)
    return paths


def classify(path, image, keg, allowed, *, runpath=False):
    """Return a classification or None if the gate cannot allow this reference."""
    absolute_roots = [*SYSTEM, keg]
    for name in allowed:
        absolute_roots.extend((f"/opt/homebrew/opt/{name}", f"/opt/homebrew/Cellar/{name}"))
    if path.startswith("/"):
        normalized = posixpath.normpath(path)
        if any(under(normalized, root) for root in absolute_roots):
            return "absolute"
        return None
    if path.startswith("@loader_path/"):
        suffix = path[len("@loader_path/"):]
        if not suffix or suffix.startswith("/"):
            return None
        normalized = posixpath.normpath(posixpath.join(posixpath.dirname(image), suffix))
        if any(under(normalized, root) for root in absolute_roots):
            return "loader-relative"
        return None
    if path.startswith("@executable_path/"):
        suffix = path[len("@executable_path/"):]
        if not suffix or suffix.startswith("/"):
            return None
        # A library can be loaded by a different executable. A static audit
        # cannot prove this path without knowing the full runtime load chain.
        return "executable-relative; needs runtime check"
    if not runpath and path.startswith("@rpath/"):
        suffix = path[len("@rpath/"):]
        if suffix and not suffix.startswith("/") and ".." not in suffix.split("/"):
            return "rpath-relative; needs runtime check"
    return None
