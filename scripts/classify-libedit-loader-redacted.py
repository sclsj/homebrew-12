#!/usr/bin/env python3
"""Classify a single hosted caller trace. Do not output paths or grant proof."""
import argparse
import os
import re
import stat
from pathlib import Path, PurePosixPath

LIMIT = 2 * 1024 * 1024
APPLE = "/usr/lib/libncurses.5.4.dylib"
OWN_PARENT = ("/opt/homebrew/Cellar/libedit/20260512-3.1/lib/", "/opt/homebrew/opt/libedit/lib/")
OWN = {p + "libedit.0.dylib" for p in OWN_PARENT}
BREW = ("/opt/homebrew/", "/usr/local/")
APPLE_DIR = ("/usr/lib/", "/System/Cryptexes/OS/usr/lib/", "/System/Library/")
UUID = r"(?:[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|no uuid)"
PUBLISHED_SHAPE = re.compile(r"^(?:dyld\[[0-9]{1,12}\]:[ \t]*)?<" + UUID + r"> (/[^\r\n]+)$")
# Legacy line format is only a diagnostic hypothesis, never an acceptance rule.
OTHER_SHAPE = re.compile(r"^dyld(?:\[[0-9]{1,12}\])?:[ \t]+loaded:[ \t]+(/[^\r\n]+)$")
EDIT = re.compile(r"^libedit(?:[.0-9]|$)")
CURSES = re.compile(r"^lib(?:ncursesw?|cursesw?|tinfo|termcap)(?:[.0-9]|$)")
CLUE = re.compile(r"\blib(?:edit|ncursesw?|cursesw?|tinfo|termcap)(?=[.0-9]|\b)")
ENUM = {
    "trace": {"unreadable", "too-large", "empty", "unrecognized", "recognized", "mixed-format"},
    "apple": {"missing", "exact", "alternate-spelling", "other-provider", "mixed", "unassessed"},
    "keg": {"missing", "exact", "alternate-spelling", "other-provider", "mixed", "unassessed"},
    "brewed": {"not-seen", "seen", "unassessed"},
}


def unavailable(reason):
    return {"trace": reason, "apple": "unassessed", "keg": "unassessed", "brewed": "unassessed"}


def state(observed):
    return "missing" if not observed else next(iter(observed)) if len(observed) == 1 else "mixed"


def classify(blob):
    if len(blob) >= LIMIT:
        return unavailable("too-large")
    if not blob.strip():
        return unavailable("empty")
    try:
        text = blob.decode("utf-8", "strict")
    except UnicodeError:
        return unavailable("unreadable")
    if "\x00" in text:
        return unavailable("unreadable")
    seen_line, unusual_provider_line, brewed = False, False, False
    apple, keg = set(), set()
    for line in text.splitlines():
        # UTF-8 is allowed but no controls or quote/punctuation stripping.
        matched = PUBLISHED_SHAPE.fullmatch(line) or OTHER_SHAPE.fullmatch(line)
        if not matched:
            unusual_provider_line |= bool(CLUE.search(line))
            continue
        path, = matched.groups()
        seen_line = True
        leaf = PurePosixPath(path).name
        if CURSES.match(leaf):
            if path.startswith(BREW):
                brewed = True
                apple.add("other-provider")
            elif path == APPLE:
                apple.add("exact")
            elif path.startswith(APPLE_DIR):
                apple.add("alternate-spelling")
            else:
                apple.add("other-provider")
        elif EDIT.match(leaf):
            if path in OWN:
                keg.add("exact")
            elif path.startswith(OWN_PARENT):
                keg.add("alternate-spelling")
            else:
                keg.add("other-provider")
        elif CLUE.search(line):
            unusual_provider_line = True
    if not seen_line:
        return unavailable("unrecognized")
    return {"trace": "mixed-format" if unusual_provider_line else "recognized",
            "apple": state(apple), "keg": state(keg),
            "brewed": "seen" if brewed else "unassessed" if unusual_provider_line else "not-seen"}


def classify_file(file):
    try:
        with os.fdopen(os.open(file, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as f:
            metadata = os.fstat(f.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                return unavailable("unreadable")
            if metadata.st_size >= LIMIT:
                return unavailable("too-large")
            return classify(f.read(LIMIT))
    except (OSError, ValueError):
        return unavailable("unreadable")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--trace", type=Path, required=True)
    vals = classify_file(p.parse_args().trace)
    assert set(vals) == set(ENUM) and all(vals[k] in ENUM[k] for k in ENUM)
    for key in ENUM:
        print(f"{key}={vals[key]}")


if __name__ == "__main__":
    main()
