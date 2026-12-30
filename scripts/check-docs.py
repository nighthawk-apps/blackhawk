#!/usr/bin/env python3
"""Fail when the docs disagree with the code.

Checks every tracked Markdown file (except the changelog and vendored trees):

- links to other files in the repository point at something that exists;
- the versions, protocol number and pins in FACTS match the source they come from;
- the phrases in STALE, which describe things that are gone, do not come back,
  except in the changelog and in a "Version history" section.
"""

import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Files that describe the past on purpose.
HISTORY = ("CHANGELOG.md",)
# A section about the past in a file about the present.
HISTORY_SECTION = re.compile(r"^## Version history$.*?(?=^## |\Z)", re.M | re.S)
SKIP = ("third_party/", "vendor/", "changelog.d/", "node_modules/")


def read(path, pattern):
    match = re.search(pattern, (ROOT / path).read_text(), re.M)
    if not match:
        sys.exit(f"check-docs: no match for {pattern!r} in {path}")
    return match.group(1)


def submodule(path):
    out = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "-s", path], capture_output=True, text=True, check=True
    )
    return out.stdout.split()[1]


VERSION = read("crates/blackhawk/Cargo.toml", r'^version = "(.+)"')
PROTO = read("crates/blackhawk/src/lightwallet_client/types.rs", r'CLIENT_PROTO_VERSION: &str = "(.+)"')
PIN = submodule("third_party/darkfi")

# (what, the value from the code, a pattern whose first group must equal it)
FACTS = [
    ("version", VERSION, r"\bv(0\.4\.\d+)\b"),
    ("version", VERSION, r'blackhawk-unifomr = "(0\.\d+\.\d+)"'),
    ("proto version", PROTO, r"[Pp]roto(?:col)?(?: major| version)?(?: is)? `(\d+\.\d+\.\d+)`"),
    ("proto major", PROTO.split(".")[0], r"[Pp]roto(?:col)?(?: major)? `(\d+)(?:\.x)?`"),
    ("DarkFi pin", PIN[:9], r"`([0-9a-f]{9})`(?= \(`nighthawk24/darkfi`)"),
    ("DarkFi pin", PIN[:9], r"`nighthawk-testnet`,? (?:at )?`([0-9a-f]{9})`"),
]
STALE = [
    (r"(?i)unifomr[- ]v[1-35-9]", "the protocol is UnifOMR v4, `unifomr-v4`"),
    (r"(?i)strict[_ -](?:unif)?omr(?:[_ -]only)?", "the option is `unifomr_v4_enabled` or `--unifomr-v4`"),
    (r"GetClueKeyBucket|FetchPirMessages|RegisterDetectionKey|GetUnifOmrDigestFromPool|RegisterOmrClue",
     "this call is not in the proto any more"),
    (r"darkfi[-_]mobile[-_]ffi(?!-(?:android|ios)\.sh)", "the crate is `blackhawk`"),
    (r"sapling_ka_agree` to", "the DarkFi fork no longer changes `sapling_ka_agree`"),
]


def main():
    errors = []
    files = subprocess.run(
        ["git", "-C", ROOT, "ls-files", "--cached", "--others", "--exclude-standard", "*.md"],
        capture_output=True, text=True, check=True,
    ).stdout.split("\n")
    for name in filter(None, files):
        path = ROOT / name
        if name.startswith(SKIP) or not path.exists():
            continue
        text = path.read_text()
        for match in re.finditer(r"\]\(<?([^)\s>]+)>?\)", text):
            target = match.group(1).split("#")[0]
            if not target or re.match(r"[a-z]+:", target):
                continue
            if not (path.parent / target).exists():
                errors.append(f"{name}:{line(text, match)}: broken link {match.group(1)}")
        if name in HISTORY:
            continue
        # Keep the line breaks, so that the line numbers stay right.
        text = HISTORY_SECTION.sub(lambda m: "\n" * m.group(0).count("\n"), text)
        for what, value, pattern in FACTS:
            for match in re.finditer(pattern, text):
                if match.group(1) != value:
                    errors.append(f"{name}:{line(text, match)}: {what} {match.group(1)}, the code says {value}")
        for pattern, why in STALE:
            for match in re.finditer(pattern, text):
                errors.append(f"{name}:{line(text, match)}: '{match.group(0)}': {why}")
    if PIN not in (ROOT / "NOTICE").read_text():
        errors.append(f"NOTICE: does not name the DarkFi commit that is linked, {PIN}")
    members = re.findall(r'"crates/([^"]+)"', (ROOT / "Cargo.toml").read_text())
    for doc in ("README.md", "docs/security-threat-model.md"):
        doc_text = (ROOT / doc).read_text()
        for member in members:
            if member not in doc_text:
                errors.append(f"{doc}: does not mention workspace crate {member}")
    print("\n".join(errors) if errors else f"check-docs: ok ({VERSION}, proto {PROTO}, DarkFi {PIN[:9]})")
    return 1 if errors else 0


def line(text, match):
    return text.count("\n", 0, match.start()) + 1


if __name__ == "__main__":
    sys.exit(main())
