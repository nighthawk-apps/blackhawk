#!/usr/bin/env python3
"""Combine changelog.d/ fragments into CHANGELOG.md for a release."""

from __future__ import annotations

import argparse
import datetime as dt
import re
import sys
from collections import defaultdict
from pathlib import Path

CATEGORIES = (
    ("security", "Security"),
    ("added", "Added"),
    ("changed", "Changed"),
    ("deprecated", "Deprecated"),
    ("removed", "Removed"),
    ("fixed", "Fixed"),
    ("dependencies", "Dependencies"),
)

FRAGMENT_RE = re.compile(
    r"^(?P<slug>[a-z0-9][a-z0-9-]*)\.(?P<category>"
    + "|".join(key for key, _ in CATEGORIES)
    + r")\.md$"
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "version",
        help="Release version without leading 'v' (for example 0.3.19).",
    )
    parser.add_argument(
        "--date",
        default=dt.date.today().isoformat(),
        help="Release date YYYY-MM-DD (default: today).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print combined section without writing CHANGELOG.md or deleting fragments.",
    )
    parser.add_argument(
        "--keep-fragments",
        action="store_true",
        help="Do not delete consumed fragment files after updating CHANGELOG.md.",
    )
    return parser.parse_args()


def normalize_fragment_text(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    lines = text.splitlines()
    if not lines[0].startswith("- "):
        lines[0] = f"- {lines[0].lstrip()}"
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    version = args.version.lstrip("v")
    repo_root = Path(__file__).resolve().parent.parent
    changelog_path = repo_root / "CHANGELOG.md"
    changelog_dir = repo_root / "changelog.d"

    if not changelog_path.is_file():
        print(f"error: missing {changelog_path}", file=sys.stderr)
        return 1
    if not changelog_dir.is_dir():
        print(f"error: missing {changelog_dir}", file=sys.stderr)
        return 1

    existing = changelog_path.read_text(encoding="utf-8")
    if re.search(
        rf"^##\s+\[?{re.escape(version)}\]?(?:\s|$|\()",
        existing,
        flags=re.MULTILINE,
    ):
        print(
            f"error: version {version} already exists in {changelog_path}",
            file=sys.stderr,
        )
        return 1

    by_category: dict[str, list[str]] = defaultdict(list)
    consumed: list[Path] = []
    for entry in sorted(changelog_dir.iterdir()):
        if entry.name == "README.md" or entry.name.startswith("."):
            continue
        match = FRAGMENT_RE.match(entry.name)
        if not match:
            print(
                f"error: invalid changelog fragment {entry}",
                file=sys.stderr,
            )
            return 1
        body = normalize_fragment_text(entry.read_text(encoding="utf-8"))
        if not body:
            print(f"error: empty fragment {entry}", file=sys.stderr)
            return 1
        by_category[match.group("category")].append(body)
        consumed.append(entry)

    if not consumed:
        print(f"error: no fragments found in {changelog_dir}", file=sys.stderr)
        return 1

    bracketed = "## [" in existing
    heading = (
        f"## [{version}] - {args.date}"
        if bracketed
        else f"## {version} ({args.date})"
    )
    parts = [heading, ""]
    for key, title in CATEGORIES:
        items = by_category.get(key)
        if not items:
            continue
        parts.append(f"### {title}")
        parts.append("")
        parts.extend(items)
        parts.append("")
    section = "\n".join(parts).rstrip() + "\n\n"

    if args.dry_run:
        print(section, end="")
        return 0

    first_section = re.search(r"^##\s+", existing, flags=re.MULTILINE)
    if first_section:
        idx = first_section.start()
        updated = existing[:idx] + section + existing[idx:]
    else:
        updated = existing.rstrip() + "\n\n" + section

    changelog_path.write_text(updated, encoding="utf-8")
    if not args.keep_fragments:
        for path in consumed:
            path.unlink()

    print(
        f"combined {len(consumed)} fragment(s) into {changelog_path} under {heading}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
