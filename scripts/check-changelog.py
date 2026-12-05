#!/usr/bin/env python3
"""Validate changelog fragments under changelog.d/."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

CATEGORIES = (
    "security",
    "added",
    "changed",
    "deprecated",
    "removed",
    "fixed",
    "dependencies",
)

FRAGMENT_RE = re.compile(
    r"^(?P<slug>[a-z0-9][a-z0-9-]*)\.(?P<category>"
    + "|".join(CATEGORIES)
    + r")\.md$"
)


def validate_fragment(path: Path) -> tuple[str, list[str]] | None:
    """Validate one fragment file and return (category, errors)."""
    match = FRAGMENT_RE.match(path.name)
    if not match:
        return None

    errors: list[str] = []
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        errors.append(f"{path}: fragment file must not be empty")
        return match.group("category"), errors

    has_bullet = False
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            errors.append(
                f"{path}:{lineno}: fragments must not contain headings ({stripped})"
            )
        if line.startswith("- "):
            has_bullet = True

    if not has_bullet:
        errors.append(
            f"{path}: fragment must contain at least one bullet starting with '- '"
        )

    return match.group("category"), errors


def changed_files(base_ref: str) -> list[str]:
    """Return paths changed relative to base_ref."""
    out = subprocess.check_output(
        ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
        text=True,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pr-base",
        help="Optional git base ref for PR diff checks (checks direct CHANGELOG.md edits).",
    )
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    changelog_dir = repo_root / "changelog.d"
    if not changelog_dir.is_dir():
        print(f"error: missing directory {changelog_dir}", file=sys.stderr)
        return 1

    all_errors: list[str] = []
    fragments: list[Path] = []

    for entry in sorted(changelog_dir.iterdir()):
        if entry.name == "README.md" or entry.name.startswith("."):
            continue
        if not entry.is_file() or entry.suffix != ".md":
            all_errors.append(
                f"{entry}: unexpected file in changelog.d/; expected <slug>.<category>.md"
            )
            continue
        validated = validate_fragment(entry)
        if validated is None:
            cats = ", ".join(CATEGORIES)
            all_errors.append(
                f"{entry}: invalid fragment filename; expected <slug>.<category>.md "
                f"(categories: {cats})"
            )
            continue
        _, errs = validated
        all_errors.extend(errs)
        fragments.append(entry)

    if args.pr_base and os.environ.get("SKIP_CHANGELOG_CHECK") != "1":
        diff_paths = changed_files(args.pr_base)
        if "CHANGELOG.md" in diff_paths and not os.environ.get("RELEASE_PR"):
            all_errors.append(
                "CHANGELOG.md edited directly in PR; add a fragment in changelog.d/ "
                "instead (set SKIP_CHANGELOG_CHECK=1 or RELEASE_PR=1 for releases)."
            )
        needs_fragment = any(
            p.endswith((".rs", ".proto"))
            or p in ("Cargo.toml", "Cargo.lock", "build.rs")
            for p in diff_paths
        )
        added_fragments = [
            p
            for p in diff_paths
            if p.startswith("changelog.d/") and p != "changelog.d/README.md"
        ]
        if needs_fragment and not added_fragments and not os.environ.get("RELEASE_PR"):
            all_errors.append(
                "PR modifies Rust/proto/Cargo files without adding a changelog.d/ "
                "fragment (set SKIP_CHANGELOG_CHECK=1 if intentionally exempt)."
            )

    if all_errors:
        for err in all_errors:
            print(f"error: {err}", file=sys.stderr)
        return 1

    print(
        f"changelog check ok ({len(fragments)} fragment(s) validated in changelog.d/)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
