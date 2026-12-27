#!/usr/bin/env python3
"""Prepare the release files from the committed news fragments, offline."""
import argparse
import datetime
import re
import subprocess
import tomllib
from pathlib import Path

from check_release_hygiene import VERSION_FIELDS, check_versions, version_span


ROOT = Path(__file__).resolve().parent.parent
MARKER = ".. towncrier release notes start\n"
RELEASES = "https://github.com/HaoZeke/nimvault/releases/tag"


def read(path: Path) -> str:
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file at {path}")
    return path.read_text(encoding="utf-8")


def notes(root: Path, history: str) -> str:
    """Keep fragment sources and use the published identifiers as receipts."""
    config = tomllib.loads(read(root / "towncrier.toml"))["tool"]["towncrier"]
    sections = {item["directory"]: item["name"] for item in config["type"]}
    groups = {name: [] for name in sections}
    files = subprocess.check_output(
        ["git", "ls-files", "-z", "--", config["directory"]], cwd=root
    ).decode().split("\0")
    published = set(re.findall(r" \(([\w.-]+)\)$", history, re.MULTILINE))
    for name in files:
        if not name or Path(name).name == ".gitkeep":
            continue
        path = root / name
        key, kind = path.stem, path.suffix[1:]
        if not re.fullmatch(r"[\w.-]+", key) or kind not in groups:
            raise ValueError(f"Unknown news fragment {name}")
        if key in published:
            continue
        body = read(path).strip()
        if not body:
            raise ValueError(f"Empty news fragment {name}")
        body = "\n  ".join(body.splitlines()).replace("\n  \n", "\n\n")
        groups[kind].append(f"- {body} ({key})")
    blocks = []
    for kind, title in sections.items():
        if groups[kind]:
            blocks.append(title + "\n" + "-" * len(title) + "\n\n" + "\n".join(groups[kind]))
    if not blocks:
        raise ValueError("No new release notes")
    return "\n\n".join(blocks)


def prepare(root: Path, version: str, day: str) -> dict[Path, str]:
    """Validate every input before changing the first file."""
    errors = check_versions(root)
    if errors:
        raise ValueError("\n".join(errors))
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise ValueError(f"Expected a three-part release version, got {version}")
    changes = {}
    for name, pattern in VERSION_FIELDS.items():
        path = root / name
        text = read(path)
        start, end = version_span(text, pattern, path)
        old = text[start:end]
        if tuple(map(int, version.split("."))) <= tuple(map(int, old.split("."))):
            raise ValueError(f"Expected a release newer than {old}, got {version}")
        changes[path] = text[:start] + version + text[end:]

    citation = root / "CITATION.cff"
    changes[citation], count = re.subn(
        r'^date-released: "\d{4}-\d{2}-\d{2}"$', f'date-released: "{day}"',
        changes[citation], flags=re.MULTILINE,
    )
    if count != 1:
        raise ValueError("Expected one release date in CITATION.cff")

    summary = root / "CHANGELOG.md"
    text = read(summary)
    if text.splitlines().count("## [Unreleased]") != 1:
        raise ValueError("Write the release summary under ## [Unreleased]")
    link = f"## [{version}]({RELEASES}/v{version}) - {day}"
    changes[summary] = re.sub(r"(?m)^## \[Unreleased\]$", link, text, count=1)

    history = root / "CHANGELOG.rst"
    text = read(history)
    if text.count(MARKER) != 1:
        raise ValueError("Expected a single release notes marker in CHANGELOG.rst")
    title = f"nimvault {version} ({day})"
    entry = f"{title}\n{'=' * len(title)}\n\n{notes(root, text)}\n"
    changes[history] = text.replace(MARKER, MARKER + "\n" + entry, 1)
    return changes


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    day = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    changes = prepare(ROOT, args.version.removeprefix("v"), day)
    for path, text in changes.items():
        print(path.relative_to(ROOT))
        if not args.check:
            path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
