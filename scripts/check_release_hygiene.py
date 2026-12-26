#!/usr/bin/env python3
"""Verify release version lockstep and docs workflow PR permission isolation."""
import pathlib
import re
import sys


VERSION_FIELDS = {
    "src/nimvault/version.nim": r'^\s*const\s+Version\*\s*=\s*"([^"]+)"',
    "nimvault.nimble": r'^\s*version\s*=\s*"([^"]+)"',
    "pixi.toml": r'^\s*version\s*=\s*"([^"]+)"',
    "towncrier.toml": r'^\s*version\s*=\s*"([^"]+)"',
    "CITATION.cff": r'^version:\s*"([^"]+)"',
}


def version_span(text: str, pattern: str, path: pathlib.Path) -> tuple[int, int]:
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != 1:
        raise ValueError(f"Expected one version field in {path}, found {len(matches)}")
    return matches[0].span(1)


def check_versions(root: pathlib.Path) -> list[str]:
    versions = {}
    for name, pattern in VERSION_FIELDS.items():
        path = root / name
        text = path.read_text(encoding="utf-8")
        start, end = version_span(text, pattern, path)
        versions[name] = text[start:end]
    unique = set(versions.values())
    if len(unique) != 1:
        summary = ", ".join(f"{k}={v}" for k, v in versions.items())
        return [f"Version drift across release metadata: {summary}"]
    print(f"OK: release versions aligned at {next(iter(unique))} ({', '.join(versions)}).")
    return []


def check_docs_workflow_permissions(root: pathlib.Path) -> list[str]:
    ci_docs = root / ".github/workflows/ci_docs.yml"
    text = ci_docs.read_text(encoding="utf-8")
    errors: list[str] = []

    if not re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", text):
        errors.append("ci_docs.yml must set top-level permissions to contents: read")

    build_match = re.search(r"(?ms)^\s{2}build_docs:\n(.*?)(?=^\s{2}\w+:|\Z)", text)
    if not build_match:
        errors.append("ci_docs.yml missing build_docs job")
    else:
        build_block = build_match.group(1)
        if re.search(r"contents:\s*write", build_block):
            errors.append("ci_docs.yml build_docs job must not grant contents: write")
        if re.search(r"id-token:\s*write", build_block):
            errors.append("ci_docs.yml build_docs job must not grant id-token: write")
        if not re.search(r"contents:\s*read", build_block):
            errors.append("ci_docs.yml build_docs job must explicitly declare contents: read")

    deploy_match = re.search(r"(?ms)^\s{2}deploy_docs:\n(.*?)(?=^\s{2}\w+:|\Z)", text)
    if not deploy_match:
        errors.append("ci_docs.yml missing deploy_docs job")
    else:
        deploy_block = deploy_match.group(1)
        if not re.search(r"needs:\s*build_docs", deploy_block):
            errors.append("ci_docs.yml deploy_docs must depend on build_docs")
        if not re.search(r"if:\s*github\.event_name\s*==\s*'push'", deploy_block):
            errors.append("ci_docs.yml deploy_docs must be push-only")
        if re.search(r"actions/checkout@", deploy_block):
            errors.append("ci_docs.yml deploy_docs must not checkout untrusted code")

    if not errors:
        print("OK: ci_docs.yml isolates PR validation (contents: read) from push-only deploy_docs.")
    return errors


def main() -> int:
    root = pathlib.Path(__file__).resolve().parent.parent
    errors = check_versions(root) + check_docs_workflow_permissions(root)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
