# Contributing to Nimvault

## Check a change

Use the [development guide](docs/orgmode/contributing/index.org) to
set up a checkout. Run the complete suite from the project root.

```sh
pixi run test
```

## Send a change

Start from `develop`. The [shared guide](https://github.com/stackhands/.github/blob/main/CONTRIBUTING.md)
describes the branch and commit conventions. Add a release note under
`docs/newsfragments` for each change a user can see.

For a security report, use the [private reporting address](SECURITY.md).

## Prepare a release

Each news fragment needs a unique identifier. The release hook keeps
the source files and records those identifiers in `CHANGELOG.rst`.
Write the short summary under `## [Unreleased]` in `CHANGELOG.md`.

On `main`, run `cog bump --auto --dry-run` to find the next version.
Preview the file changes with Python 3.11 or later. Substitute the
version from the dry run in this example.

```sh
uv run --offline --no-project python3 scripts/prepare_release.py 0.6.0 --check
```

Run `cog bump --auto` on the verified tree. The hook updates the package,
the citation and both changelogs. It checks all five version fields
before the release commit.
