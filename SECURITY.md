# Security policy

## Supported versions

Security fixes are released on the newest `vX.Y.Z` tag of `main`.
Please upgrade to the newest release before you report a problem that `CHANGELOG.md` already lists as fixed.

## Reporting a vulnerability

Please do not open a public GitHub issue for a vulnerability that is not fixed.
Write to the maintainer, Rohit Goswami, at `rgoswami@ieee.org` and include:

- the affected version, tag or commit;
- the steps that reproduce the problem, or a minimal example;
- the effect you observed and, if you have one, a proposed fix.

A report is answered within two working days and gets a first assessment within five working days.

## Scope

In scope: content or file names that the vault shows without the key, and a crafted vault that writes outside the project when it is unsealed.

Out of scope: GnuPG itself, and a machine where somebody else can use the unlocked key.
