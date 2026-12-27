# Security policy

## Reporting a vulnerability

Send a private report to Rohit Goswami at `rgoswami@ieee.org`. Keep
unresolved vulnerabilities off public issue trackers.

Identify the affected tag or commit. Include a small reproduction with
test data. Describe what the reproduction lets someone read or change.
Keep your keys and private files out of the report.

The maintainer acknowledges the report within two working days and
provides an initial assessment within five.

## Supported versions

The newest release on `main` receives security fixes. Check the
[changelog](CHANGELOG.md) for a fix before sending your report.

## Scope

Report any disclosure of file names or contents without a key. Report
any vault that can direct a write outside the project during recovery.

The vault's use of encryption tools also falls within scope. This policy
excludes defects in GnuPG itself and access to a key on an unlocked
machine.
