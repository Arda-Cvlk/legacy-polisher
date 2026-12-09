# Security Policy

## Supported versions

Legacy Polisher is in early development (`0.1.x`). Security fixes go into the
latest release on `main`; older releases are not maintained separately.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability.

Report it privately through GitHub Security Advisories:

<https://github.com/Arda-Cvlk/legacy-polisher/security/advisories/new>

Include:

- the affected version (`legacy-polisher --version`),
- your operating system and how the binary was built,
- a minimal reproduction (input file plus the exact command),
- what you expected and what actually happened.

## What to expect

This is a volunteer project without a commercial SLA. Reports are acknowledged as
soon as possible, usually within seven days, and fixes are released when they are
ready. If a fix needs more time, the advisory stays private until a release is
available.

## Scope

In scope:

- crashes, panics, or hangs caused by input files,
- path traversal, symlink handling, or file discovery issues,
- unexpected network access, telemetry, or writes outside the requested output,
- incorrect severity or suppression results that could hide a real finding.

Out of scope:

- findings that the analyzer misses because of its documented syntax-level
  limits,
- false positives in the user's own code,
- vulnerabilities in the C or C++ code being scanned.

## Design commitments

- No telemetry, no analytics, and no network requests at runtime.
- Source code never leaves the machine.
- Paths are displayed relative to the scan root where possible.
- The tool does not modify scanned sources.

## Safe harbor

Good-faith research on this project is welcome. If you follow this policy, the
maintainer will not pursue legal action.
