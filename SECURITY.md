# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security vulnerabilities.

Report privately through GitHub's [Security Advisories](https://docs.github.com/en/code-security/security-advisories/coordinated-security-disclosure) for the repository (or contact the maintainers listed in `Cargo.toml` once the project is published). Include:

- A description of the issue and the affected component (crate, CLI command, desktop command or page)
- Reproduction steps or a minimal synthetic bundle (never attach real customer data or credentials)
- The impact you believe it has

We aim to acknowledge reports within 72 hours and to provide a remediation plan or explanation within 14 days. Please allow a coordinated disclosure window before publishing details.

## Scope

In scope:

- `diag-archive` — archive parsing, path validation, limits, decompression, cancellation
- `diag-adapters` — detection and parsing, including any path where bundle content could influence host behaviour
- `diag-parser`, `diag-search`, `diag-timeline`, `diag-diff`, `diag-evidence`, `diag-redact`, `diag-report`, `diag-store`
- `diag-cli` — argument handling, output, overwrite protection, exit codes
- `apps/desktop` — Tauri commands, CSP, capabilities, frontend rendering of untrusted content

Out of scope:

- Weaknesses in third-party crates that do not affect DiagHarbor's threat model (please report those upstream)
- Redaction misses on secret formats that are not in the built-in rule set — redaction is documented as best-effort; report novel high-impact secret formats as hardening suggestions
- Attacks that require the analyst to run a modified binary or register a malicious in-process adapter

## Security model summary

- Archives are never extracted; entry names are validated; symlinks/special files are never followed; entry count, sizes, compression ratio and nesting depth are bounded.
- Bundle content is never executed; HTML/JS is never rendered as active content; reports are escaped and use a restrictive CSP.
- No network calls, no telemetry, no automatic uploads.
- Originals and manifests are never overwritten; report output refuses to overwrite protected inputs.
- Integrity verification is not authenticity. Findings are inferred signals, not proven root causes.

Full details and test references: [docs/SECURITY.md](docs/SECURITY.md).

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | Yes (current development line) |
