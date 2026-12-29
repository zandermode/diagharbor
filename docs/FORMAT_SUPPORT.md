# Format Support

DiagHarbor distinguishes two layers of format support:

1. **Archive containers** handled by `diag-archive` — detected from content, never from the file extension.
2. **Diagnostic bundle sources** handled by adapters in `diag-adapters` — recognised from upstream structure and manifests, never from filenames alone.

Anything not recognised by a specific adapter falls back to the **Generic Archive** adapter, which never invents vendor fields.

## Archive containers

| Container | Detection | Reader | Notes |
| --- | --- | --- | --- |
| ZIP | Local file header / end-of-central-directory signature | Central directory parsed; entries read on demand | Deflate, stored, bzip2 and zstd methods supported by the `zip` crate. AES-encrypted entries (AE-1/AE-2) are decrypted in memory when a passphrase is supplied (see below); ZipCrypto-encrypted entries are rejected explicitly. |
| 7z | 7z signature `37 7A BC AF 27 1C` | `sevenz-rust2` reader; entries read on demand, single-threaded decoding | LZMA/LZMA2, PPMd, BZip2, Deflate, Zstd, Brotli and LZ4 decoding; AES-256 encrypted content and encrypted headers when a passphrase is supplied (see below). Anti-items are skipped; symlinks/directories are classified from attributes and never followed; decoder memory is bounded from `max_entry_size`. |
| TAR | USTAR/PAX/GNU headers | 512-byte header parsing; regular files, directories, symlinks, hardlinks, FIFOs and devices classified | Symlinks/hardlinks/devices/FIFOs are listed but never followed or read. |
| TAR.GZ | Gzip magic `1f 8b` wrapping a TAR stream | `flate2` counting decompressor + TAR parser | Uncompressed bytes and ratio are bounded while streaming. |
| TAR.XZ | XZ magic `fd 37 7a 58 5a 00` wrapping a TAR stream | `xz2` counting decompressor + TAR parser | Same limits as TAR.GZ. |
| Directory | Path is a directory | Walks files without following symlinks | `source_hash` is a deterministic hash over relative paths and file hashes. |

Detection order is content-based: magic bytes first (ZIP, 7z, TAR.GZ, TAR.XZ, TAR), then structural probes (TAR header checksum, ZIP EOCD). A `.zip` file containing a gzip stream is treated as gzip, and a `.txt` file containing a ZIP is treated as ZIP. A `.7z` file containing a ZIP is treated as ZIP.

### Nested archives

Entries whose names or content identify them as archives are flagged with `is_nested_archive` but are **not** extracted or recursed into during import. They can be inspected explicitly, entirely in memory (nothing is written to disk):

- **Core:** `diag_archive::open_nested_bytes(bytes, name, options, depth)` and `open_nested_entry(parent, entry_path, options)` open nested ZIP, 7z, TAR, TAR.GZ and TAR.XZ archives as `Box<dyn ArchiveReader>` with the same name validation, duplicate detection, entry/size/ratio limits, encrypted-entry handling and an explicit depth budget.
- **CLI:** `diag-harbor nested <bundle> [entry]` lists nested-archive candidates when no entry is given, or opens the chosen entry. `--file <path>` previews a file inside the nested archive with `--max-bytes` (default 65,536), `--max-depth` (default 2, clamped 1–4) and `--max-total-bytes` (default 256 MiB, clamped 1–2 GiB). The JSON output reports format, depth, entry count, limits and a note.
- **Desktop:** the Nested page lists candidates for the active bundle and opens one in memory with configurable depth/total budgets, entry listing and a bounded file preview (`list_nested_archives`, `inspect_nested_archive`).

Encrypted nested ZIP and 7z entries use the same passphrase as the top-level archive (`ArchiveOptions::with_passphrase`); a missing or wrong passphrase fails at open with `E_PARSE`. ZipCrypto-encrypted nested entries are rejected with `E_SECURITY`/`E_INVALID_ARCHIVE`, same as top-level archives.

### Encrypted archives

- **Supported ZIP:** entries encrypted with WinZip AES (AE-1/AE-2, AES-128/AES-256) via the `zip` crate's `aes-crypto` feature. The passphrase is validated when the archive is opened by decrypting the smallest encrypted regular file and checking its authentication tag; a wrong passphrase fails immediately with `E_PARSE`.
- **Supported 7z:** AES-256 encrypted 7z archives, including archives with encrypted headers. A missing or empty passphrase fails at open with `E_PARSE`; the passphrase is verified at open by reading the smallest encrypted regular file (wrong passphrase or corrupted encrypted header → `E_PARSE` with passphrase/decrypt wording).
- **Rejected:** ZipCrypto-encrypted ZIP entries are refused explicitly even when a passphrase is supplied. The `zip` crate documents its ZipCrypto decryption as not reviewed for correctness and assumed insecure, so DiagHarbor does not use it.
- **Not supported:** encrypted RAR, encrypted TAR variants and other container formats.
- **CLI:** global `--archive-passphrase-env <VAR>` reads the passphrase from the named environment variable (never from a command-line value); applies to top-level and nested ZIP/7z archives.
- **Desktop:** the Import page accepts an optional passphrase; it is held in backend memory for the current app session only (never written to disk or logs) and cleared when the bundle is deleted or replaced.
- `ArchiveOptions` redacts the passphrase from its `Debug` output.

### Hardening limits (defaults)

| Limit | Default | Violation |
| --- | --- | --- |
| Entries | 50,000 | `SecurityViolation::TooManyEntries` (`E_SECURITY`, exit 4) |
| Entry size | 128 MiB | `EntryTooLarge` |
| Total uncompressed | 1 GiB | `TotalTooLarge` |
| Compression ratio | 100:1 for entries above 1 MiB | `CompressionRatio` |
| Nested archive depth | 2 | `NestedDepth` |
| Range read length | 4 MiB | `E_LIMIT` |

Name validation rejects: `..` traversal segments, absolute paths (`/…`, `C:\…`, `\\server\share`), control characters and NUL bytes. Names that are valid on Linux but not portable to Windows are **percent-encoded** in the normalized key instead of failing the whole archive, because real support bundles legitimately contain them (sysfs PCI addresses such as `pci0000:00`, systemd cgroup names such as `dbus-:1.3`): `< > : " | ? *` become `%3C %3E %3A %22 %7C %3F %2A`, trailing dots/spaces become `%2E`/`%20`, and Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`, with or without extension) get their first character encoded (`CON` → `%43ON`). The encoding is idempotent and never leaves a colon (alternate data stream), backslash or reserved device name in a normalized path. A literal name that collides with an encoded form is rejected as a duplicate normalized path. Violations are `E_SECURITY` (exit code 4).

## Adapters

Registry order: `sosreport` → `supportconfig` → `replicated` → `devdiag` → `repropack` → `diagharbor-collect` → `generic`. The highest-confidence **supported** specific match wins. If a specific adapter recognises the structure but does not support the declared version, the import fails with `E_UNSUPPORTED_FORMAT` (exit code 5) instead of falling back to Generic.

| Adapter | ID | Status | Supported upstream versions | Detection evidence |
| --- | --- | --- | --- | --- |
| SOSReport | `sosreport` | stable | sos 4.x layout (`sos_commands/` plus `sos_logs/` or `sos_reports/`) | Directories `sos_commands/`, `sos_logs/`, `sos_reports/`, `version.txt`, `environment`, `etc/`, `proc/`, `var/log/`; top-level `sosreport-*` wrapper directory raises confidence |
| SUSE supportconfig | `supportconfig` | beta | supportutils 3.x (`<scriptversion>` in `summary.xml`) | Root (or `scc_*` wrapper) with `basic-environment.txt`, `summary.xml`, `supportconfig.txt` plus `rpm.txt` or `messages.txt`; other minimum files raise confidence |
| Replicated Troubleshoot | `replicated` | stable | support-bundle layout (`version.yaml` + collector directories) | `version.yaml` plus marker directories `cluster-resources/`, `cluster-info/`, `host-collectors/`, `metadata/`, `execution-data/` and files `analysis.json`, `metadata/user.json` |
| DevDiag Capsule | `devdiag` | beta | `capsule_schema_version` = `0.1` | Root `manifest.json` containing `capsule_schema_version`, `devdiag_version`, `files[]`, plus `report.json` / `findings.json` |
| ReproPack | `repropack` | beta | `repropack.json` `schema_version` = `1` | `repropack.json` with `schema_version`, `command.argv`, `result.exit_code` |
| DiagHarbor Collection | `diagharbor-collect` | stable | `collection.json` `schema_version` = `1.0` | Root (or single wrapper directory) `collection.json` with `collector.name` = `diagharbor-collect`, `schema_version`, `collected_at`, `files[]`; `host/host.txt` raises confidence |
| Generic Archive | `generic` | stable | any ZIP/TAR/TAR.GZ/TAR.XZ/7z/directory | Always matches at confidence 0.1 as fallback |

Adapter versions are reported separately from upstream format versions. `adapter_version` is the DiagHarbor crate version (`0.8.0`); `source.detected_version` is the upstream schema version when the adapter declares one.

### SOSReport (`sosreport/sos`)

Reference: [`sosreport/sos`](https://github.com/sosreport/sos), primarily `sos/report/__init__.py`.

**What is structured**

- OS facts from `etc/os-release`, kernel from `proc/sys/kernel/osrelease` / `uname`, hostname from `etc/hostname` / `uname`.
- Packages from `installed-debs` (`dpkg`) and `installed-rpms` (`rpm -qa`) command outputs under `sos_commands/`.
- Services from `systemctl list-units` style outputs under `sos_commands/systemctl/`.
- Logs from `var/log/` and `sos_logs/`.

**Deliberately not mapped**

- Fields inside `sos_reports/manifest.json` are not mapped into the IR, because that schema is not treated as a stable public contract.
- Unknown command outputs remain raw evidence in the Explorer.

**Known limitations** (also recorded in `metadata.limitations`)

- Only well-known files and command outputs are structured; everything else is raw evidence.
- Service state parsing depends on the columns present in the captured `systemctl` output.

### SUSE supportconfig (`openSUSE/supportutils`) — beta

Reference: [`openSUSE/supportutils`](https://github.com/openSUSE/supportutils) — `bin/supportconfig` and `bin/supportconfig.rc` (script version 3.2.14). Upstream archives unpack into `scc_<host>_<yymmdd>_<hhmm>/` and always contain minimum files `basic-environment.txt`, `basic-health-check.txt`, `hardware.txt`, `messages.txt`, `rpm.txt`, `summary.xml`, `supportconfig.txt` and `y2log.txt`.

**What is structured**

- `summary.xml` `<summary>` fields: `scriptversion`, `hostname`, `arch`, `kernel`, `sle_type`, `sle_version`, `sle_patchlevel` (OS name/version/pretty name, hostname, architecture, kernel).
- `basic-environment.txt`: the `uname -a` command section fills missing host/kernel/architecture facts.
- `rpm.txt`: the `NAME DISTRIBUTION VERSION` table emitted from `rpm -qa --queryformat "%-35{NAME} %-35{DISTRIBUTION} %{VERSION}-%{RELEASE}\n"` (distribution recorded in the package manager label).
- `systemd.txt`: the `systemctl --no-pager --all list-units` command section (services).
- `messages.txt` and other recognised log files are parsed into events.

**Version handling**

- Only supportutils 3.x is supported. Other declared `<scriptversion>` values, or a `summary.xml` without a `<scriptversion>` inside `<summary>`, are recognised as supportconfig but rejected with `E_UNSUPPORTED_FORMAT`.

**Deliberately not mapped**

- `summary.xml` `<customer>` (contact details), `<products>` and the supportconfig header/contact information are preserved as raw evidence only.
- All other feature files (`hardware.txt`, `basic-health-check.txt`, `y2log.txt`, `network-*.txt`, etc.) remain raw evidence.

**Known limitations**

- Synthetic fixtures only; the upstream format may evolve within 3.x.
- Producer-side scrubbing (`supportutils-scrub`) is not independently verified.

### Replicated Troubleshoot Support Bundle (`replicatedhq/troubleshoot`)

Reference: [`replicatedhq/troubleshoot`](https://github.com/replicatedhq/troubleshoot) — `pkg/constants/constants.go`, `pkg/supportbundle/supportbundle.go`, `pkg/collect/cluster_info.go`, `pkg/collect/cluster_resources.go`, `pkg/collect/support_bundle_metadata.go`.

**What is structured**

- Kubernetes version from `cluster-info/cluster_version.json` (upstream `ClusterVersion { info, string }`).
- Pods and their container statuses from `cluster-resources/pods/...` JSON.
- Runtime components from `version.yaml` where present.
- Logs from collected pod logs and host collectors.

**Deliberately not mapped**

- Upstream `analysis.json` outcomes are preserved as raw evidence but **not** copied into DiagHarbor findings, because their schema is analyzer-specific. DiagHarbor findings come only from its own deterministic rules.
- Other collected resources remain raw evidence.

### DevDiag Capsule (`meedoomastafa/devdiag`) — beta

Reference: [`meedoomastafa/devdiag`](https://github.com/meedoomastafa/devdiag) — `internal/capsule/builder.go`, `inspector.go`, `internal/schema/*.go`.

**What is structured**

- Root `manifest.json`: `capsule_schema_version`, `devdiag_version`, `run_id`, `created_at`, `redaction_status`, `files[]`, `notes[]`.
- `report.json` / `report.md` / `findings.json` are preserved as evidence; selected structured signals are mapped into findings as `Inferred` where the upstream fields are unambiguous.
- `logs/*` are parsed into events.

**Version handling**

- Only `capsule_schema_version = "0.1"` is supported. Any other version is recognised as DevDiag but rejected with `E_UNSUPPORTED_FORMAT` and a reason naming the unsupported version.

**Limitations**

- `redaction_status` is a producer claim and is not independently verified.
- No capsule script or reproduction command is ever executed.

### ReproPack (`snarang181/repropack`) — beta

Reference: [`snarang181/repropack`](https://github.com/snarang181/repropack) — `src/manifest.rs`, `src/bundle.rs`, `src/capture/env.rs`, `src/capture/tools.rs`.

**What is structured**

- `repropack.json`: `schema_version`, `created_at_utc`, `command { argv, cwd }`, `result { exit_code, wall_time_ms }`.
- Environment: `env/uname.txt`, `env/sw_vers.txt` (macOS), `env/tool_versions.txt` sections (`== tool args ==`) into runtime components.
- Logs: `logs/stdout.log`, `logs/stderr.log`.
- A non-zero recorded exit code produces an `Inferred` finding `REPRO-001` referencing the manifest.

**Version handling**

- Only `schema_version = 1` is supported; others are rejected with `E_UNSUPPORTED_FORMAT`.

**Limitations**

- `run.sh` and `repo/` contents (`patch.diff`, `status.txt`, remotes) are preserved as raw evidence and **never executed or applied**.
- Redaction in ReproPack bundles is performed by the producer and is not independently verified.

### DiagHarbor Collection (`diagharbor-collect`) — stable

Produced by `diag-harbor collect` (`diag-collect` crate). A collection is a directory or `.zip` archive with `collection.json` at the root (or under a single top-level directory) and raw evidence files beside it.

**Collection layout**

| Path | Content |
| --- | --- |
| `collection.json` | Manifest, schema `1.0`: `schema_version`, `collector { name: "diagharbor-collect", version }`, `collected_at` (RFC 3339 UTC), `redaction { applied, categories[] }`, `host`, `hardware`, `processes[]`, `network { interfaces[], dns_servers[] }`, `collectors[] { id, status: ok/partial/unavailable, notes[] }`, `files[] { path, category, size, sha256 }` |
| `host/host.txt` | Hostname, collection time, timezone offset, uptime seconds, boot time |
| `host/os-release.txt` | `/etc/os-release` on Linux, `sw_vers` output on macOS, synthesized key/value facts elsewhere |
| `host/uname.txt` | `uname -a` on Unix, `ver` output on Windows, synthesized facts elsewhere |
| `host/hardware.txt` | CPU model, CPU count, memory bytes |
| `processes/processes.txt` | `ps -eo pid=,ppid=,user=,args=` on Unix; `tasklist /FO CSV /NH` on Windows |
| `network/interfaces.txt` | `ip -o addr/link show` on Linux, `ifconfig` on macOS, `ipconfig /all` on Windows |
| `logs/<name>` | Tail of each `--log` file and well-known system logs (`--system-logs`), capped at `--max-log-bytes` (default 4 MiB) |

**What is structured**

- Manifest `host` → `host` and `operating_system` (`Fact::Observed` from the manifest); `hardware` → `hardware`; `processes` → `processes`; `network` → `network.interfaces` and `network.dns_servers`; `collector.version` → runtime component `diagharbor-collect` (`diagnostic_tool`); `collected_at` → `metadata.collected_at`.
- Logs under `logs/` are parsed into events and log sources by `common::collect_logs`.
- Non-`ok` collectors and the producer-reported redaction claim are recorded in `source.notes`.

**Version handling**

- Only `schema_version = 1.0` is supported; other versions are recognised and rejected with `E_UNSUPPORTED_FORMAT`.
- The manifest is validated against [`schemas/collection.schema.json`](../schemas/collection.schema.json) by `diag-schema` (`validate_collection_value`, `diag-harbor schema collection`).

**Limitations**

- Manifest facts are self-reported by the collector and imported as observed from the manifest; raw command output and system files are preserved as evidence.
- Redaction is applied by `diagharbor-collect` before packaging when enabled; the producer claim is not independently verified.

### Generic Archive (`generic`)

- Matches any valid archive or directory at low confidence.
- Detects a logical root (archive root, or a single top-level directory containing conventional `etc/`, `var/log/`, `logs/`, `proc/` or `host-collectors/` directories).
- Structures `etc/os-release`, `etc/hostname`, `proc/meminfo`, `proc/cpuinfo`, `uname` output and common logs; inventories everything else.
- Records limitations: no source-specific adapter matched; no events if no logs were recognised.
- Never guesses vendor fields: hardware, packages, services and containers stay empty/unknown unless standard system files provide them.

## Parsed document and log formats

Handled by `diag-parser` and shared by all adapters and the Explorer:

| Input | Handling |
| --- | --- |
| UTF-8, UTF-8 BOM, UTF-16 LE/BE (BOM) | Decoded to text; invalid sequences replaced with U+FFFD and flagged (`had_encoding_errors`) |
| Binary detection | NUL / control-byte heuristics; binary files are not searched or decoded as text |
| JSON | Parsed and pretty-printed; JSONL parsed line by line |
| YAML | Parsed with `serde_yaml`; pretty-printed as JSON |
| TOML | Parsed with `toml`; pretty-printed as JSON |
| `.env` | Parsed as key/value pairs **without** shell expansion or command substitution |
| Plain text / logs | Line parsing with ISO-8601 / RFC 3339 timestamps, offsets, syslog timestamps, severity and component extraction |

## Fixtures and provenance

All committed test fixtures are **synthetic** and generated in code (`crates/diag-tests/src/lib.rs` and test files). No real customer bundles, credentials or personal data are included. Adapter fixtures mirror the public upstream structures cited above; field names were taken from the upstream sources listed in each adapter's module documentation.

Real-bundle validation is also performed against **public upstream test samples** (not committed to the repository) via the ignored tests in `crates/diag-tests/tests/upstream_public_bundles.rs`:

| Public sample | Source | Result |
| --- | --- | --- |
| `sosreport-cleanertest-2021-08-03-qpkxdid.tar.xz` | `sosreport/sos` `tests/test_data/` | Imported by `sosreport` adapter (9,421 entries, 7,471 regular files). This real sample exposed `:` and literal `\` in sysfs/cgroup paths, which led to the portable percent-encoding described above. |
| `support-bundle.tar.gz`, `test/baselines/supportbundle/baseline.tar.gz` | `replicatedhq/troubleshoot` | Imported by `replicated` adapter (containers, pod logs and events structured; analysis.json kept raw). |
| `missing-version.tar.gz` | `replicatedhq/troubleshoot` `testdata/supportbundle/` | Deliberately falls back to `generic` because `version.yaml` is absent. |

SUSE supportconfig and the synthetic DevDiag/ReproPack adapters have not yet been validated against a real upstream bundle; they remain beta/synthetic-fixture based.
