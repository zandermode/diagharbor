# DiagHarbor Format Specification

**Specification version: 1.0** (`diag_core::SPEC_VERSION`)

This document is the normative specification of the formats DiagHarbor reads
and writes. It is versioned independently from the implementation: the
DiagHarbor application follows Semantic Versioning (see `CHANGELOG.md`), while
the wire formats below carry their own version identifiers.

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**
and **MAY** are to be interpreted as described in RFC 2119.

## 1. Scope and version inventory

| Artifact | Version identifier | Current value | Machine-readable definition |
| --- | --- | --- | --- |
| DiagHarbor format specification (this document) | `spec_version` | `1.0` | `diag-harbor spec --json` |
| Unified Diagnostic IR | `schema_version` | `1.0.0` | `schemas/diagnostic-bundle.schema.json` |
| Diagnostic event | (part of IR) | `1.0.0` | `schemas/diagnostic-event.schema.json` |
| Diagnostic finding | (part of IR) | `1.0.0` | `schemas/diagnostic-finding.schema.json` |
| Evidence manifest | `schema_version` | `1.0.0` | `schemas/manifest.schema.json` |
| DiagHarbor Collection manifest | `schema_version` | `1.0` | `schemas/collection.schema.json` |
| Adapter API contract | `ADAPTER_API_VERSION` | `1` | `docs/ADAPTER_SDK.md` |
| WebAssembly plugin ABI | `abi` | `1` | `docs/ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1` |
| Report document | `report_format_version` | `1.0.0` | `diag-report` |

`diag-harbor spec --json` prints this inventory; `diag-harbor schema <name>`
prints any bundled JSON Schema (`bundle`, `event`, `finding`, `manifest`,
`collection` or `all`). All schemas are JSON Schema Draft 2020-12 and are also
published under `schemas/` in the repository.

## 2. Versioning and compatibility rules

1. **IR schema version** (`schema_version`, `MAJOR.MINOR.PATCH`):
   - The **major** version is a hard compatibility boundary. A consumer MUST
     reject a document whose major version differs from the one it supports
     (error code `E_SCHEMA`, CLI exit code 5).
   - A document with a **newer minor** version than the consumer supports MUST
     be rejected rather than parsed with unknown fields dropped.
   - An **older minor** or different **patch** version within the same major
     line is compatible (`SchemaCompatibility::OlderSupported` / `Compatible`).
2. **Collection schema version** (`MAJOR.MINOR`): an adapter MUST match the
   `collector.name` marker and MUST reject any `schema_version` it does not
   support explicitly (`E_UNSUPPORTED_FORMAT`), never parse it best-effort.
   Adding optional fields is a minor change; removing or re-typing fields is a
   major change.
3. **Plugin ABI**: the host advertises the integer ABI version; a plugin MUST
   return the same version from `diagharbor_abi_version` and from its `info`
   response. A mismatch is a load error.
4. **Adapter identity**: each adapter declares a stable lowercase `id`
   (`[a-z0-9_-]{1,32}`, not `generic`). Adapter implementation versions follow
   SemVer and are reported separately from upstream format versions.
5. **Report documents** embed `report_format_version`; consumers MUST treat a
   different major version as incompatible.
6. **Unknown JSON fields**: readers ignore unknown fields where the schema
   permits (`additionalProperties: true`) and reject them where the schema
   forbids them (`additionalProperties: false`). The bundled schemas are
   strict: producers MUST NOT emit undocumented fields.

## 3. Unified Diagnostic IR v1 (`schema_version` 1.0.0)

The IR is a single JSON object (`DiagnosticBundle`) with these REQUIRED
top-level members:

`schema_version`, `metadata`, `source`, `host`, `operating_system`,
`hardware`, `runtime`, `packages`, `services`, `containers`, `processes`,
`network`, `files`, `logs`, `events`, `findings`, `evidence`.

The exact member definitions are in `schemas/diagnostic-bundle.schema.json`.

### 3.1 Trust and provenance

- **`Fact<T>`** values are objects with `state` ∈ `observed` | `inferred` |
  `unknown`. `observed` and `inferred` carry a `value`; `unknown` MUST NOT carry
  a value. Adapters MUST use `observed` only when the evidence states the value
  and `inferred` for derived values; everything else is `unknown`.
- **`EvidenceRef`** (`source_path`, optional `line`, `column`, `byte_offset`,
  `note`) identifies where a structured fact came from. `source_path` is a
  normalised archive path.
- **Findings** MUST have `trust_state` `inferred` or `unknown`; a finding is
  never `observed` (it is a conclusion, not evidence). Schema
  `diagnostic-finding.schema.json` enforces this.
- **Authenticity**: `source.authenticity` is `not_verified`,
  `integrity_verified_only` or `signed_trusted`. Integrity (manifest match) does
  not prove authenticity; `signed_trusted` requires an Ed25519 signature that
  verifies against the supplied expected public key.

### 3.2 Identity fields

`metadata.bundle_id`, `metadata.adapter_id`, `metadata.adapter_name`,
`metadata.adapter_version`, `metadata.imported_at`, `metadata.parsed_at`,
`metadata.source_file_name`, `metadata.source_sha256`, `metadata.entry_count`,
`metadata.total_uncompressed_bytes`, `source.file_name`, `source_sha256`,
`source.archive_format`, `source.authenticity` are **host-controlled**: they
describe the archive as seen by the importer and are overwritten by the host
after parsing (in particular for WebAssembly plugins).

## 4. DiagHarbor Collection v1 (`schema_version` 1.0)

A **DiagHarbor Collection** is a directory or ZIP archive produced by
`diag-harbor collect` (crate `diag-collect`). It is a self-describing input
format: the manifest plus raw evidence files.

### 4.1 Layout

| Path | Required | Content |
| --- | --- | --- |
| `collection.json` | yes | Collection manifest (schema below) |
| `host/host.txt` | yes | hostname, collection time, timezone, uptime, boot time |
| `host/os-release.txt` | yes | `/etc/os-release` content or a synthesised equivalent |
| `host/uname.txt` | yes | `uname` output or a synthesised equivalent |
| `host/hardware.txt` | yes | CPU model, CPU count, memory |
| `processes/processes.txt` | SHOULD | process list snapshot |
| `network/interfaces.txt` | SHOULD | interfaces, addresses, DNS servers |
| `logs/<name>` | no | tail-capped log files (`<name>` sanitised to `[A-Za-z0-9._-]`) |

Evidence files are UTF-8 text. File names under `logs/` MUST match
`[A-Za-z0-9._-]+` and MUST NOT be `.` or `..`; duplicate names are
disambiguated with a numeric prefix (`2-<name>`).

### 4.2 Manifest (`collection.json`)

Normative schema: `schemas/collection.schema.json`. Required members:

| Member | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `"1.0"` | Collection schema version (constant) |
| `collector` | `{name, version}` | Producer identity; `name` MUST be `diagharbor-collect` for collections produced by this tool |
| `collected_at` | RFC 3339 date-time | Collection instant (UTC) |
| `redaction` | `{applied: bool, categories: [string]}` | **Producer claim**: whether the default redaction pass ran and which built-in categories were enabled |
| `host` | object | Optional facts: `hostname`, `os_name`, `os_version`, `os_id`, `kernel_version`, `architecture`, `pretty_name`, `timezone`, `uptime_seconds`, `boot_time` |
| `hardware` | object | Optional facts: `cpu_model`, `cpu_count`, `memory_bytes` |
| `processes` | array | `{pid, ppid?, name, user?, command?}` |
| `network` | `{interfaces: [{name, addresses, mac?, state?}], dns_servers: [string]}` | Network snapshot |
| `collectors` | array | `{id, status, notes}` with `status` ∈ `ok` \| `partial` \| `unavailable` |
| `files` | array | `{path, category, size, sha256}` for every evidence file; `path` is relative to the collection root and matches `^(host\|processes\|network\|logs)/...`; `sha256` is lowercase hex over the written (redacted) bytes |

### 4.3 Redaction claim

`redaction` is a **producer claim**, not a host verification. Consumers MUST
record it as a note and MUST NOT treat it as proof that no secret remains. The
`diagharbor-collect` adapter records the claim in the bundle notes and adds a
limitation stating that redaction is producer-reported.

### 4.4 Detection and import

An adapter detects a collection by locating `collection.json` at the archive
root or a single wrapper directory, verifying `collector.name =
diagharbor-collect`, and reading `schema_version`. The reference adapter
`diagharbor-collect` supports schema `1.0`; other versions MUST be rejected
with `E_UNSUPPORTED_FORMAT`. The adapter maps the manifest into the Unified IR
(host, OS, hardware, processes, network, runtime component `diagharbor-collect`)
and parses `logs/*` into events.

### 4.5 Collection limits and safety

- Collection is local and read-only: it reads well-known system files and runs
  a fixed set of read-only system commands bounded by a 5 s timeout (8 s for
  Windows PowerShell probes) and 512 KiB per command. Nothing is uploaded.
- Log files are tail-capped at `--max-log-bytes` (default 4 MiB).
- Output is refused if it already exists unless `--force` is given (exit 7).

## 5. Evidence manifest v1 (`schema_version` 1.0.0)

`schemas/manifest.schema.json`. A manifest lists the archive members with
SHA-256 digests, generator and parser versions, and an authenticity block.
Hashing proves consistency with the manifest; it does not prove who produced
the bundle. Detached Ed25519 signatures over the exact manifest bytes are
defined in `docs/SECURITY.md`; a signature is trusted only when the expected
public key is supplied or pinned and matches.

## 6. Report documents

Reports (HTML, Markdown, JSON) embed `report_format_version` (`1.0.0`). HTML
reports are standalone offline documents with an inline stylesheet, a strict
Content-Security-Policy (`default-src 'none'; style-src 'unsafe-inline'`) and
escaped bundle-derived content. JSON reports are schema-shaped by
`diag-report` and stable for machine consumption.

## 7. Adapter and plugin contracts

- **Native adapters** implement the `DiagnosticAdapter` trait (see
  `docs/ADAPTER_SDK.md`). The adapter API contract version is `1`.
- **WebAssembly plugins** implement plugin ABI v1 (see
  `docs/ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1`). The guest SDK is
  `crates/diag-plugin-sdk` (`diag-plugin-sdk` crate); the reference guest
  plugin is `crates/diag-plugin-example` (toy Acme WASM capsule format).
- A plugin's `parse` response MUST deserialize into `DiagnosticBundle` and MUST
  validate against the bundled IR schema after host sanitisation. Findings
  returned by a plugin are forced to `inferred`.

## 8. Conformance

A producer or consumer conforms to this specification if it:

1. Emits or accepts documents that validate against the bundled JSON Schemas
   for the declared versions;
2. Applies the version rejection rules in §2;
3. Preserves trust semantics (§3.1) and does not upgrade `inferred`/`unknown`
   values to `observed`;
4. Treats producer-reported redaction as a claim, not a guarantee (§4.3).

The reference implementation exposes the machine-readable inventory through
`diag-harbor spec --json` and the schemas through `diag-harbor schema all`.
