# Data Model — Unified Diagnostic IR

Every adapter converts its source bundle into one `diag_core::DiagnosticBundle`. The IR is versioned (`schema_version = "1.0.0"`) and validated against JSON Schema Draft 2020-12 before an import completes.

Schemas live in [`schemas/`](../schemas):

- `diagnostic-bundle.schema.json` — full bundle
- `diagnostic-event.schema.json` — timeline event
- `diagnostic-finding.schema.json` — rule finding
- `manifest.schema.json` — integrity manifest

## Epistemic primitives

### `Fact<T>`

Serialised as a tagged object:

```json
{ "state": "observed", "value": "Ubuntu 24.04" }
{ "state": "inferred", "value": "Ubuntu 24.04 LTS" }
{ "state": "unknown" }
```

| State | Meaning | Rule |
| --- | --- | --- |
| `observed` | Read directly from bundle content. | Must come with provenance (file/line/offset) in the enclosing record. |
| `inferred` | Derived deterministically by a parser or rule. | Never presented as a direct observation. |
| `unknown` | Not established by evidence. | Never filled in from filenames, guesses or defaults. |

`Fact::value()` returns `Option<&T>` — only `Observed` and `Inferred` have values.

### `TrustState`

`observed` | `inferred` | `unknown`. Used on metadata, events, findings and file records.

### `ParseStatus`

`parsed` | `partial` | `unparsed` | `failed` | `pending`. Bundle-level status becomes `partial` when any log source is `partial`, `failed` or `unparsed`.

### `AuthenticityStatus`

`not_verified` (default), `integrity_verified_only` (hashes checked, origin still not authenticated) and `signed_trusted` (a signature was verified against an explicitly trusted key). **Integrity verification alone never upgrades a bundle to a trusted/signed origin.** `signed_trusted` requires all three of: integrity verification passed, the detached Ed25519 signature is valid over the exact manifest bytes, and the caller supplied an expected public key that matches the key embedded in the signature. A valid signature without an expected key stays `not_verified` (self-asserted), as do `key_mismatch`, `invalid` and `malformed` signatures. Every manifest and verification report carries an explicit authenticity statement.

### `EvidenceRef`

```json
{
  "source_path": "var/log/app.log",
  "line": 42,
  "column": 1,
  "byte_offset": 1830,
  "note": "optional human note"
}
```

`source_path` is the normalised path inside the bundle. `line` and `column` are 1-based when present. `byte_offset` is the offset of the start of the referenced line in the decoded source where available.

## `DiagnosticBundle`

| Field | Type | Notes |
| --- | --- | --- |
| `schema_version` | string | IR schema version, currently `1.0.0` |
| `metadata` | `BundleMetadata` | identity, adapter, timestamps, parse status, warnings, limitations |
| `source` | `SourceInfo` | detected archive format, upstream version, root prefix, manifest path, authenticity, notes |
| `host` | `HostInfo` | hostname, boot time, timezone, uptime — each as `Fact` |
| `operating_system` | `OperatingSystem` | name, version, id, kernel version, architecture, pretty name |
| `hardware` | `HardwareInfo` | CPU model, CPU count, memory bytes, architecture |
| `runtime` | `RuntimeComponent[]` | language runtimes / toolchains with version `Fact` and evidence |
| `packages` | `PackageRecord[]` | name, version `Fact`, optional architecture, package manager, evidence |
| `services` | `ServiceRecord[]` | name, `ServiceState`, optional enabled flag and description, evidence |
| `containers` | `ContainerRecord[]` | name, image, state `Fact`, runtime, namespace, evidence |
| `processes` | `ProcessRecord[]` | pid, ppid, name, user, command, evidence |
| `network` | `NetworkInfo` | hostname `Fact`, interfaces, DNS servers, listening ports |
| `files` | `FileRecord[]` | path, sizes, category, parse status, trust state, SHA-256, modified time |
| `logs` | `LogSource[]` | path, category, encoding, encoding-error flag, line/event counts, parse status, evidence |
| `events` | `DiagnosticEvent[]` | parsed timeline events (dated and undated) |
| `findings` | `DiagnosticFinding[]` | deterministic rule findings (always `Inferred`) |
| `evidence` | `EvidenceRecord[]` | inventory of raw evidence entries (id, path, kind, size, adapter id, trust state, note) |

### `BundleMetadata`

`bundle_id`, `title`, optional `collected_at`, `imported_at`, `parsed_at`, `adapter_id`, `adapter_name`, `adapter_version`, `schema_version`, `format`, `parse_status`, `trust_state`, `source_file_name`, optional `source_sha256`, `entry_count`, `total_uncompressed_bytes`, `warnings[]`, `limitations[]`.

`limitations` is the machine-readable place where adapters and the generic fallback explain what was **not** interpreted.

### `SourceInfo`

`kind` (source format id), `archive_format` (`zip`, `tar`, `tar.gz`, `tar.xz`, `directory`), optional `detected_version`, `authenticity`, optional `root_prefix` (single top-level directory inside the archive), optional `manifest_path`, `notes[]`.

### `DiagnosticEvent`

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string | stable deterministic id derived from source, line and content |
| `timestamp_utc` | RFC 3339 UTC or absent | present only when the source line had an explicit UTC or numeric offset |
| `timestamp_raw` | string or absent | original timestamp text as it appeared |
| `timezone` | `utc` \| `offset` \| `unspecified` | how the timestamp was interpreted |
| `tz_offset_minutes` | integer or absent | offset in minutes when `timezone = offset` |
| `timestamp_precision` | string | e.g. seconds / millis / unknown |
| `kind` | enum | `error`, `warning`, `info`, `debug`, `system`, `network`, `security`, `process`, `service` |
| `severity` | enum | `critical`, `error`, `warning`, `info`, `debug`, `unknown` |
| `message` | string | event text |
| `component` | string or absent | logger / unit / process name when parsed |
| `fields` | map<string,string> | structured fields parsed from the line |
| `evidence` | `EvidenceRef` | always present |
| `trust_state` | `TrustState` | observed when parsed directly from a line |

**Timestamp rule.** A timestamp is converted to UTC only when the source explicitly states `Z` or a numeric offset. Naive local times, syslog lines without year/zone and `-00:00` (RFC 3339 “offset unknown”) produce `timestamp_utc = None`, `timezone = unspecified`, and are kept in a separate undated list. They are never assumed to be UTC.

### `DiagnosticFinding`

`id`, `rule_id`, `title`, `description`, `severity`, `category`, `trust_state` (always `inferred`), `evidence[]`, optional `recommendation`.

Findings are deterministic rule outputs. They describe signals, not proven root causes, and always reference the evidence that triggered them.

## Manifest and signature documents

- **Manifest** (`manifest.schema.json`) — bundle metadata, adapter/parser versions, per-file size and SHA-256, and an authenticity statement. Written as pretty JSON plus a trailing newline; those exact bytes are what a signature covers.
- **Detached signature** (`ManifestSignature`, JSON) — `schema_version` (`1.0.0`), `signature_type` (`diagharbor.manifest_signature`), `algorithm` (`ed25519`), `created_at`, `key_id` (first 8 bytes of SHA-256 of the public key, lowercase hex), `public_key` (hex), `manifest_sha256`, `signature` (hex) and `statement`.
- **Signing key file** (`SigningKeyFile`, JSON) — `schema_version`, `key_type` (`diagharbor.signing_key`), `algorithm` (`ed25519`), `created_at`, `key_id`, `public_key`, `private_key` (unencrypted hex seed; omitted when encrypted) and `warning`. Optional `encryption` (`KeyFileEncryption`: `algorithm` = `argon2id-aes256gcm`, `memory_kib`, `iterations`, `parallelism`, `salt`, `nonce`, `ciphertext`, hex) holds the AES-256-GCM-encrypted private seed with an Argon2id-derived key. Local key material, not a PKI; keep it private.
- **`VerificationReport.signature`** — optional `SignatureCheck { status, algorithm, key_id, public_key, trusted_key_match, manifest_sha256_matches, detail, statement }` where `status` is `valid`, `invalid`, `key_mismatch` or `malformed` and `trusted_key_match` is `true`/`false` when an expected key was supplied or absent otherwise; omitted when no signature was supplied.

## File categories and parse status

`FileCategory` covers `log`, `config`, `json`, `yaml`, `toml`, `env`, `text`, `binary`, and related categories assigned from content/path. `FileRecord.parse_status` and `trust_state` describe whether the file was interpreted or preserved as raw evidence.

## Schema versioning

`diag_schema::check_schema_version(version)` compares a bundle's `schema_version` with the supported `MAJOR.MINOR.PATCH`:

- Same major and minor ≤ supported minor → compatible.
- Same major, newer minor → compatible with warning (forward-compatible additive fields).
- Newer major or malformed version → error (`E_SCHEMA`).

Breaking changes increment the major version. Additive optional fields increment the minor version. Schemas use `additionalProperties` conservatively for the core structures and are shipped inside the binary via `include_str!` so validation works offline and cannot be tampered with by bundle content.

## Serialisation notes

- All JSON uses `snake_case` field names.
- Optional fields are omitted when absent (`skip_serializing_if = "Option::is_none"`), so consumers must tolerate missing keys.
- Timestamps in the IR are RFC 3339 UTC strings.
- The desktop frontend mirrors these DTOs in `apps/desktop/src/types.ts`.

## Invariants checked in tests

- Every event has an `evidence.source_path` that exists in the archive index.
- Every dated event has a UTC timestamp; every undated event has `timestamp_utc = None` and `timestamp_raw` preserved.
- Findings are always `inferred`.
- Unknown system fields stay `unknown` for the generic adapter.
- Identical bundles diff to zero changes.
- Reports redact secrets by default and escape HTML in all bundle-derived strings.
- Signed manifests become `signed_trusted` only with a valid signature over unchanged manifest bytes, passing integrity checks and a matching expected public key; tampering with either manifest or archive invalidates that status.
