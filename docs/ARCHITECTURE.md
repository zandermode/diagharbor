# Architecture

DiagHarbor is split into a pure Rust workspace of small crates with explicit responsibilities, plus a thin Tauri 2 desktop shell. The CLI and the desktop app are both clients of the same core crates; neither contains analysis logic of its own.

## Design principles

1. **No logic in entry points.** `diag-cli/src/main.rs` only parses arguments, calls library functions, formats output and maps errors to exit codes. The Tauri crate (`apps/desktop/src-tauri/src/lib.rs`) only exposes commands, manages local state and serialises DTOs.
2. **Adapters are independent.** Each adapter owns its detection and parsing. The registry tries them in order and picks the best supported match. Adapters do not call each other.
3. **One IR.** Every adapter produces `diag_core::DiagnosticBundle`. Search, timeline, diff, evidence, redaction, reporting, storage, CLI and desktop all consume that same structure.
4. **Untrusted input everywhere.** Archive names, file contents, timestamps, JSON/YAML/TOML documents and log lines are all treated as hostile data until validated or escaped.
5. **Epistemic labelling.** Values are wrapped in `Fact<T>` (`Observed` / `Inferred` / `Unknown`). Nothing silently upgrades an unknown field to a known value.
6. **Fail closed.** Limit violations, security violations, schema mismatches and unsupported versions are errors with stable codes — never silently ignored.

## Layers

```
┌───────────────────────────────────────────────────────────────────────┐
│ Clients:  diag-cli (clap)        apps/desktop (Tauri 2 + React 19)    │
└───────────────┬───────────────────────────────────┬───────────────────┘
                │                                   │
┌───────────────▼───────────────────────────────────▼───────────────────┐
│ Workbench crates                                                      │
│  diag-search   diag-timeline   diag-diff   diag-evidence              │
│  diag-redact   diag-report     diag-store  diag-schema                │
│  diag-merge    diag-notebook   diag-collect   diag-schema   diag-issue│
│  diag-center: CenterServer, CenterClient, UsersFile, Role (HTTP v1)   │
└───────────────┬───────────────────────────────────────────────────────┘
                │
┌───────────────▼───────────────────────────────────────────────────────┐
│ diag-adapters: AdapterRegistry, DiagnosticAdapter, import_bundle      │
│   sosreport · supportconfig · replicated · devdiag · repropack ·      │
│   diagharbor-collect · generic                                        │
│ diag-adapter-wasm: WasmPlugin, WasmAdapter (wasmi sandbox, ABI v1)    │
└───────────────┬─────────────────────────────┬─────────────────────────┘
                │                             │
┌───────────────▼──────────┐    ┌─────────────▼─────────────────────────┐
│ diag-parser              │    │ diag-archive                          │
│  decode_text, timestamps │    │  detect_format, ArchiveReader         │
│  JSON/YAML/TOML/ENV,     │    │  ZIP/7z/TAR/TAR.GZ/TAR.XZ/directory   │
│  log line parsing        │    │  limits, name validation, cancel      │
└───────────────┬──────────┘    └─────────────┬─────────────────────────┘
                │                             │
┌───────────────▼─────────────────────────────▼─────────────────────────┐
│ diag-core: DiagnosticBundle IR, Fact<T>, EvidenceRef, DiagError,      │
│            deterministic analysis rules (findings)                    │
└───────────────────────────────────────────────────────────────────────┘
```

## Crate responsibilities

| Crate | Responsibility | Key public items |
| --- | --- | --- |
| `diag-core` | IR data model, error taxonomy, exit codes, rule analysis | `DiagnosticBundle`, `DiagnosticEvent`, `DiagnosticFinding`, `Fact<T>`, `TrustState`, `EvidenceRef`, `DiagError`, `SCHEMA_VERSION` |
| `diag-archive` | Content-based archive detection and hardened read-only access; AES-encrypted ZIP and AES-256 encrypted 7z decryption; portable percent-encoding of non-Windows names; in-memory nested archive readers | `open`, `open_with_options`, `open_nested_bytes`, `open_nested_entry`, `detect_format`, `ArchiveReader`, `ArchiveOptions`, `ArchiveLimits`, `EntryKind`, `SecurityViolation` |
| `diag-schema` | JSON Schema (Draft 2020-12) validation and schema version compatibility; embedded schemas for bundles, events, findings, manifests and collections | `validate_bundle`, `validate_collection_value`, `check_schema_version`, `SchemaCompatibility`, `SchemaKind`, `COLLECTION_SCHEMA` |
| `diag-parser` | Encoding detection/decoding, timestamp parsing, structured documents, log-line parsing | `decode_text`, `parse_timestamp`, `parse_json`, `parse_yaml`, `parse_toml`, `parse_env`, log parsers |
| `diag-collect` | Local, read-only system collection into a DiagHarbor Collection (directory or `.zip`): bounded command capture, platform facts, log tail capture and default redaction | `collect_system`, `write_collection`, `CollectionOptions`, `Collection`, `CollectionManifest`, `COLLECTION_SCHEMA_VERSION`, `COLLECTION_COLLECTOR_NAME` |
| `diag-adapters` | Detection registry, adapter trait, import orchestration | `DiagnosticAdapter`, `AdapterRegistry`, `DetectionResult`, `import_bundle`, `import_bundle_with_registry`, `ImportOptions`, `ImportProgress`, `ImportStage` |
| `diag-adapter-wasm` | Sandboxed WebAssembly plugin runtime for third-party adapters (wasmi, ABI v1), optional detached signature verification and wall-clock deadline (hard kill via helper runner process in the CLI/desktop; soft in-process fallback for embedders) | `WasmPlugin`, `WasmPluginLimits`, `WasmAdapter`, `PluginInfo`, `run_runner_stdio` |
| `diag-search` | Streaming literal/regex search with context and filters; path search | `search_reader`, `SearchOptions`, `SearchResult`, `SearchHit`, `search_paths` |
| `diag-timeline` | Merge dated events, keep undated separate, filters, context windows | `build_timeline`, `context_around`, `TimelineQuery`, `Timeline`, `ContextWindow` |
| `diag-diff` | Three-valued structured and line-level diff | `diff_bundles`, `diff_bundles_with_options`, `DiffOptions`, `BundleDiff` |
| `diag-evidence` | SHA-256 hashing, manifest generation/writing, verification, Ed25519 detached manifest/plugin signatures, optional passphrase-protected key files | `generate_manifest`, `write_manifest`, `verify_manifest`, `verify_manifest_json_signed`, `generate_keypair`, `generate_protected_keypair`, `sign_manifest_bytes`, `sign_plugin_bytes`, `check_plugin_signature`, `ManifestSignature`, `SignatureCheck`, `hash_entry` |
| `diag-redact` | Built-in + custom redaction, whitelist, idempotent placeholders | `redact_text`, `RedactionConfig`, `RedactionCategory`, `CustomRule`, `RedactionResult` |
| `diag-report` | Offline HTML, Markdown and JSON reports with templates and branding | `render_html`, `render_markdown`, `render_json`, `ReportOptions`, `ReportTemplate`, `ReportBranding` |
| `diag-issue` | Issue tracker integrations (GitHub, GitLab, Jira): redacted issue drafts and issue creation through tracker HTTP APIs (tokens from environment only) | `render_issue_draft`, `create_issue`, `IssueDraft`, `IssueOptions`, `IssueTarget`, `IssueCredentials`, `CreatedIssue`, `credentials_from_env` |
| `diag-center` | Self-hosted diagnostic center: HTTP API v1 server (`diagharbor-center`), team users and roles with SHA-256-hashed bearer tokens, content-addressed bundle storage, reports/timeline/search/cross-host analysis over stored bundles, and `CenterClient` used by `diag-harbor center` | `CenterConfig`, `CenterServer`, `CenterHandle`, `CenterClient`, `Role`, `User`, `UsersFile`, `BundleRecord`, `hash_token`, `new_token`, `CENTER_API_VERSION` |
| `diag-store` | SQLite persistence for bundles, reports, settings and notebooks | `Store`, `StoredBundle`, `ReportRecord`, `NotebookRecord` |
| `diag-merge` | Cross-host bundle merge and correlation clusters | `merge_bundles`, `MergeOptions`, `MergedTimeline`, `MergedEvent`, `MergedFinding`, `HostSummary`, `CorrelationCluster` |
| `diag-notebook` | Deterministic saved analysis notebooks | `NotebookQuery`, `NotebookSearch`, `NotebookTimeline`, `NotebookFindings`, `NotebookRunOptions`, `NotebookResult`, `run_notebook`, `filter_findings` |
| `diag-cli` | `diag-harbor` binary | `diag-harbor` |
| `diag-tests` | Cross-crate integration, security and pipeline tests | — |
| `diag-adapter-example` | Reference third-party adapter (toy AcmeDiag format) | `AcmeDiagAdapter` |
| `diag-plugin-sdk` | Guest SDK for WebAssembly adapter plugins (ABI v1): typed requests/responses, `Plugin` trait, JSON dispatch and `export_plugin!` macro | `Plugin`, `FileEntry`, `DetectRequest`, `ParseRequest`, `DetectResponse`, `InfoResponse`, `export_plugin!` |
| `diag-plugin-example` | Reference WASM plugin (Acme WASM Capsule, `acme-wasm`) built on `diag-plugin-sdk` | `AcmeWasmPlugin` |
| `diagharbor` | Stable facade crate for third-party Rust applications: open, search, timeline, diff, merge, report, collect and adapter re-exports | `open_bundle`, `search_bundle`, `build_timeline`, `compare_bundles`, `merge_bundles`, `report`, `collect`, `analysis` |

## Import pipeline

`diag_adapters::import_bundle(path, options, progress_callback)` runs these stages:

| Stage | What happens |
| --- | --- |
| `Opening` | `diag_archive::open_with_options` detects the format from content, validates every entry name, enforces entry-count / size / ratio / nesting limits, and builds an index. Nothing is extracted. |
| `Detecting` | `AdapterRegistry::detect_best` runs every adapter's `detect()`. The highest-confidence supported specific adapter wins. If a specific adapter matches structurally but rejects the declared version, the import fails with `E_UNSUPPORTED_FORMAT`. If none match, the Generic Archive fallback is used. |
| `Parsing` | The winning adapter's `parse()` builds the `DiagnosticBundle`: system facts from known files, structured documents, log sources, events and findings. |
| `Analyzing` | Deterministic rules add `Inferred` findings based on parsed evidence. |
| `Validating` | The bundle is validated against the bundled JSON Schema (`diagnostic-bundle.schema.json`). A schema failure aborts the import. |
| `Completed` | The bundle is returned to the caller (CLI prints it; desktop stores it in SQLite). |

Progress events carry `{ stage, percent, message }`. A shared `Arc<AtomicBool>` cancellation flag is checked at safe checkpoints in the archive reader; cancellation yields `DiagError::Cancelled` (exit code 130).

`import_bundle` uses `AdapterRegistry::new()` (the built-in adapters). Embedders and the CLI use `import_bundle_with_registry(path, options, &registry, progress)` to supply a custom registry. The CLI's `--plugin <WASM>` flag loads sandboxed plugins through `diag_adapter_wasm::WasmPlugin::from_file` (or `from_file_signed` with `--plugin-signature` + `--plugin-public-key`), wraps each in `WasmAdapter` and registers it in a registry copy before importing. The desktop backend keeps loaded plugins (`load_plugin` / `remove_plugin` commands, Settings page) and builds a registry copy the same way for imports; loaded plugins are persisted as settings records (path + SHA-256 + optional signature info) and re-validated at start-up. See [ADAPTER_SDK.md](ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1).

## Archive access model

`diag-archive` never writes extracted files. A `Box<dyn ArchiveReader>` exposes:

- `entries()` — normalised metadata for every entry, including `kind` (`file`, `directory`, `symlink`, `special`), sizes, optional compression size, optional modified time and `is_nested_archive`.
- `entry(path)` — lookup by normalised path.
- `read_entry(path)` — read a regular file into memory (bounded by limits).
- `read_range(path, offset, length)` — bounded random access used by the desktop chunk viewer and hashing.
- `source_hash()` — SHA-256 of the original bundle file (or a deterministic directory hash).
- `is_cancelled()` — cooperative cancellation state.

ZIP central directories, TAR headers and compressed streams are parsed directly. 7z archives are read through `sevenz-rust2` with single-threaded decoding, a memory limit derived from `max_entry_size`, and reader-side re-checks of entry names, counts, sizes, totals and ratios; AES-256 encrypted 7z content and headers are decrypted in memory with the passphrase. TAR.GZ and TAR.XZ are wrapped in counting decompressors that abort as soon as the configured uncompressed or ratio limits are exceeded. Directory bundles walk entries without following symlinks. ZIP entries encrypted with WinZip AES (AE-1/AE-2) are decrypted in memory when `ArchiveOptions::with_passphrase` is used (the passphrase is validated at open by decrypting the smallest encrypted file and checking its authentication tag); ZipCrypto entries are rejected explicitly. Entry names are normalised once at open time; non-portable characters (`:`, `?`, `*`, ...) and Windows reserved device names are percent-encoded so real Linux bundles import without weakening path safety.

Nested archives are flagged via `is_nested_archive` and never recursed into automatically. `open_nested_bytes(Arc<[u8]>, …)` and `open_nested_entry(parent, entry_path, …)` open a nested ZIP/7z/TAR/TAR.GZ/TAR.XZ **in memory** (`NestedZipReader` / `NestedTarReader` / in-memory 7z reader) with the same validation, limits, encrypted-entry handling (same passphrase) and an explicit depth budget; nothing is extracted to disk. The CLI `nested` command exposes this for listing and bounded file previews.

## Epistemic model

`Fact<T>` is one of:

- `Observed(T)` — read directly from bundle evidence; provenance points to path/line/offset.
- `Inferred(T)` — derived deterministically (e.g. `PRETTY_NAME` composed from name + version; findings from rules).
- `Unknown` — not established; never coerced.

`TrustState` on events, findings and file records uses the same vocabulary. `AuthenticityStatus` starts at `NotVerified` and is never upgraded by integrity checks alone. See [DATA_MODEL.md](DATA_MODEL.md).

## Timestamp policy

- Explicit `Z` or numeric offset (`+02:00`) → converted to UTC and placed on the timeline, with `timestamp_raw`, `timezone` (`utc` / `offset`) and offset preserved.
- Naive timestamps, syslog lines without year/zone, and RFC 3339 `-00:00` (explicitly unknown offset) → `timestamp_utc = None`, kept in the undated list with raw text preserved.
- Range filters exclude undated events and set `undated_excluded_by_range` so the UI can explain why.

## Search

`diag-search` streams each regular text file line by line without loading the whole bundle into memory. It skips binaries, supports literal and regex matching, case sensitivity, context lines, path substring filters, extension filters, and a hit cap with a `truncated` flag. Invalid regexes are `E_PARSE`. Path search is a separate case-insensitive substring search over entry paths.

## Diff

`diag-diff` compares two bundles:

- Files are matched by **normalised path only** — no fuzzy matching, no rename detection. A rename appears as `removed` + `added`.
- File change is `added` / `removed` / `modified` / `unchanged` / `unknown`. `unknown` is used when content cannot be compared (e.g. unreadable or over the text-diff size limit).
- Text files are line-diffed with a size cap; binary files are compared by hash only.
- Structured comparisons cover system fields, runtime components, packages, services, containers, network fields, log files, total event/error/warning/critical counts and per-source event counts.
- Summary counters count only `added`, `removed` and `modified` as changes; `unknown` is reported separately.

## Evidence and verification

`diag-evidence` generates a manifest listing every regular file with size and SHA-256, bundle metadata, parser versions and an authenticity statement. `verify` recomputes hashes and checks bundle fields (adapter id, format, entry count, total size, source hash where available). Mismatches, missing files, unexpected files and unreadable entries are reported individually. Verification failure is `E_VERIFICATION` (exit code 6). Integrity verification proves the bundle matches the manifest — it does **not** prove who produced it.

Manifests can optionally be signed with Ed25519. The detached signature (`ManifestSignature`, JSON) covers the exact manifest file bytes (`manifest_file_bytes` = pretty JSON + trailing newline) and records the public key, key id, manifest SHA-256, signature and an explicit statement. `verify_manifest_json_signed` reports a `SignatureCheck` (`Valid` / `Invalid` / `KeyMismatch` / `Malformed`) separately from integrity. Authenticity becomes `signed_trusted` only when integrity passes, the signature is valid and the supplied expected public key matches the embedded key; without an expected key the signature is self-asserted and authenticity stays `not_verified`. This is local key-file signing, not a PKI. Signing key files can optionally be passphrase-protected (`KeyFileEncryption`: Argon2id key derivation + AES-256-GCM over the private seed, with `private_key` omitted from the file). The same detached-signature helpers sign and verify plugin `.wasm` bytes (`sign_plugin_bytes` / `check_plugin_signature`).

## Merge and notebooks

- `diag-merge::merge_bundles(bundles, labels, options)` merges multiple imported bundles into one UTC timeline (dated events sorted by UTC time, then host, path, line and id; undated events kept separate), per-host summaries, findings with host attribution, and anchor-based correlation clusters (events within `window_seconds` of a cluster's first event; only groups of ≥ 2 events; `cross_host` when events come from more than one bundle; capped at 500 clusters; sample events prefer errors/warnings, max 5; `window_seconds = 0` disables clustering). Notes record the clock-skew assumption and any truncation. Duplicate labels are disambiguated with ` (2)`.
- `diag-notebook` stores declarative, deterministic queries (`NotebookQuery`: optional search, timeline and findings filters) — no scripts are executed. `run_notebook` runs them against a bundle with bounded hits/events (`NotebookRunOptions`) and records truncation notes. Notebooks live in the `notebooks` table of `diag-store` (schema v3), with validation on name/description/query and unique names.

## Redaction

`diag-redact` applies built-in categories (`api_key`, `access_token`, `password`, `jwt`, `bearer`, `private_key`, `database_url`, `email`, `ip_address`, `phone_number`, `sensitive_env_var`) and user-supplied regex rules. Matches are replaced with `[REDACTED:<category>]` (or a custom replacement). A whitelist of literal strings is exempted. Results are idempotent and include per-category counts and before/after match spans. Originals are never modified. Reports apply redaction to rendered bundle-derived text by default; the CLI requires `--no-redact` to disable it.

## Reports

`diag-report` renders:

- **HTML** — a single standalone document with inline CSS, no scripts, no external links, all bundle-derived text HTML-escaped, and a `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`-style policy. Sections include executive summary, source/integrity, system facts, packages/services/containers/runtime/network, findings, events/error summary, timeline sample, evidence manifest summary, optional diff, optional verification, redaction summary and limitations.
- **Markdown** — human-readable summary with the same sections.
- **JSON** — machine-readable report document.

Export refuses to overwrite existing files unless `--force` / `force` is set, and always refuses to overwrite the input bundle, the comparison bundle or the manifest. Reports support three templates — `standard`, `executive` (condensed summary for decision makers) and `minimal` — and optional branding (`organization`, `footer`, validated `#rgb`/`#rrggbb` `accent_color`). Branding text is redacted and HTML-escaped like other report content; the offline/CSP guarantees are unchanged. The CLI exposes these as `export --template --organization --footer --accent`; the desktop Reports page has matching controls.

## Persistence

`diag-store` uses SQLite (bundled via `rusqlite`). Current schema version is 3; older databases migrate automatically. Tables:

- `bundles` — bundle summary, full IR JSON, source path, import time and source fingerprint (size, mtime and the SHA-256 of the source file or a deterministic directory tree hash) for update detection. `check_stored_source` compares content hashes for files and directories; metadata-only changes are reported as unchanged with a note, while same-size content rewrites are still detected. Legacy records without a stored hash fall back to metadata comparison.
- `reports` — generated report records (kind, title, bundle ids, file path, redaction flag, content).
- `settings` — key/value preferences.
- `notebooks` — saved declarative notebook queries (unique name, description, query JSON, timestamps).

Deleting a bundle removes only its database row. Original files on disk are never modified or deleted.

## Desktop application

`apps/desktop` is a standalone npm project and `apps/desktop/src-tauri` is a standalone Cargo workspace (excluded from the root workspace) that depends on the core crates by path.

- **Backend (`src-tauri/src/lib.rs`)** — 42 Tauri commands grouped as app info/adapters/plugins (`list_adapters`, `load_plugin` with optional `signature_path` / `public_key`, `remove_plugin`), dashboard (`get_dashboard`), import (`import_bundle` with optional session-only archive `passphrase`, `import-progress` events and cancellation), bundle store (`list_bundles`, `get_bundle`, `delete_bundle`, `check_bundle_updates`), explorer (`list_entries`, `file_chunk`, `format_file`, `search_bundle`, `search_paths`), nested archives (`list_nested_archives`, `inspect_nested_archive`), timeline (`get_timeline`, `event_context`), compare, merge (`merge_bundles`), evidence (`generate_manifest`, `write_manifest_file`, `verify_bundle` with optional `signature_path` / `public_key` and fallback to pinned trusted keys, `generate_signing_key`, `sign_manifest_file`, `list_trusted_keys`, `save_trusted_key`, `delete_trusted_key`), redaction/reports (`preview_redaction`, `export_report`, `list_reports`, `get_report`, `delete_report`), notebooks (`list_notebooks`, `save_notebook`, `delete_notebook`, `run_notebook`), settings. Heavy commands are `async` so the main thread stays free for progress events and cancellation. Five unit tests cover duration parsing, public-key resolution/normalization, trusted-key storage, UTF-8 chunk boundaries and plugin hash/signature validation.
- **Frontend (`src/`)** — React 19 + TypeScript strict + Tailwind CSS 3. Four-layer structure: `types.ts` (DTO mirrors), `lib/api.ts` (typed `invoke` wrappers and dialog helpers), `components/` (UI primitives, badges, injection-safe `CodeView`), `pages/` (12 pages: Dashboard, Import, Explorer, Timeline, Compare, Findings, Nested, Merge, Notebooks, Reports, Evidence, Settings). There is no mock data: if the Tauri IPC bridge is unavailable, the app shows a connection error. Desktop tables page their previews (Merge shows 500 timeline events / 200 undated events per step with Show more / Show all); rendering always uses React text nodes. Vitest component/unit tests with mocked Tauri IPC cover the API layer, format helpers, Settings plugin loading validation and Merge pagination (`npm test`).
- **Security posture** — CSP restricts scripts/styles/images/fonts/connections to local origins; capabilities allow only `core:default` and `dialog:default`; HTML report previews use `<iframe sandbox="">`.

## Error handling and exit codes

`DiagError` (in `diag-core`) maps to stable string codes (`E_SECURITY`, `E_UNSUPPORTED_FORMAT`, …) and process exit codes (see README). The CLI prints human-readable errors on stderr, or `{"error":{"code":…,"message":…,"kind":…,"detail":…}}` with `--json`. The desktop backend serialises the same errors as `{ code, message }` for the UI.
