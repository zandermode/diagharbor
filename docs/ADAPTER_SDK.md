# Adapter SDK

Adapters are the only place that knows how a particular upstream diagnostic format maps to DiagHarbor's Unified Diagnostic IR. This document describes the contract, how to build and test an adapter, versioning rules, and the sandboxed WebAssembly plugin path (`diag-adapter-wasm`).

A complete, compiling reference implementation lives in [`crates/diag-adapter-example`](../crates/diag-adapter-example). It implements a synthetic toy format (**AcmeDiag capsule**, version 1) and is **not** registered in the default registry.

## The contract

```rust
pub trait DiagnosticAdapter: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn version(&self) -> &'static str { env!("CARGO_PKG_VERSION") }
    fn status(&self) -> AdapterStatus { AdapterStatus::Stable }
    fn detect(&self, source: &dyn ArchiveReader) -> DetectionResult;
    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle>;
}
```

| Method | Contract |
| --- | --- |
| `id` | Stable, lowercase identifier (e.g. `acmediag`). Must not be `"generic"` unless replacing the fallback. |
| `name` | Human-readable name shown in the UI and CLI. |
| `version` | Adapter implementation version; defaults to the crate version. |
| `status` | `Stable`, `Beta` or `Pending`. `Stable` means the structure was verified against upstream source/docs and covered by fixtures. |
| `detect` | Cheap, bounded inspection. Must not read unbounded data or panic. Returns match, confidence, detected upstream version, support flag, reasons and warnings. |
| `parse` | Build the IR. Must re-check the version and format marker, must never execute bundle content, and must record provenance for structured data. |

### `DetectionResult`

```rust
pub struct DetectionResult {
    pub adapter_id: String,
    pub adapter_name: String,
    pub matched: bool,
    pub confidence: f32,            // 0.0..=1.0
    pub detected_version: Option<String>,
    pub supported: bool,            // false when structurally recognised but version unsupported
    pub status: AdapterStatus,
    pub reasons: Vec<String>,
    pub warnings: Vec<String>,
}
```

Use `DetectionResult::no_match(adapter_id, adapter_name, status, reason)` for a clean negative result.

**Detection rules**

1. Match on **content markers** (manifest fields, directory structure, upstream constants) — never on the archive filename or extension.
2. Keep detection bounded: only inspect a small number of candidate roots and cap manifest reads (for example `MAX_MANIFEST_BYTES = 4 MiB` via `common::read_small`).
3. If the structure matches but the declared version is not supported, return `matched: true, supported: false` with a reason that names the version. The registry then fails the import with `E_UNSUPPORTED_FORMAT` instead of falling back to Generic.
4. Confidence should reflect the strength of evidence (0.9+ for unambiguous manifests, ~0.85 for directory layouts). The generic fallback uses 0.1.

### Registry behaviour

`AdapterRegistry::new()` registers the built-in adapters in this order: `sosreport`, `supportconfig`, `replicated`, `devdiag`, `repropack`, `diagharbor-collect`, `generic`.

```rust
let mut registry = AdapterRegistry::new();
registry.register(Box::new(AcmeDiagAdapter)); // inserted before generic, replaces same id
let (bundle, detection) = registry.detect_and_parse(reader.as_ref())?;
```

- `detect_all` runs every detector and returns results in registry order.
- `detect_best` ignores the generic adapter, skips non-matches, prefers supported results over unsupported ones, and breaks ties by confidence then registry order. If nothing specific matches it returns the generic result.
- `detect_and_parse` rejects unsupported versions with `E_UNSUPPORTED_FORMAT`, then calls `parse` on the winning adapter.

`register` keeps the generic fallback last. A third-party adapter can therefore be added without modifying any existing adapter.

## Building an adapter

### 1. Create a crate

```toml
[package]
name = "diag-adapter-acme"
version = "0.1.0"
edition = "2021"

[dependencies]
diag-core = { path = "../../crates/diag-core" }
diag-archive = { path = "../../crates/diag-archive" }
diag-adapters = { path = "../../crates/diag-adapters" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
chrono = "0.4"
```

### 2. Implement detection

Look at candidate roots (the archive root and single top-level wrapper directories) with `diag_adapters::common::candidate_roots(source)`, locate the manifest with `find_file`, read a bounded prefix with `read_small`, and verify marker fields by content:

```rust
fn detect_root(source: &dyn ArchiveReader) -> Option<AcmeRoot> {
    for prefix in candidate_roots(source) {
        let p = if prefix.is_empty() { None } else { Some(prefix.as_str()) };
        let Some(manifest_path) = find_file(source, p, "acme-diag.json") else { continue };
        let Some(bytes) = read_small(source, &manifest_path, MAX_MANIFEST_BYTES) else { continue };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else { continue };
        let marker_ok = value.get("format").and_then(|v| v.as_str()) == Some("acmediag-capsule");
        let version_ok = value.get("format_version").and_then(|v| v.as_u64()).is_some();
        if !marker_ok || !version_ok { continue; }
        // ... deserialize and return
    }
    None
}
```

### 3. Build the IR

Start from `common::base_bundle(source, id, name, version, kind, root_prefix)`. It fills metadata, source info, file records, log sources and evidence inventory from the archive index, and records the source hash.

Then:

- Set `bundle.source.detected_version`, `manifest_path`, `collected_at` (from an explicit RFC 3339 value only).
- Fill system fields with `Fact::observed(...)` only when the evidence states them. Compose derived values with `Fact::inferred(...)`. Leave everything else `Fact::Unknown`.
- Call `common::collect_logs(...)` to parse logs into events.
- Add `DiagnosticFinding`s with `trust_state: TrustState::Inferred`, a stable `rule_id`, and `evidence` pointing at the source location.
- Push honest entries to `bundle.metadata.limitations`.
- Finish with `common::finalize_status(&mut bundle)`.

### 4. Write tests

Required test coverage for a new adapter (mirroring `crates/diag-adapter-example/tests/acme_adapter.rs`):

1. Detect + parse a synthetic bundle → expected adapter id, version, system facts, events, findings and provenance.
2. Unsupported version → `detect` returns `matched: true, supported: false`; `parse` returns `Err(DiagError::UnsupportedFormat(..))`.
3. Unrelated JSON without the marker → `matched: false`.
4. Registration into `AdapterRegistry` → adapter is selected for its format, generic still handles unknown bundles, unsupported version is rejected by the registry.
5. Directory bundle with a single top-level wrapper directory → parsed correctly.
6. Unknown fields remain `Unknown`; findings are `Inferred`; no bundle script is executed.

Fixtures must be synthetic and generated in code. Do not commit real customer data.

### 5. Register (optional)

Built-in adapters are listed in `AdapterRegistry::new()` in `crates/diag-adapters/src/lib.rs`. Third-party embedders call `registry.register(Box::new(MyAdapter))` and can pass the resulting registry to `import_bundle_with_registry(path, options, &registry, progress)`.

The CLI additionally loads sandboxed WebAssembly plugins passed with `--plugin <WASM>` (see [WebAssembly plugin runtime](#webassembly-plugin-runtime-abi-v1) below). The desktop app can load/remove plugins from the Settings page (`load_plugin` / `remove_plugin` commands); plugins are held in memory only and must be reloaded after restart.

## Helper reference (`diag_adapters::common`)

| Helper | Purpose |
| --- | --- |
| `candidate_roots(source)` | Archive root plus single top-level wrapper directories |
| `find_file(source, prefix, rel)` / `dir_exists(...)` | Regular-file / directory presence checks |
| `read_small(source, path, limit)` / `read_text_small(...)` | Bounded reads; text helper rejects binary content |
| `base_bundle(...)` | Create an IR bundle populated from the archive index |
| `collect_logs(source, bundle, prefix, max_bytes, max_events_per_log, max_total_events)` | Discover and parse log files into events |
| `apply_os_release`, `apply_uname`, `apply_hostname`, `apply_kernel_release` | Standard system file parsers |
| `parse_dpkg_list`, `parse_rpm_qa`, `parse_systemctl_units` | Package and service parsers |
| `finalize_status(bundle)` | Set bundle parse status from log statuses |

## Versioning

- **Adapter implementation version** (`DiagnosticAdapter::version`) follows the crate's SemVer. Bump it when detection or parsing behaviour changes.
- **Upstream format version** is reported in `DetectionResult::detected_version` and stored in `bundle.source.detected_version`. Each adapter declares its supported versions as constants (e.g. `SUPPORTED_CAPSULE_SCHEMA = "0.1"`, `SUPPORTED_REPROPACK_SCHEMA = 1`).
- **IR schema version** (`SCHEMA_VERSION`) is independent of adapter versions. See [DATA_MODEL.md](DATA_MODEL.md#schema-versioning).
- **Compatibility policy**: new upstream versions are added by extending the adapter's supported-version check and fixtures; older versions stay supported unless they are structurally ambiguous. Unsupported versions must always be rejected explicitly — never parsed on a best-effort basis.
- **Adapter status**: promote `Beta` → `Stable` only after verifying against upstream source and covering the format with fixtures. `Pending` is reserved for adapters whose format is not yet verified.

## WebAssembly plugin runtime (ABI v1)

> **Status: implemented in `crates/diag-adapter-wasm`, wired into the CLI via `--plugin` / `plugin-sign` / `--plugin-signature` / `--plugin-public-key` and into the desktop app's Settings page (`load_plugin` / `remove_plugin`, persisted records re-validated at start-up).** Detached Ed25519 plugin signatures can be verified against an expected public key; unsigned plugins are still accepted, so loading a `.wasm` file is an explicit trust decision by the user.

Third-party adapters can be compiled to a self-contained WebAssembly module and loaded at runtime. The runtime is [`wasmi`](https://crates.io/crates/wasmi) 2.0.6, a pure-Rust interpreter with `portable-dispatch` enabled (loop-based dispatch so debug builds do not rely on tail-call optimization), `consume_fuel`, and `validate`.

### Loading a plugin

```rust
use diag_adapter_wasm::{WasmAdapter, WasmPlugin, WasmPluginLimits};
use diag_adapters::AdapterRegistry;

let plugin = WasmPlugin::from_file("acme-adapter.wasm", WasmPluginLimits::default())?;
let mut registry = AdapterRegistry::new();
registry.register(Box::new(WasmAdapter::new(plugin)));
```

`from_file` / `load` (and the `_signed` variants) run plugin calls in-process with the soft wall-clock deadline described below. To get the hard wall-clock deadline, pass a helper executable with `from_file_with_runner` / `load_with_runner` (or the `_signed` equivalents): the CLI passes its own executable and the desktop passes its own executable, and both intercept the internal `__diagharbor-plugin-call` argument before normal startup. The crate also ships a dedicated `diagharbor-plugin-runner` binary for embedders and tests.

```powershell
# Any command that imports a bundle accepts --plugin (repeatable, global flag)
diag-harbor --plugin acme-adapter.wasm inspect bundle.zip --json
diag-harbor --plugin acme-adapter.wasm adapters --json
```

`--plugin` is available on `inspect`, `files`, `search`, `timeline`, `diff`, `manifest`, `export` and `adapters`. `verify` does not import bundles. The CLI refuses to load a plugin whose declared `id` collides with an adapter that is already registered (including built-ins such as `sosreport`) and exits with code 5 (`E_ADAPTER`); a missing plugin file exits with code 3 (`E_NOT_FOUND`).

### Security model

- **Zero imports.** `Module::imports()` must be empty. A plugin cannot import host functions, memories, tables or globals, so it has no filesystem, network, environment, clock, random or WASI access. There is no ambient capability.
- **Fresh store per call.** `info`, `detect` and `parse` each instantiate a new `Store` with its own memory and fuel budget; plugins cannot carry state or resources between calls.
- **Module size limit** is checked before compilation/validation (`max_module_bytes`, default 8 MiB).
- **Linear memory ceiling** via `StoreLimits` (`max_memory_bytes`, default 64 MiB, `trap_on_grow_failure(true)`), plus limits on memories (1), tables (4), table elements (1024) and instances (1).
- **Fuel budget per call** (`fuel_per_call`, default 200,000,000 instructions). Fuel bounds execution deterministically by instructions. A spinning plugin is stopped when fuel runs out. During `detect` the error becomes a non-match with the error text in `reasons`; during `parse` it is `E_LIMIT`. Fuel also covers wasmi's lazy function compilation.
- **Wall-clock deadline** (`wall_clock_timeout_ms`, default 30,000 ms; 0 disables). `wasmi` 2.0.6 has no epoch interruption, so in-process execution uses a soft deadline: each call runs on a named worker thread and the host waits with a timeout; on timeout the call fails with `E_LIMIT` while the abandoned guest thread has no host imports and remains bounded by its memory and fuel budgets, but continues until its fuel is exhausted. When a runner executable is configured (the CLI and desktop app always configure their own executable; embedders can use `with_runner`/`from_file_with_runner` or the `diagharbor-plugin-runner` binary), each call instead runs in a helper subprocess: the parent sends the wasm bytes, limits and request over stdin as JSON (hex-encoded), polls the child, and **kills the child process at the deadline** (error `E_LIMIT` stating that the runner process was killed). This is hard preemption of the plugin call; the helper itself disables its own soft deadline and keeps the same fuel, memory, input and output limits.
- **Input/output caps** for the JSON exchange (`max_input_bytes` 4 MiB, `max_output_bytes` 8 MiB). Every guest pointer and length is bounds-checked against the guest memory before use.
- **Bounded file index** (`max_index_entries`, default 10,000) and **bounded probe reads** (`max_probe_files` 8, `max_probe_file_bytes` 512 KiB each). When the index is truncated the plugin is told (`index_truncated: true`) and the host adds a limitation/warning.
- **Probe files must be regular files that exist in the archive index.** The plugin names files it wants to read after `detect`; the host looks each name up with `ArchiveReader::entry` and requires `EntryKind::File`. Traversal paths, absolute paths, symlinks, directories, missing entries and duplicate requests are rejected with `E_SECURITY` (`NotRegularFile`) or `E_LIMIT`. Probe reads go through the same hardened `ArchiveReader` as built-in adapters and are capped at `max_probe_file_bytes` (text is decoded lossily; truncation is flagged to the plugin and warned about).
- **Identity validation.** `info` must return `abi: 1`, an `id` matching `[a-z0-9_-]{1,32}` (starting with a letter or digit) that is not `"generic"`, a printable `name` (1–100 chars) and `version` (1–32 chars), at most 32 `supported_versions` entries (≤ 64 chars each) and a `source_reference` ≤ 300 printable chars. `detect` confidence must be finite and in `0.0..=1.0`, `supported` is required when `matched` is true, and `reasons`/`warnings` are capped at 16 items × 512 chars each, `detected_version` at 64 chars.
- **Host-side IR sanitisation.** The `parse` response is deserialised into `DiagnosticBundle` and then rewritten by the host:
  - `schema_version` must equal `SCHEMA_VERSION`.
  - Host-controlled fields are overwritten: `bundle_id` (`bnd-<16 hex>`), `metadata.adapter_id`/`adapter_name`/`adapter_version`, `schema_version`, `format`, `source.file_name`/`source_sha256`, `entry_count`, `total_uncompressed_bytes`, `imported_at`/`parsed_at`, `source.kind`, `source.detected_version`, and `authenticity` (forced to `NotVerified`).
  - `root_prefix` and `manifest_path` are cleared with a warning if they are not valid normalised paths that exist in the archive.
  - **All findings are forced to `TrustState::Inferred`.** If the plugin marked any finding `observed`, the host downgrades them and records a warning.
  - Evidence `adapter_id`/`trust_state` are set by the host (`Observed` only when the path is a regular file in the archive, otherwise `Unknown`).
  - A limitation note naming the plugin id, version and module SHA-256 prefix is appended to `metadata.limitations`.
  - The result is validated with `diag_schema::validate_bundle`; schema violations fail with `E_SCHEMA`/`E_ADAPTER`.
- **Module hash and optional signatures.** `WasmPlugin::sha256()` is the SHA-256 of the `.wasm` bytes; the CLI logs it at `-v` when loading a plugin. `WasmPlugin::verify_plugin_signature`, `load_signed` and `from_file_signed` verify a detached Ed25519 signature (`diag_evidence::check_plugin_signature`) over the exact `.wasm` bytes against a required non-empty expected public key (`Valid` + trusted-key match). Unsigned loading remains the default when no signature/key pair is supplied.

### Resource limits (`WasmPluginLimits::default()`)

| Limit | Default |
| --- | --- |
| `max_module_bytes` | 8 MiB |
| `max_memory_bytes` | 64 MiB per call |
| `fuel_per_call` | 200,000,000 instructions |
| `wall_clock_timeout_ms` | 30,000 ms (hard deadline with a runner process; soft in-process fallback; 0 disables) |
| `max_input_bytes` | 4 MiB |
| `max_output_bytes` | 8 MiB |
| `max_probe_files` | 8 |
| `max_probe_file_bytes` | 512 KiB |
| `max_index_entries` | 10,000 |

### ABI version 1

The guest module must export:

| Export | Signature | Purpose |
| --- | --- | --- |
| `memory` | linear memory | Data exchange buffer |
| `diagharbor_abi_version` | `() -> i32` | Must return `1` |
| `diagharbor_alloc` | `(i32) -> i32` | Allocate `len` bytes, return a pointer (`0` = failure) |
| `diagharbor_run` | `(i32, i32, i32) -> i64` | Run `(op, in_ptr, in_len)`; return packed `(out_ptr << 32) \| out_len` (`0` = failure) |

Requests and responses are UTF-8 JSON in the guest's linear memory. The host allocates the request buffer through `diagharbor_alloc`, writes the request, calls `diagharbor_run`, and reads the response from the returned pointer/length after bounds checks.

Operations (`op`):

| `op` | Name | Request | Response |
| --- | --- | --- | --- |
| `0` | info | `{"abi":1,"op":"info"}` | `PluginInfo` (`abi`, `id`, `name`, `version`, `status`, `supported_versions`, `source_reference`) |
| `1` | detect | `{"abi":1,"op":"detect","files":[{"path","size","kind"}],"index_truncated":bool}` | `{"matched":bool,"confidence":0..1,"supported":bool,"detected_version":string\|null,"reasons":[...],"warnings":[...],"probe_files":["path",...]}` |
| `2` | parse | `{"abi":1,"op":"parse","files":[...],"index_truncated":bool,"contents":[{"path","text","truncated"}]}` | JSON object shaped like `DiagnosticBundle` |

`files[].kind` is one of `file`, `directory`, `symlink`, `special`. `probe_files` may only name regular files present in the supplied index, at most `max_probe_files` entries.

Detection failures (including fuel exhaustion or traps) are reported as `matched: false` with `"WASM plugin error: ..."` in `reasons`, so a failing plugin is never selected and the registry can fall back to Generic. A plugin that detects a bundle but returns `supported: false` causes an explicit `E_UNSUPPORTED_FORMAT` (exit 5) instead of falling back.

### Guest SDK (`diag-plugin-sdk`) and reference plugin (`diag-plugin-example`)

`crates/diag-plugin-sdk` is the guest-side SDK for ABI v1. It depends only on
`serde` and `serde_json`, so a plugin built with it has no host imports. It
provides:

- `Plugin` trait: `info() -> InfoResponse`, `detect(&DetectRequest) -> DetectResponse`,
  `parse(&ParseRequest) -> Result<serde_json::Value, String>`;
- typed request/response documents matching the JSON wire format
  (`FileEntry`, `FileContent`, `DetectRequest`, `ParseRequest`, `InfoResponse`,
  `DetectResponse`, `PluginStatus`) with helpers such as
  `DetectRequest::find_ending_with`, `files_under`, `ParseRequest::content`,
  `DetectResponse::matched`, `no_match`, `with_probe`;
- `handle_request(plugin, op, input)` — the dispatcher behind `diagharbor_run`,
  callable directly on the host target for unit tests;
- `export_plugin!(MyPlugin)` — generates `diagharbor_abi_version`,
  `diagharbor_alloc` and `diagharbor_run` on `wasm32` targets (a no-op on other
  targets so the crate still builds and tests natively).

`crates/diag-plugin-example` is a complete reference guest plugin for the toy
**Acme WASM capsule** format (an archive-root `acme-wasm.json` with
`format: "acme-wasm-capsule"` and `format_version: 1`). It builds to a
~190 KB `.wasm` module with no host imports and is exercised end to end:

```powershell
rustup target add wasm32-unknown-unknown
cargo build -p diag-plugin-example --target wasm32-unknown-unknown --release
diag-harbor --plugin target/wasm32-unknown-unknown/release/diag_plugin_example.wasm adapters
diag-harbor --plugin target/wasm32-unknown-unknown/release/diag_plugin_example.wasm inspect acme.zip --json
```

### Signature policy and verification

- `--plugin-signature` + `--plugin-public-key` verify a detached Ed25519
  signature over the exact module bytes before loading.
- `--require-plugin-signature` (global flag) makes signed loading mandatory:
  any `--plugin` without a verified signature pair is rejected with
  `E_PARSE` (exit 5). Without the flag, unsigned plugins remain accepted.
- `diag-harbor plugin-verify <WASM> --signature <JSON> --public-key <KEY>`
  checks a signature without loading the plugin (exit 0 when valid, exit 6
  when invalid, mismatched key or malformed signature; `--json` prints
  `{wasm, wasm_sha256, valid, signature}`).

### Reference fixtures and tests

`crates/diag-adapter-wasm/tests/wasm_plugin.rs` assembles small WAT modules with the `wat` crate at test time (no binary fixtures are committed). The 20 integration tests cover identity loading, sanitisation of spoofed IR, registry selection and fallback, unsupported-version rejection, host-import rejection, wrong ABI, fuel exhaustion, the soft wall-clock deadline, the hard runner-process deadline (the runner is killed), normal execution through the runner process, memory limit, output size limit, probe-file restrictions, bounded probe reads, malformed JSON/schema violations, malformed detect responses, invalid identity, signed plugin loading, and `from_file` behaviour. Three unit tests cover id validation/malformed info/UTF-8-safe truncation and runner request validation. The `diagharbor-plugin-runner` binary is built for the integration tests via `CARGO_BIN_EXE_diagharbor-plugin-runner`. `diag-plugin-sdk` (6 unit tests) and `diag-plugin-example` (5 unit tests, including schema validation of the returned bundle) test the guest side; the CLI integration tests cover `plugin-verify` and `--require-plugin-signature`.

### Desktop loading

The Settings page lists built-in and loaded adapters and lets the user load a `.wasm` plugin file (optionally with a detached signature file and expected public key) or remove a loaded plugin. The backend (`load_plugin`) validates the module through `WasmPlugin::load_with_runner` or `load_signed_with_runner` with the same limits and hard-timeout runner process as the CLI, rejects ids that collide with a built-in or already-loaded adapter, wraps it in `WasmAdapter`, and keeps it in an in-memory registry used by subsequent imports. Loaded plugins are persisted as settings records (`wasm_plugin:<id>`) holding the path, SHA-256 and optional signature path/public key (never module bytes). At start-up each record is re-validated (file exists, SHA-256 unchanged, signature re-verified, no id collision); failures are skipped with a diagnostic. Unsigned plugins are still accepted.

### Remaining limitations

- Detached signatures are optional by default; unsigned plugins are still accepted unless the CLI is invoked with `--require-plugin-signature` (the desktop has no mandatory-signature toggle yet). Plugin signatures use local key files, not a PKI, and the CLI/desktop require you to supply the expected public key (the desktop re-verifies it at start-up).
- The hard wall-clock deadline requires a runner executable. The CLI and desktop app always provide one (their own executable), but a library embedder that calls `WasmPlugin::from_file` / `load` without a runner falls back to the soft in-process worker-thread deadline, where an abandoned thread keeps running until its bounded fuel is exhausted.
- The ABI is JSON-over-linear-memory, not WASI; plugins cannot use `std::fs`, `std::net`, threads or clocks.
- `--plugin` is not available for `verify` (which does not import bundles).
- Third-party Rust adapters can still be linked in-process via `AdapterRegistry::register`; those run with full privileges and are only appropriate for code you trust.
