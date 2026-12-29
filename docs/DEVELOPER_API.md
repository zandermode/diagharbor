# Developer API

DiagHarbor is usable as a library, as a CLI and as a desktop app. This guide
describes the stable developer surface for applications that embed DiagHarbor
or integrate with its formats.

## 1. The `diagharbor` facade crate

`crates/diagharbor` is the stable, curated API. It re-exports the types and
functions most embedders need so an application does not have to depend on
every internal crate.

```toml
[dependencies]
diagharbor = { path = "crates/diagharbor" }
```

```rust
use diagharbor::report::{ReportFormat, ReportRequest};

fn main() -> diagharbor::DiagResult<()> {
    // Open any supported bundle (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory).
    let bundle = diagharbor::open_bundle("support-bundle.zip")?;
    println!("{} findings", bundle.findings.len());

    // Search raw archive contents (streaming, read-only).
    let hits = diagharbor::search_bundle(
        "support-bundle.zip",
        "connection refused",
        &diagharbor::analysis::SearchOptions::default(),
    )?;
    println!("{} hits", hits.hits.len());

    // Render a redacted Markdown report (redaction is on by default).
    let report = diagharbor::report::render(
        &bundle,
        &ReportRequest {
            format: ReportFormat::Markdown,
            ..ReportRequest::default()
        },
    )?;
    print!("{report}");
    Ok(())
}
```

### Function reference

| Function | Purpose |
| --- | --- |
| `open_bundle(path)` | Import a bundle with the built-in adapter registry (detect, parse, analyze, schema-validate) |
| `open_bundle_with_options(path, &OpenOptions)` | Same, with `max_log_bytes` and `skip_validation` controls |
| `open_bundle_with_registry(path, &AdapterRegistry)` | Import with a custom registry (third-party / WASM adapters) |
| `open_bundle_with_registry_and_options(path, &AdapterRegistry, &OpenOptions)` | Both |
| `search_bundle(path, query, &SearchOptions)` | Line-level content search over the archive (literal or regex, context lines, path/ext filters) |
| `build_timeline(&bundle, &TimelineQuery)` | UTC timeline; undated events are kept separate |
| `compare_bundles(before, after, include_text)` | Structured diff of two bundles |
| `merge_bundles(&bundles, &labels, &MergeOptions)` | Cross-host merged timeline, findings and correlation clusters |
| `report::render(&bundle, &ReportRequest)` | Render HTML, Markdown or JSON reports (templates, branding, default redaction) |
| `collect::collect_system(&CollectionOptions)` | Collect local system facts into an in-memory collection |
| `collect::write_collection(&collection, path, force)` | Write a collection as a directory or `.zip` |
| `analysis::redact_text(text, &RedactionConfig)` | Apply the built-in redaction rules to arbitrary text |
| `issue::draft_from_path(path, &IssueOptions)` | Open a bundle and render a redacted GitHub/GitLab/Jira issue draft |
| `issue::submit(path, &IssueOptions, Option<&IssueCredentials>)` | Render the draft and, with credentials, create the issue through the tracker API |
| `issue::collect_and_submit(&CollectionOptions, out, force, &IssueOptions, Option<&IssueCredentials>)` | One-click: collect the local system into `out`, open it and draft/submit the issue |
| `issue::credentials_from_env(target, token_env)` | Resolve tracker credentials from environment variables only |

### Modules

- `diagharbor::report` — `ReportFormat`, `ReportRequest`, `render`,
  `ReportTemplate`, `ReportOptions`, `ReportBranding`, `REPORT_FORMAT_VERSION`.
- `diagharbor::collect` — `CollectionOptions`, `Collection`, `CollectionManifest`,
  `collect_system`, `write_collection`, `COLLECTION_SCHEMA_VERSION`, …
- `diagharbor::adapters` — `AdapterRegistry`, `DiagnosticAdapter`,
  `AdapterStatus`, `DetectionResult`, `ImportOptions`, …
- `diagharbor::analysis` — `SearchOptions`, `SearchResult`, `TimelineQuery`,
  `Timeline`, `DiffOptions`, `BundleDiff`, `MergeOptions`, `MergedTimeline`,
  `RedactionConfig`, `redact_text`, …
- `diagharbor::issue` — `IssueTarget`, `IssueOptions`, `IssueDraft`,
  `IssueCredentials`, `CreatedIssue`, `IssueOutcome`, `render_issue_draft`,
  `create_issue`, `draft_from_path`, `submit`, `collect_and_submit`
  (see [INTEGRATIONS.md](INTEGRATIONS.md)).

> The self-hosted diagnostic center server and client live in the `diag-center`
> crate (`CenterServer`, `CenterConfig`, `CenterClient`, `Role`, `UsersFile`);
> the facade does not re-export them. See [CENTER.md](CENTER.md).

### Stability policy

- The facade version follows the workspace SemVer version; the public API
  surface version is `diagharbor::API_VERSION` (`"1.0"`).
- Breaking API changes bump the major version of `API_VERSION`; additive
  changes (new functions, new optional fields with `Default`) may land in minor
  releases.
- Wire formats are versioned independently — see
  [SPECIFICATION.md](SPECIFICATION.md) and `diagharbor::SPEC_VERSION` (`"1.0"`).

## 2. CLI developer surface

Every CLI command supports `--json` for machine-readable output (JSON errors on
stderr with stable `code` and `exit_code`). Two commands expose the format
specification to tooling:

```powershell
# Format/spec inventory (spec version, schema versions, plugin ABI, schema list)
diag-harbor spec --json

# Print a bundled JSON Schema (bundle, event, finding, manifest, collection, or all)
diag-harbor schema collection
diag-harbor schema all --json

# Draft or create a tracker issue from a bundle (tokens come from environment variables)
diag-harbor issue bundle.zip --target github --repo acme/app --json
diag-harbor issue --collect support-bundle.zip --target jira --project OPS --create

# Self-hosted diagnostic center client (server URL and bearer token from environment)
diag-harbor center health
diag-harbor center push bundle.zip --name web-01
diag-harbor center analyze bnd-0123456789abcdef bnd-fedcba9876543210 --json
```

Exit codes are stable: `2` usage (clap), `3` not found / IO, `4` archive /
security / limit, `5` format / parse / schema / adapter, `6` verification, `7`
export, `8` database, `10` other, `130` cancelled.

## 3. Writing an adapter plugin

Two paths are supported (full contract in [ADAPTER_SDK.md](ADAPTER_SDK.md)):

1. **Native adapter crate** — implement `DiagnosticAdapter` and register it
   with `AdapterRegistry::register`. The reference implementation is
   `crates/diag-adapter-example`.
2. **Sandboxed WebAssembly plugin (ABI v1)** — implement `diag_plugin_sdk::Plugin`
   and emit the exports with `export_plugin!`. The reference guest plugin is
   `crates/diag-plugin-example` (toy Acme WASM capsule format):

```powershell
rustup target add wasm32-unknown-unknown
cargo build -p diag-plugin-example --target wasm32-unknown-unknown --release
diag-harbor --plugin target/wasm32-unknown-unknown/release/diag_plugin_example.wasm adapters
```

Sign and verify plugins with Ed25519, and optionally refuse unsigned plugins:

```powershell
diag-harbor keygen plugin-key.json
diag-harbor plugin-sign plugin.wasm --sign-key plugin-key.json
diag-harbor plugin-verify plugin.wasm --signature plugin.wasm.sig.json --public-key plugin-key.json
diag-harbor --require-plugin-signature --plugin plugin.wasm --plugin-signature plugin.wasm.sig.json --plugin-public-key plugin-key.json inspect bundle.zip
```

## 4. Formats and schemas

| Format | Schema file | Print with |
| --- | --- | --- |
| Unified Diagnostic IR | `schemas/diagnostic-bundle.schema.json` | `diag-harbor schema bundle` |
| Diagnostic event | `schemas/diagnostic-event.schema.json` | `diag-harbor schema event` |
| Diagnostic finding | `schemas/diagnostic-finding.schema.json` | `diag-harbor schema finding` |
| Evidence manifest | `schemas/manifest.schema.json` | `diag-harbor schema manifest` |
| DiagHarbor Collection | `schemas/collection.schema.json` | `diag-harbor schema collection` |

Normative rules, versioning and conformance are in
[SPECIFICATION.md](SPECIFICATION.md).
