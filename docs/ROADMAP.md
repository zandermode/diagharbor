# Roadmap

This roadmap tracks independently verifiable work packages. Status legend: **Done** (implemented and covered by tests), **Partial** (implemented with documented gaps), **Planned** (not implemented).

## Product roadmap stages

The four product stages from the original plan map onto this roadmap as follows:

| Stage | Scope | Status |
| --- | --- | --- |
| 1. Diagnostic tool | Cross-platform CLI, system collection, log redaction, diagnostic bundle export | **Done** — `diag-harbor` CLI (inspect, search, timeline, diff, verify, export, …), system collection `diag-collect` + `diag-harbor collect` (v0.6.0), `diag-redact` default redaction, offline HTML/Markdown/JSON reports |
| 2. Open standard | Diagnostic bundle format specification, plugin SDK, developer API | **Done** — versioned [SPECIFICATION.md](SPECIFICATION.md) v1.0 (IR, DiagHarbor Collection, manifest, report, plugin ABI), JSON Schemas incl. `collection.schema.json` (`diag-harbor spec` / `schema`), guest plugin SDK `diag-plugin-sdk` + reference guest plugin `diag-plugin-example`, `plugin-verify` / `--require-plugin-signature`, stable developer API facade crate `diagharbor` ([DEVELOPER_API.md](DEVELOPER_API.md)) (v0.7.0) |
| 3. Developer ecosystem | GitHub Issues, GitLab, Jira integrations; one-click diagnostic bundles from third-party apps | **Done** — `diag-issue` crate + `diag-harbor issue` (redacted Markdown drafts, `--create` via GitHub/GitLab/Jira HTTP APIs with env-only tokens, `--collect` one-click bundles, `--out` draft JSON), `diagharbor::issue` facade (`submit`, `collect_and_submit`), [INTEGRATIONS.md](INTEGRATIONS.md) (v0.8.0) |
| 4. Team infrastructure | Self-hosted diagnostic center, team permissions, bundle management and fault analysis | **Done** — `diag-center` crate + `diagharbor-center` server (`serve`, `token`, `add-user`, `hash-token`), HTTP API v1 (health, users, bundle upload/list/show/report/timeline/search/download/delete, multi-bundle `analyze`), roles `admin`/`member`/`viewer` with SHA-256-hashed bearer tokens, `diag-harbor center ...` client commands, [CENTER.md](CENTER.md) (v0.9.0) |

## Phase 0 — Foundation & architecture · Done

- [x] Audit toolchain and workspace layout (Rust workspace, Tauri standalone workspace)
- [x] Split into small crates with explicit responsibilities
- [x] Error taxonomy with stable codes and exit codes (`diag-core`)
- [x] Formatting, clippy and test baseline
- [x] Architecture and data model documentation

## Phase 1 — Universal Import · Done

- [x] Content-based archive detection: ZIP, 7z, TAR, TAR.GZ, TAR.XZ, directory
- [x] Streaming, read-only `ArchiveReader` (`entries`, `entry`, `read_entry`, `read_range`, `source_hash`)
- [x] Name validation: traversal, absolute paths, drive/UNC, control chars, duplicates rejected; non-portable names (ADS-like colons, `< > " | ? *`, reserved device names, trailing dots/spaces) percent-encoded into safe portable keys (real Linux bundles import without weakening path safety)
- [x] Symlink/hardlink/FIFO/device classification; never followed or read
- [x] Resource limits: entry count, entry size, total uncompressed, compression ratio, nesting depth, range length
- [x] Cooperative cancellation (`Arc<AtomicBool>`)
- [x] Import progress stages (`Opening`, `Detecting`, `Parsing`, `Analyzing`, `Validating`, `Completed`)
- [x] Adversarial archive test suite (19 tests)

## Phase 2 — Adapter system · Done (three adapters Beta)

- [x] `DiagnosticAdapter` trait and `AdapterRegistry` with confidence selection
- [x] Explicit unsupported-version rejection (`E_UNSUPPORTED_FORMAT`)
- [x] Generic Archive fallback with no invented vendor fields
- [x] SOSReport adapter (`stable`)
- [x] SUSE supportconfig adapter (`beta`, supportutils 3.x, verified against `openSUSE/supportutils` source)
- [x] Replicated Troubleshoot Support Bundle adapter (`stable`)
- [x] DevDiag Capsule adapter (`beta`, capsule schema 0.1)
- [x] ReproPack adapter (`beta`, schema_version 1)
- [x] DiagHarbor Collection adapter (`diagharbor-collect`, `stable`, schema_version 1.0 — bundles produced by `diag-harbor collect`, v0.6.0)
- [x] Upstream research and source references in module docs
- [x] Synthetic fixtures for every adapter; end-to-end adapter tests
- [x] Adapter SDK documentation and reference adapter crate (`diag-adapter-example`)
- [x] `AdapterRegistry::register` for third-party adapters
- [x] Sandboxed WebAssembly plugin runtime (`diag-adapter-wasm`, ABI v1, `wasmi`), CLI `--plugin` / `plugin-sign` / `--plugin-signature` / `--plugin-public-key` loading and desktop plugin loading (Settings page; persisted records re-validated at start-up; optional detached signatures; hard wall-clock deadline in CLI/desktop via helper runner subprocess, soft worker-thread fallback for library embedders)

## Phase 3 — Unified Diagnostic IR · Done

- [x] `DiagnosticBundle` with metadata, source, host, OS, hardware, runtime, packages, services, containers, processes, network, files, logs, events, findings, evidence
- [x] Provenance (`EvidenceRef`: path, line, column, byte offset, note)
- [x] `Fact<T>` Observed / Inferred / Unknown separation
- [x] `TrustState`, `ParseStatus`, `AuthenticityStatus`
- [x] JSON Schema Draft 2020-12 files and runtime validation
- [x] Schema version compatibility checks
- [x] Bundle validation inside the import pipeline

## Phase 4 — Analysis modules · Done

- [x] Unified Explorer backend: file inventory, chunked reads, UTF-8/UTF-16 decoding with error flags, binary hex preview, JSON/YAML/TOML formatting
- [x] Streaming content/log search (literal, regex, case, context, path/ext filters, max hits) and path search
- [x] Timeline: UTC normalisation only for explicit zones, raw timestamp preserved, undated kept separate, filters, context windows
- [x] Bundle diff: system, runtime, packages, services, containers, network, files, log files, event counts, per-source counts, line diffs, `unknown` state, no forced matching
- [x] Evidence & integrity: SHA-256 manifest, verification report, integrity ≠ authenticity
- [x] Redaction: 11 built-in categories, custom rules, whitelist, preview, idempotent
- [x] Report generator: offline HTML (inline CSS, CSP, escaping), Markdown, JSON; optional diff and verification; overwrite/input protection
- [x] Report templates (`standard` / `executive` / `minimal`) and optional branding (organization, footer, validated accent colour) in core, CLI and desktop Reports page
- [x] Signed manifests: Ed25519 detached signature over exact manifest bytes, key generation, `verify --signature --public-key`; `signed_trusted` only when integrity passes, signature is valid and the expected key matches (core + CLI + desktop Evidence page for key generation, signing, local pinned trusted keys and verification; local keys, not PKI; optional Argon2id + AES-256-GCM passphrase protection)
- [x] Bundle merge / cross-host correlation (`diag-merge`): merged UTC timeline, per-host findings, anchor-based correlation clusters, undated events kept separate (core + CLI + desktop Merge page)
- [x] Local analysis notebooks (`diag-notebook`, store schema v3): declarative saved queries (search, timeline, findings filters) run deterministically against a bundle (core + store + CLI + desktop Notebooks page)
- [x] Nested archive inspection: in-memory readers for nested ZIP/7z/TAR/TAR.GZ/TAR.XZ with depth/total/size budgets, never extracted (core + CLI `nested` + desktop Nested page)
- [x] SQLite store for bundles, reports, settings and notebooks (schema v3)

## Phase 5 — CLI · Done

- [x] `diag-harbor --version/--help`
- [x] `inspect`, `files`, `search`, `timeline`, `diff`, `manifest`, `verify`, `export`, `collect`, `spec`, `schema`, `plugin-verify`, `adapters`, `keygen`, `plugin-sign`, `merge`, `nested`, `notebook` (`add` / `list` / `run` / `delete`)
- [x] `collect` (v0.6.0): local, read-only system collection into a DiagHarbor Collection (directory or `.zip`) — host/OS/hardware facts, processes, network interfaces and DNS, `--log` / `--system-logs` tail capture (`--max-log-bytes`), default redaction (`--no-redact`), overwrite protection (`--force`), `--json` summary, localized help/output; the output imports back through the `diagharbor-collect` adapter
- [x] `manifest --sign-key [--signature-out]`, `verify --signature [--public-key]`, `export --template --organization --footer --accent`, global `--archive-passphrase-env`, `--plugin-signature` / `--plugin-public-key`, `keygen` / `manifest --passphrase-env`
- [x] `--json` for every command; JSON errors on stderr
- [x] Stable exit codes (2 usage, 3 not found/IO, 4 archive/security/limit, 5 format/parse/schema/adapter, 6 verification, 7 export, 8 database, 10 other, 130 cancelled)
- [x] Unified stderr logging with `-v`/`-vv`
- [x] Overwrite and input protection (bundles, manifests, signatures, keys)
- [x] CLI localization: `--lang en|zh-CN` and `DIAGHARBOR_LANG` localize help text, clap usage/errors and human-readable output (English remains the default; JSON keys and machine values stay stable)
- [x] CLI integration test suite (19 tests)

## Phase 6 — Desktop app, hardening, docs, CI · Done (Windows verified locally; Linux/macOS CI builds + headless smoke test; Linux GUI E2E in CI)

- [x] Tauri 2 backend with 42 commands, progress events, cancellation, async heavy commands; 5 backend unit tests
- [x] Headless desktop smoke test (`diagharbor-desktop --smoke-test`) exercising adapter registry, import, Markdown/HTML report rendering, SQLite store and zh-CN error localization without a window; run in CI on Windows, Linux and macOS
- [x] React 19 + TypeScript strict + Tailwind UI with 12 pages: Dashboard, Import (optional archive passphrase), Explorer, Timeline, Compare, Findings, Nested (in-memory nested archive inspection), Merge (cross-host timeline and clusters, paged previews), Notebooks (saved deterministic queries), Reports (templates and branding), Evidence (manifest preview/save, key generation, signing, pinned trusted keys and verification), Settings (WASM plugin loading/removal with optional signature verification)
- [x] Incremental re-import / update detection: source fingerprint (size, mtime and SHA-256 content hash; directory trees hashed over relative path, size and content) stored on import, `check_bundle_updates` reports changed/missing sources and the Dashboard offers re-import in place without duplicating records
- [x] Injection-safe code viewer and diff viewer
- [x] Strict CSP, minimal capabilities, sandboxed HTML report preview
- [x] Icon generation script (pure Node PNG/ICO)
- [x] Frontend lint, typecheck and production build passing; route-level code splitting (`React.lazy` + `Suspense`) and a lazy-loaded Simplified-Chinese dictionary chunk
- [x] Cross-crate pipeline and security tests
- [x] Documentation set (README, ARCHITECTURE, DATA_MODEL, FORMAT_SUPPORT, ADAPTER_SDK, SECURITY, LOCALIZATION, TESTING, ROADMAP, CONTRIBUTING, CHANGELOG, LICENSE)
- [x] GitHub Actions CI (Rust checks, frontend checks, multi-OS builds, headless desktop smoke test, Linux GUI E2E under xvfb)
- [x] Windows NSIS installer build configuration (`npm run tauri build -- --bundles nsis`)

## Phase 7 — Open standard (v0.7.0) · Done

- [x] Normative format specification v1.0 (`docs/SPECIFICATION.md`): version inventory, versioning and compatibility rules, Unified Diagnostic IR trust/provenance rules, DiagHarbor Collection v1 layout and manifest, redaction-claim semantics, evidence manifest, report documents, adapter/plugin contracts, conformance
- [x] `schemas/collection.schema.json` bundled as `diag_schema::SchemaKind::Collection` (`validate_collection_value`); generated `collection.json` is validated against it in `diag-collect` tests
- [x] `diag-harbor spec [--json]` prints the version inventory (`spec_version`, IR/collection schema versions, adapter API, plugin ABI, report format, bundled schemas); `diag-harbor schema [NAME|all]` prints any bundled JSON Schema
- [x] Guest-side WebAssembly plugin SDK `crates/diag-plugin-sdk` (typed ABI v1 request/response documents, `Plugin` trait, `handle_request`, `export_plugin!` macro; depends only on serde/serde_json)
- [x] Reference guest plugin `crates/diag-plugin-example` (toy Acme WASM capsule) that builds for `wasm32-unknown-unknown` with zero host imports and loads in the real sandboxed runtime
- [x] Plugin signature policy: `diag-harbor plugin-verify <WASM> --signature --public-key` (exit 6 on failure) and global `--require-plugin-signature` to reject unsigned plugins
- [x] Stable developer API facade crate `crates/diagharbor` (`API_VERSION` 1.0): `open_bundle*`, `search_bundle`, `build_timeline`, `compare_bundles`, `merge_bundles`, `report::render`, `collect::*`, `analysis::*`, `adapters::*`; documented in `docs/DEVELOPER_API.md`

## Phase 8 — Developer ecosystem (v0.8.0) · Done

- [x] `diag-issue` crate: `render_issue_draft` builds a redacted Markdown issue draft (summary table, severity-ordered findings with evidence and recommendations, limitations, provenance footer) with tracker-specific endpoint and JSON payload for GitHub Issues, GitLab Issues and Jira
- [x] `create_issue` submits the draft through the tracker HTTP API (GitHub Bearer + API version header, GitLab `PRIVATE-TOKEN`, Jira Basic auth) with connect/total timeouts and stable error mapping (401/403 → `E_OTHER`, 404 → `E_NOT_FOUND`, 400/422 → `E_PARSE`)
- [x] Credentials from environment variables only (`GITHUB_TOKEN`/`GH_TOKEN`, `GITLAB_TOKEN`, `JIRA_TOKEN` + `JIRA_EMAIL`, optional `--token-env VAR`, `JIRA_BASE_URL`); tokens are never accepted on argv
- [x] `diag-harbor issue [BUNDLE]` CLI command: `--target`, `--repo`, `--project`, `--jira-base`, `--api-base`, `--title`, `--label`, `--issue-type`, `--note`, `--no-redact`, `--max-findings`, `--create`, `--token-env`, `--out`, `--force`, `--json`, localized help/output
- [x] One-click diagnostic bundle generation from third-party apps: `issue --collect OUT` collects the local system into a DiagHarbor Collection, then drafts from it; `diagharbor::issue::collect_and_submit` / `submit` / `draft_from_path` expose the same flow to Rust applications
- [x] Tests: `diag-issue` unit tests plus integration tests against a local `TcpListener` mock tracker (exact request line, auth headers, payloads, response parsing, error mapping); CLI integration tests for drafts, `--create`, `--out`, `--collect` and invalid invocations; facade tests
- [x] Documentation: `docs/INTEGRATIONS.md`, DEVELOPER_API / ARCHITECTURE / LOCALIZATION / TESTING updates, README (English and Chinese)

## Phase 9 — Team infrastructure (v0.9.0) · Done

- [x] `diag-center` crate: `CenterConfig`, `CenterServer` (`bind`, `local_addr`, `serve`, `spawn`), `UsersFile` (offline user store with SHA-256 token hashes), `Role` (`admin`/`member`/`viewer`), `hash_token`/`generate_token`/`new_token`, `BundleRecord`, `CenterClient`, `CENTER_API_VERSION = "1.0"`
- [x] Self-hosted HTTP server `diagharbor-center` (minimal HTTP/1.1 on `std::net::TcpListener`, default bind `127.0.0.1:8787`, 64 KiB header limit, `Content-Length` bodies with `Expect: 100-continue`, 60 s timeouts): `GET /api/v1/health`, `GET /api/v1/me`, user management (`GET`/`POST /api/v1/users`, `DELETE /api/v1/users/{name}`), bundle management (`GET`/`POST /api/v1/bundles`, `GET`/`DELETE /api/v1/bundles/{id}`, `GET .../download`), `GET .../report?format=html|markdown|json&redact=`, `GET .../timeline?limit=`, `GET .../search?q=&regex=&limit=`, `POST /api/v1/analyze`
- [x] Team permissions: bearer tokens (`Authorization: Bearer <token>`, stored only as SHA-256 hashes), bootstrap admin from `DIAGHARBOR_CENTER_TOKEN` on an empty users file, admin-only user management, members upload and delete their own bundles, viewers read-only, last admin protected
- [x] Bundle management: content-addressed ids (`bnd-<sha256[..16]>`), deduplicating uploads, import validation with the standard adapter registry, size and count limits (`--max-bundle-bytes`, `--max-bundles`), index persistence, on-disk layout under `<data-dir>/bundles/<id>/bundle.zip`
- [x] Fault analysis: `POST /api/v1/analyze` merges 1–32 stored bundles through `diag-merge` (cross-host timeline, correlation clusters); stored-bundle `report`, `timeline` and `search` reuse `diag-report`, `diag-timeline` and `diag-search`
- [x] `diag-harbor center` CLI client: `health`, `whoami`, `push`, `list`, `show`, `report`, `timeline`, `search`, `analyze`, `download`, `delete`, `users`, `user-add`, `user-delete`; `--server` / `$DIAGHARBOR_CENTER_URL`, `--token-env` / `$DIAGHARBOR_CENTER_TOKEN`, overwrite-protected outputs, JSON and localized text output
- [x] Server administration commands: `diagharbor-center serve`, `token`, `add-user`, `hash-token`
- [x] Tests: `diag-center` unit tests plus integration tests against a real server on `127.0.0.1:0` (auth, roles, uploads, dedupe, limits, report/timeline/search/download/delete, analyze, persistence across restarts, client validation); CLI integration tests driving a real center through every `center` subcommand
- [x] Documentation: `docs/CENTER.md`, ARCHITECTURE / DEVELOPER_API / LOCALIZATION / TESTING updates, README (English and Chinese), CHANGELOG

## Future work

### Near term

- [x] **Real-bundle validation** — public upstream sample bundles (sosreport test data, Replicated Troubleshoot support bundles) are downloaded and exercised by env-gated tests in `crates/diag-tests/tests/upstream_public_bundles.rs`; the first real sosreport sample exposed colon/backslash sysfs/cgroup paths, fixed by portable percent-encoding. (Partial — supportconfig, DevDiag and ReproPack still need real authorized, redacted vendor bundles.)
- [ ] **Promote Beta adapters** — move supportconfig, DevDiag and ReproPack to `stable` once upstream formats are confirmed stable and broader fixtures exist. (Planned)
- [x] **Property-based tests** — `proptest` suite (`crates/diag-tests/tests/property_based.rs`, 17 tests) for name normalisation, timestamp strictness, redaction idempotency/whitelist, search UTF-8 hit ranges, diff reflexivity/antisymmetry, HTML escaping and arbitrary-byte robustness. (Done)
- [x] **Fuzz harnesses** — `cargo-fuzz` targets added under `fuzz/` (`fuzz_archive`, `fuzz_parser`, `fuzz_redact`) with a detached workspace and `fuzz/README.md`; `.github/workflows/fuzz.yml` runs them weekly (60 s per target by default) and on manual dispatch. (Partial — smoke-run locally with nightly Rust + `cargo-fuzz` (no crash) plus the short weekly CI schedule; still not a substitute for sustained fuzzing.)
- [x] **Chinese language pack** — switchable English / 简体中文 desktop UI (`src/lib/i18n.tsx`, per-area dictionaries under `src/lib/locales/`, lazy-loaded zh-CN chunk, language selector in sidebar and Settings, persisted in `localStorage`), localized backend Rust API errors, findings, adapter names and bundle-derived fields, CLI `--lang zh-CN` / `DIAGHARBOR_LANG` help and human-readable output, plus a 中文简介 in README. (Partial — report templates, producer/third-party finding text, raw bundle content and some low-level Rust/OS/SQLite error details remain English; see [LOCALIZATION.md](LOCALIZATION.md).)
- [x] **Desktop UI automated tests** — Vitest component/unit tests with mocked Tauri IPC (`npm test`, 19 tests) cover the API layer, format helpers, i18n translation/interpolation/fallback, the i18n provider, Settings plugin loading validation and Merge pagination; 5 desktop backend unit tests plus the headless `--smoke-test` (CI on Windows, Linux and macOS); `apps/desktop/e2e/desktop-e2e.mjs` drives the real release build through tauri-driver + msedgedriver on Windows and tauri-driver + WebKitWebDriver under xvfb on Linux CI (import, Dashboard, Findings, Explorer, Settings, Evidence). (Partial — E2E requires an E2E-config build (`npm run build:e2e`), `tauri-driver` and a matching platform WebDriver; macOS has no `tauri-driver` support; Timeline/Compare/Nested/Merge/Notebooks/Reports/plugin UI are not E2E-covered.)
- [x] **Linux and macOS verification** — Linux Rust workspace (fmt, clippy, tests), frontend checks and desktop `.deb`/`.rpm` packages built in Docker (`rust:1.100.1-bookworm`, Node 22.24.0, WebKitGTK 4.1); GitHub Actions runs the Rust workspace tests on Linux, Windows and macOS, the frontend checks on Linux, desktop backend tests + app/dmg/NSIS builds on Windows and macOS, the headless smoke test, and a Linux GUI E2E job under xvfb — the Linux GUI E2E passed on v0.5.2 (run 52452795080), as did Windows/Linux Rust, frontend and desktop builds; macOS CI runners were unavailable on 2026-12-29 (GitHub capacity constraints); v0.5.3 moved macOS CI and Release jobs to `macos-15-intel` and built a universal (`x86_64` + `arm64`) macOS bundle — on the v0.5.3 runs all CI jobs passed (run 52469322782) and the Release uploaded the universal `.dmg` and `.app.tar.gz` (run 52469329994); v0.6.0 passed all 8 CI jobs (run 52483874792) and the Release uploaded all five assets (run 52483884281); v0.7.0 passed all 8 CI jobs (run 52493923320) and its Release uploaded all five assets (run 52493936676); v0.8.0 CI run 52498077583 passed the Windows/Linux Rust, frontend, desktop build and Linux GUI E2E jobs while its macOS CI jobs were cancelled when the v0.9.0 push superseded the run, and the v0.8.0 Release run 52498087872 succeeded on all three platforms; v0.9.0 passed all 8 CI jobs (run 52499187501) and its Release run 52499194501 uploaded all five assets. (Partial — no physical Linux or macOS machine was available here, so neither app has been installed/launched on real desktop hardware; the local Docker script can build `.rpm` but the Release workflow attaches `.deb`/`.AppImage`.)

### Medium term

- [x] **WASM plugin isolation** — runtime-loaded third-party adapters with zero host imports, fresh store per call, fuel/memory/input/output limits, hard 30 s wall-clock deadline in CLI/desktop (helper `diagharbor-plugin-runner` subprocess killed at the deadline; soft worker-thread fallback for library embedders), bounded probe reads, host-side IR sanitisation and schema validation; CLI `--plugin` and desktop Settings page (load/remove, persisted records re-validated at start-up). Guest SDK `diag-plugin-sdk` and reference plugin `diag-plugin-example` (v0.7.0). (Partial — detached Ed25519 plugin signatures can be verified against an expected public key and the CLI can require them with `--require-plugin-signature`; by default unsigned plugins are still accepted and the desktop has no mandatory-signature toggle. See [ADAPTER_SDK.md](ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1).)
- [x] **Nested archive inspection** — in-memory readers for nested ZIP/7z/TAR/TAR.GZ/TAR.XZ with explicit depth/total/size budgets and the same name/symlink/ratio checks; CLI `nested` and desktop Nested page list candidates and preview a bounded file. (Done — core + CLI + desktop.)
- [x] **Encrypted archive support** — AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (content and headers) decrypted in memory with a passphrase (CLI `--archive-passphrase-env`, desktop Import passphrase kept in session memory), including nested archives. (Partial — ZipCrypto is rejected explicitly because the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure; other encrypted containers (RAR, encrypted TAR variants) are unsupported.)
- [x] **More adapters** — SUSE `supportconfig` (supportutils 3.x) added as `beta` from upstream source with synthetic fixtures. (Partial — still planned: `journalctl` bundles, Kubernetes `kubectl cluster-info dump`, Docker `docker save` diagnostics, Windows `Get-ComputerInfo`/`msinfo` bundles; each requires upstream verification first.)
- [x] **Incremental re-import and bundle update detection** — source fingerprint (size, mtime and SHA-256 content hash) stored with each bundle; `check_bundle_updates` reports changed/missing sources; desktop Dashboard offers re-import that replaces the stored bundle in place. (Done — regular files and directory trees content-hashed; desktop-only.)
- [x] **Report templates and branding** — `standard` / `executive` / `minimal` templates plus optional organization name, footer note and validated accent colour; CSP and offline guarantees unchanged. (Done — core, CLI `export --template --organization --footer --accent`, desktop Reports page.)

### Longer term

- [x] **Signed manifests** — detached Ed25519 signature over the exact manifest bytes, key generation (`keygen`), signing (`manifest --sign-key`), verification (`verify --signature --public-key`); `signed_trusted` only when integrity passes, the signature is valid and the expected public key matches the embedded key. (Partial — the desktop Evidence page previews/saves manifests, generates keys, signs, manages local pinned trusted keys and verifies optional signatures; keys are local files, not PKI; optional Argon2id + AES-256-GCM passphrase protection; a valid signature without a supplied or pinned expected key stays `not_verified`.)
- [x] **Bundle merge / cross-host correlation** — `diag-merge` merges multiple bundles into one UTC timeline with per-host labels and anchor-based correlation clusters (flagging cross-host groups), without forcing a single origin. (Done — core + CLI `merge` + desktop Merge page.)
- [x] **Local analysis notebooks** — declarative, deterministic queries (search, timeline, findings filters) saved in the local SQLite store (schema v3) and run against a bundle; no scripts are executed. (Done — core + store + CLI `notebook` + desktop Notebooks page.)
