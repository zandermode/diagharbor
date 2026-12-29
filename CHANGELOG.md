# Changelog

All notable changes to DiagHarbor are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [0.9.0] — 2026-12-29

Team infrastructure — the fourth stage of the product roadmap: a self-hosted diagnostic center with team permissions, bundle management and cross-host fault analysis.

### Added

- **Diagnostic center crate `diag-center`** (`CENTER_API_VERSION = "1.0"`) — `CenterConfig` (bind address, data directory, users file, bootstrap token, upload size/count limits; defaults `127.0.0.1:8787`, 512 MiB, 500 bundles), `CenterServer` (`bind`, `local_addr`, `serve`, `spawn`), `CenterClient` (health, me, list, show, push, delete, report, timeline, search, download, analyze, users, create_user, delete_user), `Role` (`admin`/`member`/`viewer`), `User`/`UsersFile` (offline `load`/`save`/`upsert`/`remove`/`find_by_token_hash`/`admin_count`), `BundleRecord`, `hash_token`/`generate_token`/`new_token` (SHA-256 token hashes, 64-hex random tokens).
- **Self-hosted server `diagharbor-center`** — minimal HTTP/1.1 server on `std::net::TcpListener` (one thread per connection, 60 s timeouts, 64 KiB header limit, `Content-Length` bodies with `Expect: 100-continue`). Endpoints under `/api/v1`: `GET /health` (no auth), `GET /me`, `GET`/`POST /users`, `DELETE /users/{name}`, `GET`/`POST /bundles` (raw archive upload with `?name=`, content-addressed ids `bnd-<sha256[..16]>`, deduplicating duplicates), `GET`/`DELETE /bundles/{id}`, `GET /bundles/{id}/report?format=html|markdown|json&redact=`, `GET /bundles/{id}/timeline?limit=`, `GET /bundles/{id}/search?q=&regex=&limit=`, `GET /bundles/{id}/download`, `POST /analyze` (1–32 unique bundle ids merged with `diag-merge`). JSON error envelope `{"ok":false,"error":{"code","message"}}` with `E_PARSE`, `E_UNAUTHORIZED`, `E_FORBIDDEN`, `E_NOT_FOUND`, `E_CONFLICT`, `E_LIMIT`, `E_IO` and importer codes.
- **Team permissions** — `Authorization: Bearer <token>` with SHA-256 hash lookup; bootstrap admin created from `DIAGHARBOR_CENTER_TOKEN` when the users file is empty; admin-only user management; members upload bundles and delete their own uploads; viewers are read-only; the last admin cannot be removed (409).
- **Bundle management and fault analysis** — uploads are written to a temp file, imported and validated with the standard adapter registry, then moved to `<data-dir>/bundles/<id>/bundle.zip` and recorded in `index.json`; `report`, `timeline`, `search` and `analyze` reopen stored bundles on demand; deleting a bundle removes its directory and index entry.
- **`diagharbor-center` binary** — `serve` (`--bind`, `--data-dir`, `--users`, `--bootstrap-token-env`, `--max-bundle-bytes`, `--max-bundles`), `token`, `add-user` (offline user management, generates and prints a token once when `--token-env` is omitted), `hash-token`.
- **`diag-harbor center` CLI client** — `health`, `whoami`, `push`, `list`, `show`, `report`, `timeline`, `search`, `analyze`, `download`, `delete`, `users`, `user-add`, `user-delete`; server URL from `--server` or `$DIAGHARBOR_CENTER_URL`, bearer token from `--token-env` (default `DIAGHARBOR_CENTER_TOKEN`); overwrite-protected `--output` files (exit 7); `--json` output and localized text output (English / 简体中文).
- **Documentation** — `docs/CENTER.md` (quick start, roles and permissions, CLI client, server binary, HTTP API v1, storage layout, Rust library, security notes, testing); ARCHITECTURE, DEVELOPER_API, LOCALIZATION, ROADMAP (stage 4 → Done, Phase 9), TESTING and FORMAT_SUPPORT updated; README (English and Chinese) updated.
- **Tests** — `diag-center` 4 unit tests + 6 integration tests against a real server on `127.0.0.1:0` (health/auth/users, upload/list/show/report/timeline/search/download/delete, role permissions, multi-bundle analysis and persistence across restart, oversized/invalid/excess upload rejection, client validation); CLI integration tests driving a real center through every `center` subcommand (JSON/text output, roles, error exit codes, overwrite protection, URL/token validation).
- **Verified locally and in CI** — Windows 11 x64: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (297 passed, 0 failed, 4 ignored) and a `diagharbor-center` binary smoke test (`token`, `add-user`, `hash-token`). v0.9.0 CI run 52499187501 passed all 8 jobs (Rust on `ubuntu-latest`, `windows-latest` and `macos-15-intel`; Desktop build on `ubuntu-22.04`, `windows-latest` and `macos-15-intel`; Linux GUI E2E; Frontend). The v0.9.0 Release run 52499194501 succeeded on all three platforms and uploaded `DiagHarbor_0.9.0_x64-setup.exe`, `DiagHarbor_0.9.0_amd64.deb`, `DiagHarbor_0.9.0_amd64.AppImage`, `DiagHarbor_0.9.0_universal.dmg` and `DiagHarbor_universal.app.tar.gz`.

### Changed

- **Version metadata** bumped to **0.9.0** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, both `Cargo.lock` files, `docs/FORMAT_SUPPORT.md`).

## [0.8.0] — 2026-12-29

Developer ecosystem — the third stage of the product roadmap: GitHub Issues, GitLab and Jira integrations, plus one-click diagnostic bundles from third-party applications.

### Added

- **Issue tracker crate `diag-issue`** (`ISSUE_DRAFT_VERSION = "1.0"`) — `render_issue_draft` turns a `DiagnosticBundle` into a redacted Markdown issue draft (summary table with trust states, severity-ordered findings with rule/category/evidence/recommendation, limitations, provenance footer) with tracker-specific endpoint and JSON payload for GitHub Issues, GitLab Issues and Jira; `create_issue` POSTs the payload through the tracker HTTP API (GitHub Bearer + `X-GitHub-Api-Version`, GitLab `PRIVATE-TOKEN` with percent-encoded project path, Jira Basic auth) with 15 s connect / 60 s total timeouts and stable error mapping (401/403 → `E_OTHER`, 404 → `E_NOT_FOUND`, 400/422 → `E_PARSE`); credentials come from environment variables only (`GITHUB_TOKEN`/`GH_TOKEN`, `GITLAB_TOKEN`, `JIRA_TOKEN` + `JIRA_EMAIL`, optional custom variable, `JIRA_BASE_URL`).
- **`diag-harbor issue [BUNDLE]`** — drafts or creates an issue for GitHub, GitLab or Jira: `--target`, `--repo`, `--project`, `--jira-base`, `--api-base`, `--title`, `--label` (repeatable), `--issue-type`, `--note`, `--no-redact`, `--max-findings`, `--create`, `--token-env`, `--out FILE` (draft JSON, overwrite-protected), `--force`, `--json`. Default redaction is applied to the title and body; tokens are never accepted on argv. Help and human-readable output are localized (English / 简体中文).
- **One-click diagnostic bundles** — `issue --collect OUT` collects the local system into a DiagHarbor Collection (directory or `.zip`) with the same `--log` / `--system-logs` / `--max-log-bytes` / `--no-redact` / `--force` controls as `collect`, then opens that collection through the `diagharbor-collect` adapter and drafts from it.
- **Developer facade `diagharbor::issue`** — re-exports the `diag-issue` types and adds `draft_from_path`, `submit` and `collect_and_submit` (one-click collect + draft + optional create) for third-party Rust applications.
- **Documentation** — `docs/INTEGRATIONS.md` (targets, options, draft content, credentials, payloads, error mapping, one-click flow, testing); DEVELOPER_API, ARCHITECTURE, LOCALIZATION and ROADMAP (stage 3 → Done, Phase 8) updated; README (English and Chinese) updated.
- **Tests** — `diag-issue` 6 unit tests + 6 integration tests against a local `TcpListener` mock tracker (request line, auth headers, payloads, response parsing, HTTP error mapping, credential validation); CLI integration tests for GitHub/GitLab/Jira drafts, `--create` with mock server, `--out`, `--collect` and invalid invocations; facade test for `issue::submit` / `collect_and_submit`.
- **Verified locally and in CI** — Windows 11 x64: fmt, clippy `-D warnings` and `cargo test --workspace` (284 passed, 0 failed, 4 ignored). v0.8.0 CI run 52498077583 passed `Rust (ubuntu-latest)`, `Rust (windows-latest)`, `Desktop build (ubuntu-22.04)`, `Desktop build (windows-latest)`, `Desktop GUI E2E (Linux, xvfb)` and `Frontend`; the macOS jobs were cancelled because the v0.9.0 push to `main` superseded the run (`concurrency: cancel-in-progress`). The v0.8.0 Release run 52498087872 succeeded on all three platforms, including `Build and publish (macos-15-intel)`, and uploaded `DiagHarbor_0.8.0_x64-setup.exe`, `DiagHarbor_0.8.0_amd64.deb`, `DiagHarbor_0.8.0_amd64.AppImage`, `DiagHarbor_0.8.0_universal.dmg` and `DiagHarbor_universal.app.tar.gz`; the macOS Rust tests for the v0.8.0 code are covered by the v0.9.0 CI run 52499187501 on the superset commit `44aedd3`.

### Fixed

- **CLI stack overflow on Windows debug builds** — the full clap command tree overflowed the 1 MiB default main-thread stack once every subcommand was registered; `diag-harbor` now parses and runs on a worker thread with a 32 MiB stack.
- **`IssueTarget` JSON names** — serialized as `github`, `gitlab` and `jira` (explicit serde renames instead of `snake_case`, which produced `git_hub`).

### Changed

- **Version metadata** bumped to **0.8.0** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, both `Cargo.lock` files, `docs/FORMAT_SUPPORT.md`).

## [0.7.0] — 2026-12-29

Open standard — the second stage of the product roadmap: versioned format specification, plugin SDK and stable developer API.

### Added

- **Format specification v1.0** (`docs/SPECIFICATION.md`, `diag_core::SPEC_VERSION = "1.0"`) — normative specification of the DiagHarbor formats: version inventory, versioning and compatibility rules (IR major/minor rejection, collection schema, plugin ABI, adapter identity, report format), Unified Diagnostic IR trust/provenance rules, DiagHarbor Collection v1 layout and manifest, producer-reported redaction-claim semantics, evidence manifest, report documents, adapter/plugin contracts and conformance requirements.
- **Collection JSON Schema** (`schemas/collection.schema.json`) — bundled as `diag_schema::SchemaKind::Collection` with `validate_collection_value`; `diag_schema::SchemaKind::all()` / `parse()` enumerate and resolve the five bundled schemas; generated `collection.json` is validated against the schema in `diag-collect` tests.
- **`diag-harbor spec` and `diag-harbor schema`** — `spec [--json]` prints the version inventory (`spec_version`, IR schema, collection schema, adapter API, plugin ABI, report format, bundled schema names); `schema [NAME|all]` prints a bundled JSON Schema or all of them as a JSON object (localized help).
- **Guest WebAssembly plugin SDK** (`crates/diag-plugin-sdk`) — typed ABI v1 request/response documents (`FileEntry`, `FileContent`, `DetectRequest`, `ParseRequest`, `InfoResponse`, `DetectResponse`, `PluginStatus`), the `Plugin` trait, `handle_request` dispatcher and the `export_plugin!` macro that emits `diagharbor_abi_version` / `diagharbor_alloc` / `diagharbor_run` on `wasm32` targets; depends only on `serde` and `serde_json` so plugins have zero host imports.
- **Reference guest plugin** (`crates/diag-plugin-example`) — toy Acme WASM capsule format (`acme-wasm.json` at the archive root); builds for `wasm32-unknown-unknown` (~190 KB, no imports) and imports through the real sandboxed runtime (`--plugin`), returning a schema-valid IR bundle with a finding. Host-target unit tests cover info/detect/parse and schema validation.
- **Plugin signature policy** — `diag-harbor plugin-verify <WASM> --signature <JSON> --public-key <KEY>` verifies a detached Ed25519 signature over the exact module bytes without loading it (exit 0 valid, exit 6 invalid/key mismatch/malformed, exit 3 missing file; `--json` output); global `--require-plugin-signature` rejects any `--plugin` that is not verified by `--plugin-signature` + `--plugin-public-key` (exit 5).
- **Developer API facade crate** (`crates/diagharbor`, `API_VERSION = "1.0"`) — stable curated API: `open_bundle`, `open_bundle_with_options`, `open_bundle_with_registry`, `search_bundle`, `build_timeline`, `compare_bundles`, `merge_bundles`, `report::render` (`ReportRequest` / `ReportFormat`, redaction on by default), `collect::*`, `analysis::*`, `adapters::*`; documented in `docs/DEVELOPER_API.md`.
- **Documentation** — `docs/SPECIFICATION.md`, `docs/DEVELOPER_API.md`; `docs/ADAPTER_SDK.md` guest SDK / signature-policy sections; README (English and Chinese) and ROADMAP (stage 2 → Done, Phase 7) updated.
- **Tests** — `diag-plugin-sdk` (6 unit tests), `diag-plugin-example` (5 unit tests), `diagharbor` (2 integration tests + 1 doctest), `diag-schema` collection schema tests, CLI integration tests for `spec`, `schema`, `plugin-verify` and `--require-plugin-signature`.
- **Version metadata** bumped to **0.7.0** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, both `Cargo.lock` files, `docs/FORMAT_SUPPORT.md`).
- **Verified locally and in CI** — Windows 11 x64: fmt, clippy `-D warnings` and `cargo test --workspace` (267 passed, 0 failed, 4 ignored). v0.7.0 CI run 52493923320 passed all 8 jobs (Rust on `ubuntu-latest`, `windows-latest` and `macos-15-intel`; Desktop build on `ubuntu-22.04`, `windows-latest` and `macos-15-intel`; Linux GUI E2E; Frontend). The v0.7.0 Release run 52493936676 succeeded on all three platforms and uploaded `DiagHarbor_0.7.0_x64-setup.exe`, `DiagHarbor_0.7.0_amd64.deb`, `DiagHarbor_0.7.0_amd64.AppImage`, `DiagHarbor_0.7.0_universal.dmg` and `DiagHarbor_universal.app.tar.gz`.

## [0.6.0] — 2026-12-29

Local system collection (`diag-harbor collect`) — the first stage of the product roadmap.

### Added

- **System collection (`diag-collect`, `diag-harbor collect`)** — new workspace crate `diag-collect` that collects local system information into a **DiagHarbor Collection** (directory or `.zip`): `collection.json` (schema `1.0`, `collector.name = "diagharbor-collect"`) plus raw evidence files `host/host.txt`, `host/os-release.txt`, `host/uname.txt`, `host/hardware.txt`, `processes/processes.txt`, `network/interfaces.txt` and `logs/<name>`. Strictly local and read-only: well-known system files and a small fixed set of read-only commands (`uname`, `ps`/`tasklist`, `ip`/`ifconfig`/`ipconfig`, `sysctl`/`sw_vers`/`ver`, `/proc` files) bounded by a 5 s timeout and 512 KiB per command; nothing is uploaded. Facts recorded: hostname, OS name/version/id/kernel/architecture/pretty name, timezone, uptime and boot time, CPU model/count, memory, processes (pid, ppid, user, command), network interfaces (addresses, MAC, state) and DNS servers, per-collector status/notes (`ok` / `partial` / `unavailable`), and per-file size and SHA-256. Windows console output in the system ANSI code page (for example GBK on Chinese Windows) is decoded via `MultiByteToWideChar`.
- **Redaction by default** — every collected file and the manifest are passed through `diag-redact` (11 built-in categories, `[REDACTED:<category>]` placeholders) before anything is written; the manifest records `redaction.applied` and the categories as a producer claim, and the CLI summary reports the number of redactions. `--no-redact` disables the pass.
- **Log capture** — `--log <FILE>` (repeatable) includes log files, keeping the last `--max-log-bytes` bytes (default 4 MiB); `--system-logs` also includes well-known system logs where present (`/var/log/syslog`, `/var/log/messages`, `/var/log/kern.log` on Linux; `/var/log/system.log` on macOS). A missing explicit `--log` file is an error (exit code 3).
- **`diag-harbor collect` CLI command** — `collect --output <DIR|FILE.zip> [--log FILE]... [--system-logs] [--max-log-bytes N] [--no-redact] [--force]`; refuses to overwrite an existing output unless `--force` (exit code 7); `--json` prints `{ok, output, format, schema_version, collected_at, files, redaction:{applied,redactions}, collectors}`; text output and `--lang zh-CN` help are localized.
- **`diagharbor-collect` adapter (`diag-adapters::collect`)** — detects a collection by `collection.json` (`collector.name = diagharbor-collect`, `schema_version`, `collected_at`, `files[]`), supports schema `1.0` and rejects other versions explicitly (`E_UNSUPPORTED_FORMAT`). Parses the manifest into the Unified IR (host, OS, hardware, processes, network, runtime `diagharbor-collect`, logs/events via `collect_logs`) and records the producer-reported redaction claim as a note and limitation. Registered between `repropack` and `generic`. The desktop `list_adapters` command and adapter badge recognize the new adapter; the Chinese display name is `DiagHarbor 采集包`.
- **Localization** — Chinese catalog entries for the new CLI help/messages and for the adapter limitations/notes in `diag-core::i18n`.
- **Tests** — `diag-collect` unit tests (redacted log, directory + ZIP roundtrip, overwrite protection, missing log error, output decoding), `diag-adapters` collection adapter tests (directory, ZIP, unsupported schema version) and a CLI integration test (`collect` directory/ZIP, redaction on/off, overwrite protection, missing log, `inspect` roundtrip).
- **Version metadata** bumped to **0.6.0** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, both `Cargo.lock` files, `docs/FORMAT_SUPPORT.md`).
- **Verified locally** — `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace` (252 passed, 0 failed, 3 env-gated ignored) on Windows 11 x64, plus a manual `diag-harbor collect` run (directory and `.zip` output, redacted log tail, `inspect` roundtrip, zh-CN help).
- **Verified in CI** — the first v0.6.0 CI run 52483403707 failed `Rust (ubuntu-latest)` because `POWERSHELL_TIMEOUT` is only used by the Windows probes and tripped `-D dead-code` on Linux; fixed in `bdc5a23` (`#[cfg(windows)]`) and the `v0.6.0` tag was moved to that commit. The v0.6.0 CI run 52483874792 then passed all 8 jobs (Rust on `ubuntu-latest`, `windows-latest` and `macos-15-intel`, Desktop build on `ubuntu-22.04`, `windows-latest` and `macos-15-intel`, Linux GUI E2E, Frontend). The v0.6.0 Release run 52483884281 succeeded on all three platforms and uploaded `DiagHarbor_0.6.0_x64-setup.exe`, `DiagHarbor_0.6.0_amd64.deb`, `DiagHarbor_0.6.0_amd64.AppImage`, `DiagHarbor_0.6.0_universal.dmg` and `DiagHarbor_universal.app.tar.gz` to the v0.6.0 GitHub release.

## [0.5.3] — 2026-12-29

Release and CI macOS runner fix.

### Fixed

- **Release workflow macOS runner** — the macOS job in `.github/workflows/release.yml` now runs on `macos-15-intel` and builds a universal (`x86_64` + `arm64`) bundle with `--target universal-apple-darwin --bundles app,dmg` (both Rust targets are added on macOS). GitHub-hosted arm64 `macos-latest` runners were capacity-constrained on 2026-12-29: the v0.5.0–v0.5.2 macOS Release jobs never acquired a runner and were cancelled after 15 minutes (`The job was not acquired by Runner of type hosted even after multiple attempts`), failing the whole Release run even though the Windows and Linux assets had uploaded. The Intel runner pool is not subject to the arm64 capacity notice, and a universal bundle covers both Apple Silicon and Intel Macs.
- **CI macOS jobs** — `.github/workflows/ci.yml` runs the `rust` matrix and `desktop-build` macOS jobs on `macos-15-intel`; `desktop-build` builds the universal macOS bundle and runs the headless smoke test from the target-specific output directory.
- **Version metadata** bumped to **0.5.3** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, `docs/FORMAT_SUPPORT.md`). No application code changed since 0.5.0.
- **Verified in CI** — the v0.5.3 CI run 52469322782 passed all 8 jobs, including `Rust (macos-15-intel)` and `Desktop build (macos-15-intel)` (backend tests, universal macOS app bundle and `--smoke-test`), together with the Windows/Linux Rust, frontend, desktop builds and the Linux GUI E2E. The v0.5.3 Release run 52469329994 succeeded on all three platforms and published `DiagHarbor_0.5.3_x64-setup.exe`, `DiagHarbor_0.5.3_amd64.deb`, `DiagHarbor_0.5.3_amd64.AppImage`, `DiagHarbor_0.5.3_universal.dmg` and `DiagHarbor_universal.app.tar.gz`.

## [0.5.2] — 2026-12-29

Linux GUI E2E fix.

### Fixed

- **Linux E2E native driver path** — `apps/desktop/e2e/desktop-e2e.mjs` now passes the absolute `/usr/bin/WebKitWebDriver` path to `tauri-driver` on Linux when it exists. The v0.5.1 CI run showed `tauri-driver` exiting with `can not find the supplied binary path WebKitWebDriver. This is currently required.` because `--native-driver` expects a path, not a bare command name (Windows already passed the full `msedgedriver.exe` path). The `MSEDGEDRIVER` override still takes precedence.
- **Version metadata** bumped to **0.5.2** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, `docs/FORMAT_SUPPORT.md`). No application code changed since 0.5.0.
- **Verified in CI** — the Linux GUI E2E job (`desktop-e2e-linux`, `xvfb` + `WebKitWebDriver` + `tauri-driver` 2.2.0) passed on the v0.5.2 main run 52452795080, together with the Ubuntu/Windows Rust tests, frontend checks and Linux/Windows desktop builds. GitHub-hosted macOS runners were unavailable on 2026-12-29 (`The job was not acquired by Runner of type hosted even after multiple attempts`), so macOS CI for v0.5.x remained queued/cancelled.

## [0.5.1] — 2026-12-29

CI resilience patch.

### Changed

- **CI jobs decoupled** — `desktop-build` and `desktop-e2e-linux` in `.github/workflows/ci.yml` no longer wait on the `rust` matrix (or `frontend`). On the v0.5.0 run, GitHub-hosted macOS runners were unavailable (`The job was not acquired by Runner of type hosted even after multiple attempts`, due to macOS arm64 capacity constraints), which cancelled `Rust (macos-latest)` and caused every dependent desktop job — including the new Linux GUI E2E — to be skipped. Each job now runs and reports independently; a macOS runner outage no longer blocks Windows/Linux desktop builds or the Linux GUI E2E, and the overall workflow still fails if any job fails.
- **Version metadata** bumped to **0.5.1** (`Cargo.toml`, desktop `Cargo.toml`, `tauri.conf.json`, `package.json`, `package-lock.json`, `docs/FORMAT_SUPPORT.md`). No application code changed since 0.5.0.

## [0.5.0] — 2026-12-29

Backend/CLI localization, lazy language pack and cross-platform verification.

### Added

- **Rust backend localization (`diag-core::i18n`)** — `Lang { En, ZhCn }`, `tr`/`trf`/`interpolate`, `localize_text` (exact catalog, template patterns with placeholders, source-check composites), `DiagError::localized`, `SecurityViolation::localized`, `localize_finding`, `localize_adapter_name`, `localize_bundle_derived`, `localize_summary_derived` and `localize_text_list`. Canonical IR, SQLite rows and JSON keys stay English; localization happens at presentation boundaries.
- **Desktop backend localization** — a process-wide language set by the new `set_language` Tauri command; `ApiError` messages, `DiagError` envelopes, adapter display names, built-in finding titles/descriptions, adapter limitations/warnings/notes, source-check details, merge/notebook notes, bundle-derived DTO fields and import progress messages are localized. The frontend calls `set_language` on start-up and on every language switch.
- **CLI localization** — new global `--lang <en|zh-CN>` flag and `DIAGHARBOR_LANG` environment variable. `crates/diag-cli/src/text.rs` + `text/zh.rs` localize `--help` for every command and argument (with Chinese headings), human-readable text output for all commands, `-v` logs, CLI-owned errors and error envelopes; bundle-derived findings/limitations/notes use the `diag-core` catalog. `--json` keeps stable English keys and enum values (the error `message` field is localized). A unit test fails if a clap help string lacks a Chinese entry.
- **Headless desktop smoke test** — `diagharbor-desktop --smoke-test` exercises the adapter registry, synthetic bundle import, Markdown/HTML report rendering, local store and localization without opening a window or touching user data; wired into the CI `desktop-build` matrix on Windows, Linux and macOS.
- **Linux GUI E2E in CI** — new `desktop-e2e-linux` job installs `webkit2gtk-driver` and `xvfb`, builds the E2E binary and runs `e2e/desktop-e2e.mjs` under `xvfb-run` with `WebKitWebDriver`. The E2E script now picks the platform-appropriate binary name and driver.
- **`docs/LOCALIZATION.md`** — localization design, scope and remaining limitations.

### Changed

- **Lazy Chinese dictionary chunk** — the zh-CN dictionary moved to `src/lib/locales/zh-CN.ts`, dynamically imported by `locales/index.ts`; `main.tsx` preloads the active language and syncs the backend before the first render. English users no longer download the ~68 kB zh-CN chunk; the first render waits only for the language the user actually selected. Unused dictionary keys were pruned.
- **Package metadata** — `apps/desktop/package-lock.json` root version synced from the stale `0.1.0` to `0.5.0`; `package.json`, `tauri.conf.json`, workspace crates and `docs/FORMAT_SUPPORT.md` bumped to **0.5.0**.

### Known limitations (0.5.0)

- **Report templates remain English** — HTML/Markdown/JSON reports exported from the CLI or desktop keep English section headings and labels; bundle-derived findings, limitations and notes are localized before rendering. See `docs/LOCALIZATION.md`.
- **Third-party content and some low-level details stay English** — raw log/file contents, producer findings from imported third-party bundles (DevDiag, ReproPack), OS/package/service names, Rust/OS/SQLite error details without a catalog entry, and clap's built-in parse-error phrasing beyond common phrases.
- **Chunk total vs first load** — lazy loading reduces what each user downloads (English users never fetch the zh-CN chunk), not the sum of every emitted chunk (~596 kB raw / ~186 kB gzip including React 19 and both languages). Unused keys were pruned, but the sum is dominated by the React runtime and the language pack; further reduction would require dropping a language or replacing React.
- **Platform verification** — Windows 11 x64 is verified locally (tests, CLI, release build, WebDriver E2E, `--smoke-test` in English and zh-CN). Linux and macOS are verified headlessly in CI (`--smoke-test`, backend/frontend tests, bundles); Linux GUI E2E runs in CI under `xvfb`. The v0.5.0 CI jobs were added in this release and their results are on the v0.5.0 GitHub Actions run. No physical Linux desktop or macOS machine was available in this environment, so installers were not launched on physical Linux/macOS hardware, and macOS has no WebDriver E2E.

## [0.4.2] — 2026-12-28

Frontend performance and UI polish.

### Changed

- **Code-split desktop pages** — all 12 pages are loaded with `React.lazy` behind a `Suspense` fallback in `App.tsx`, and Vite now splits vendor code into `react`, `tauri` and `icons` chunks. The initial window previously loaded one 558.70 kB (162.50 kB gzip) bundle; it now loads `index` 116.25 kB (43.02 kB gzip) + `react` 223.19 kB (69.24 kB gzip) + `icons` 23.77 kB (7.92 kB gzip) + the 12.74 kB dashboard chunk, with the remaining pages fetched on demand. The Vite ">500 kB chunk" warning is gone.
- Version bumped to **0.4.2**; `adapter_version` in bundle metadata is `0.4.2`.

### Fixed

- **Dashboard bundle table wrapping** — numeric columns (events, findings, files) and headers now use `whitespace-nowrap`, so Chinese labels such as `6 个错误` no longer wrap vertically in narrow windows.
- **Remaining untranslated status badges** — adapter `stable`/`beta` statuses on the Dashboard and Import pages and manifest/signature statuses on the Evidence page (`signed_trusted`, `valid`, `invalid`, `key_mismatch`, `malformed`) now pass through the Chinese dictionary.

### Known limitations (0.4.2)

- Code-splitting reduces the initial load, not the total size of all chunks; page chunks are fetched the first time each page is opened.
- Backend (Rust) error messages, bundle-derived data and CLI output remain English (unchanged from 0.4.0).

## [0.4.1] — 2026-12-28

Professional bilingual GitHub documentation.

### Added

- **Separate Chinese README** — new `README.zh-CN.md` (full Simplified Chinese translation of the project overview, feature table, quick start, CLI exit codes, project layout, security highlights, packaging, limitations, documentation and license), linked from the English README.
- **README language switcher and badges** — `README.md` now starts with `English | 简体中文` links plus CI, latest-release and Apache-2.0 license badges; the inline 中文简介 section was replaced by the dedicated Chinese README.
- **Bilingual repository description** — GitHub About description now carries both an English and a Chinese one-line summary.

### Changed

- Version bumped to **0.4.1**; `adapter_version` in bundle metadata is `0.4.1`.
- No application behaviour changed relative to 0.4.0 (documentation and metadata only); the Windows NSIS installer was rebuilt so the embedded version matches.

## [0.4.0] — 2026-12-28

Chinese language pack and switchable Simplified Chinese desktop UI, plus a Chinese project introduction.

### Added

- **Chinese language pack (简体中文)** — the entire desktop UI (all 12 pages, navigation, page titles/subtitles, shell banners, badges, code viewer, settings, dialogs and relative-time labels) can now be switched between English and 简体中文.
  - New `apps/desktop/src/lib/i18n.tsx`: `Language` (`en` | `zh-CN`), `LANGUAGES`, `translate`, `I18nProvider`, `useI18n()` (`{ language, setLanguage, t }`), with `{name}` placeholder interpolation. English source strings are the keys; missing keys fall back to English. The default context (no provider) returns English unchanged, so existing tests and callers stay English.
  - Per-area dictionaries under `apps/desktop/src/lib/locales/` (`common`, `dashboard`, `import`, `explorer`, `timeline`, `compare`, `findings`, `nested`, `merge`, `notebooks`, `reports`, `evidence`, `settings`) merged into `zhCN` (898 keys); no duplicate keys and no untranslated `t()` keys (checked by a one-off consistency script).
  - Language switcher in the sidebar footer and in Settings → Preferences; choice is persisted in `localStorage` (`diagharbor.language`), applied immediately, and `document.documentElement.lang` is updated. On first launch the UI follows the browser/system language when it starts with `zh`, otherwise English.
  - `timeAgo` in `lib/format.ts` follows the active language via a translator registered by `I18nProvider`; `Badge`/`SeverityBadge`/`KindBadge`/`ChangeBadge`/`TrustBadge`/`ParseStatusBadge`/`AuthenticityBadge`/`CheckStatusBadge` and `CodeView` translate their labels and tooltips.
  - New Vitest coverage: `src/lib/i18n.test.ts` (translation, interpolation, fallback) and `src/lib/i18n-provider.test.tsx` (switching languages, persistence, `lang` attribute) — frontend suite now 19 tests.
- **Chinese project introduction** — README now opens with a 中文简介 section (purpose, design principles, language-pack note), and the GitHub repository description is in Chinese.

### Changed

- Version bumped to **0.4.0**; `adapter_version` in bundle metadata is `0.4.0`.
- README feature table notes the bilingual desktop UI.

### Known limitations (0.4.0)

- Backend (Rust) error messages, diagnostic detail strings, bundle-derived data (finding titles/descriptions, adapter names, limitation notes) and CLI output remain English; the language pack covers UI-authored text only.
- The Chinese dictionary is maintained by hand; a missing key silently falls back to the English source string rather than failing the build.
- Linux and macOS desktop apps remain built-but-not-interactively-run (see 0.3.0 limitations); the language switcher was verified by Vitest and the Vite production build on Windows, not by interactive GUI testing on Linux/macOS.

## [0.3.0] — 2026-12-28

Cross-platform packaging and CI follow-up: Linux desktop packages, macOS/Linux CI verification, Release workflow fix and longer Linux fuzz sessions.

### Added

- **Linux desktop packages** — `DiagHarbor_0.3.0_amd64.deb` and `DiagHarbor-0.3.0-1.x86_64.rpm` built in Docker (`rust:1.100.1-bookworm`, Node 22.24.0, WebKitGTK 4.1, Tauri 2 `deb,rpm` bundlers). The `.deb` metadata was inspected (`diag-harbor` 0.3.0, amd64, depends `libwebkit2gtk-4.1-0`/`libgtk-3-0`, installs `/usr/bin/diagharbor-desktop`, `.desktop` entry and icons). The packages were not installed or launched in a GUI; AppImage was not built locally.
- **macOS and Linux CI verification** — the GitHub Actions `CI` workflow ran on the v0.2.0 commit: Rust workspace tests passed on `ubuntu-latest`, `windows-latest` and `macos-latest`; frontend lint/typecheck/Vitest/build passed on `ubuntu-latest`; desktop backend tests and app builds passed on `windows-latest` and `macos-latest`. The Release workflow produced `DiagHarbor_0.2.0_aarch64.dmg` and `DiagHarbor_0.2.0_aarch64.app.tar.gz` on `macos-latest` and the NSIS installer on `windows-latest`.
- **Longer Linux fuzz sessions** — in Docker (`rust:1.100.1-bookworm`, nightly via rustup, `cargo-fuzz 0.13.2`, `rustc 1.103.0-nightly`): `fuzz_archive` 1,982,141 runs in 180 s, `fuzz_parser` 567,480 runs in 180 s, `fuzz_redact` 1,223 runs in 90 s — all exit 0, no crash.
- **GitHub repository and releases** — published at https://github.com/zandermode/diagharbor with releases at https://github.com/zandermode/diagharbor/releases; v0.2.0 release carries Windows NSIS and macOS assets.

### Fixed

- **Ubuntu desktop CI job** — `ci.yml` and `release.yml` installed both `libappindicator3-dev` and `libayatana-appindicator3-dev`, which conflict on `ubuntu-22.04` (`E: Unable to correct problems, you have held broken packages`, apt exit 100); the Linux desktop jobs failed in 17 seconds. Removed `libappindicator3-dev` from both workflows.

### Changed

- Version bumped to **0.3.0**; `adapter_version` in bundle metadata is `0.3.0`.
- `fuzz_archive` comment updated to mention 7z; `fuzz/README.md` documents the longer Linux sessions and the Windows nightly/ASAN link failure with `sevenz-rust2` (`LNK2001: unresolved external symbol main`).
- README, ROADMAP, TESTING and SECURITY updated with the Linux packages, macOS/Linux CI results and the corrected platform claims.

### Known limitations (0.3.0)

- Linux and macOS desktop applications were built (Docker `.deb`/`.rpm`; CI `.dmg`/`.app`) but not launched interactively, installed from the package, or covered by the WebDriver E2E script; runtime behaviour on those platforms is not claimed as verified. AppImage is requested by the Release workflow but was not produced locally; check the v0.3.0 Actions run.
- Fuzzing is still bounded (180 s / 180 s / 90 s local sessions and a weekly 60 s CI schedule), not sustained; the Windows nightly/ASAN fuzz build fails linking `sevenz_rust2.dll`, so fuzzing runs on Linux.
- Encrypted archives: AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (content and headers) with a passphrase are supported. ZipCrypto entries are rejected explicitly (the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure); other encrypted containers (RAR, encrypted TAR variants) are unsupported.
- Plugins: detached Ed25519 signatures can be verified against an expected public key, but unsigned plugins are still accepted. Module SHA-256 is recorded and desktop-persisted plugins are re-checked against it at start-up; there is no central trusted-plugin list.
- Plugin wall-clock deadline is hard in the CLI and desktop app (helper runner subprocess killed at the deadline); library embedders that do not supply a runner fall back to the soft worker-thread deadline.
- Signed manifests use local key files, not a PKI or transparency log; keys are unencrypted by default (optional passphrase protection). A valid signature without a supplied or pinned expected key stays `not_verified`.
- Desktop Merge, Notebooks, Nested and Evidence pages show bounded previews; WebDriver/tauri-driver E2E covers import, Dashboard, Findings, Explorer, Settings and Evidence on Windows with an E2E-config build; it is not run in CI and requires `tauri-driver` plus a matching `msedgedriver`.
- Nested archive reading is on-demand and bounded; AES-encrypted nested ZIPs and 7z archives are supported with the same passphrase, ZipCrypto nested entries remain rejected.
- Update detection re-hashes regular files and directory trees with SHA-256; it is desktop-only.
- SOSReport and Replicated Troubleshoot have been validated against public upstream sample bundles; SUSE supportconfig, DevDiag and ReproPack remain `beta` and have only synthetic fixtures. Validation against real (authorized, redacted) vendor bundles for those three is still required.

## [0.2.0] — 2026-12-28

Post-0.1 hardening release: 7z support, portable path encoding, hard plugin deadlines, Linux container verification, WebDriver E2E and public upstream bundle validation.

### Added

- **`diag-adapter-wasm`** — sandboxed WebAssembly plugin runtime for third-party adapters, built on `wasmi` 2.0.6 (`portable-dispatch`, `consume_fuel`, `validate`):
  - ABI v1: guest exports `memory`, `diagharbor_abi_version`, `diagharbor_alloc`, `diagharbor_run`; ops `info` (0), `detect` (1), `parse` (2); UTF-8 JSON exchanged in guest linear memory with host bounds checks.
  - Zero host imports allowed; fresh store per call; limits for module size (8 MiB), linear memory (64 MiB), fuel (200,000,000 instructions per call), input (4 MiB), output (8 MiB), index entries (10,000), probe files (8 × 512 KiB).
  - Probe files restricted to regular files present in the archive index; traversal, absolute paths, symlinks, directories, duplicates and excess probes rejected.
  - Host-side IR sanitisation: host-controlled metadata/source fields overwritten, authenticity forced to `NotVerified`, findings forced to `Inferred`, evidence trust host-assigned, limitation note appended, result validated against `diagnostic-bundle.schema.json`.
  - `WasmPlugin`, `WasmPluginLimits`, `PluginInfo`, `WasmAdapter`; module SHA-256 recorded.
  - Soft wall-clock deadline (`wall_clock_timeout_ms`, default 30,000 ms, `0` disables) checked around execution in addition to fuel; the abandoned worker thread keeps running on bounded fuel, so this is a soft deadline, not hard preemption. The CLI and desktop app instead enforce a **hard** deadline by running each plugin call in a helper `diagharbor-plugin-runner` subprocess (the host executable re-invokes itself with an internal argument, or the dedicated `diagharbor-plugin-runner` binary) and killing it at the deadline (`E_LIMIT`); `from_file_with_runner` / `load_with_runner` / `*_signed` select this mode. Library embedders without a runner keep the soft fallback.
  - Detached Ed25519 plugin signatures (`sign_plugin_bytes`, `check_plugin_signature`, `PLUGIN_SIGNATURE_STATEMENT`, `WasmPlugin::load_signed` / `from_file_signed` / `verify_plugin_signature`); unsigned plugins are still accepted unless the caller supplies a signature.
  - 24 tests (3 unit, 20 integration using WAT fixtures assembled at test time with `wat`, 1 doc test) plus the `diagharbor-plugin-runner` binary; `with_wall_clock_timeout_ms` adjusts the deadline after load (used by the hard-timeout test so slow Windows process start-up does not trip the load-time `info` call).
- **`diag-adapters`** — `import_bundle_with_registry` to run the import pipeline against a caller-supplied `AdapterRegistry` (`import_bundle` continues to use the built-in registry).
- **`diag-cli`** — global repeatable `--plugin <WASM>` flag to load sandboxed plugins for `inspect`, `files`, `search`, `timeline`, `diff`, `manifest`, `export` and `adapters`; refuses plugin ids that collide with registered adapters (`E_ADAPTER`, exit 5); missing plugin files exit 3 (`E_NOT_FOUND`); module hash logged at `-v`. New `plugin-sign` command and `--plugin-signature` / `--plugin-public-key` flags verify detached plugin signatures. Global `--archive-passphrase-env <VAR>` supplies an archive passphrase without placing it in argv; `keygen` and `manifest --passphrase-env <VAR>` support Argon2id + AES-256-GCM encrypted signing key files.
- **7z archives** — content-based detection and a hardened 7z reader built on `sevenz-rust2 0.30` (AES-256, BZip2, PPMd, Deflate, Zstd, Brotli, LZ4; single-threaded decoding, memory limit derived from `max_entry_size`, reader-side re-checks of names/counts/sizes/totals/ratios, traversal rejection, AES-256 encrypted content and headers with the passphrase verified at open time, nested 7z inspection). `sevenz-rust2` requires Rust 1.93, so the workspace and desktop `rust-version` are now **1.93**.
- **Portable entry-name encoding** — `normalize_entry_path` now percent-encodes non-portable characters instead of rejecting them: `< > : " | ? *`, trailing dots/spaces and Windows reserved device names (`CON` → `%43ON`, `NUL` → `%4EUL`, ...); `%` itself is not escaped, so encoding is idempotent and a literal collision fails closed as a duplicate path. Traversal, absolute/drive/UNC paths and control/NUL characters are still rejected. This makes real Linux bundles with sysfs PCI addresses and cgroup names (colons, backslashes) importable; regression tests cover ZIP/TAR and a synthetic sosreport tree.
- **Encrypted archives** — `ArchiveOptions { passphrase }` (`with_passphrase`, redacted `Debug`); AES-encrypted ZIP entries (AE-1/AE-2) are decrypted in memory via `by_index_decrypt`, including inside nested ZIPs; the passphrase is checked at open time. AES-256 encrypted 7z content and headers are decrypted in memory with the same passphrase. ZipCrypto entries are rejected explicitly (the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure); other encrypted containers are unsupported. Desktop Import accepts an optional passphrase kept in session memory only.
- **Encrypted signing keys** — `SigningKeyFile` gains optional `encryption` (Argon2id + AES-256-GCM); `generate_protected_keypair`, `read_signing_key_file_with_passphrase`, `signing_key_file_is_encrypted`; the private key is omitted from disk when encrypted.
- **SUSE supportconfig adapter (`beta`)** — new `diag-adapters` adapter verified against `openSUSE/supportutils` source: detects `basic-environment.txt`, `summary.xml`, `supportconfig.txt` plus `rpm.txt` or `messages.txt`; accepts supportutils 3.x only and rejects missing/other script versions; maps summary fields, `uname -a`, `rpm.txt` package table and `systemd.txt` units with provenance; synthetic unit and end-to-end tests. Registry order is now sosreport → supportconfig → replicated → devdiag → repropack → generic.
- **Desktop signing and trusted keys** — Evidence page can generate key pairs (optionally passphrase-protected), sign a manifest file, and manage locally pinned trusted public keys (`generate_signing_key`, `sign_manifest_file`, `list_trusted_keys`, `save_trusted_key`, `delete_trusted_key`). A pinned key counts as the expected key when verifying; without an expected or pinned key a valid signature still reports `not_verified`.
- **Desktop plugin loading** — `load_plugin` / `remove_plugin` Tauri commands and a Settings page section to load sandboxed `.wasm` adapters (built-in id collisions rejected; optional detached signature and expected public key; records persisted in settings as `wasm_plugin:<id>` with path, SHA-256 and signature metadata, re-validated at start-up and skipped on missing/changed/colliding files).
- **Desktop pages for the post-0.1 analysis features** — four new pages wired to real backend commands (backend now 42 Tauri commands):
  - **Nested** — `list_nested_archives`, `inspect_nested_archive` (in-memory listing with depth/total budgets and bounded file preview).
  - **Merge** — `merge_bundles` (multi-select bundles, optional labels, window, limit; hosts, clusters with cross-host badges, timeline, undated events, findings, notes; timeline and undated previews are paged).
  - **Notebooks** — `list_notebooks`, `save_notebook`, `delete_notebook`, `run_notebook` (create/edit/delete declarative search/timeline/findings notebooks, run against the active bundle, bounded results).
  - **Evidence** — manifest preview and save (`generate_manifest`, `write_manifest_file`), key generation, signing, pinned trusted keys, and `verify_bundle` extended with optional `signature_path` and `public_key`; shows integrity, authenticity, signature status (`valid` / `invalid` / `key_mismatch` / `malformed`), expected-key match and manifest-digest match separately.
- **Desktop backend unit tests** — 5 tests (`duration_parser_accepts_supported_units_and_rejects_ms`, `public_key_resolver_accepts_hex_and_key_files`, `public_key_normalization_and_trust_store_prefix`, `utf8_boundary_helper_never_splits_characters`, `plugin_adapter_load_checks_hash_and_signature`).
- **Desktop frontend tests** — Vitest + jsdom + Testing Library (`npm test`, 13 tests) covering the Tauri API layer, format helpers, Settings plugin loading validation and Merge pagination; `vitest.config.ts` and `package.json` `test` script added.
- **Bundle update detection / incremental re-import** — source fingerprint (size, mtime and SHA-256 content hash; directory sources are hashed as a tree over relative path, size and content hash so in-place content edits are detected) stored with each bundle (store schema v2); `check_bundle_updates` reports changed/missing source files; the Dashboard offers in-place re-import that replaces the stored record without duplicating it.
- **Report templates and branding** — `ReportTemplate` (`standard`, `executive`, `minimal`) and `ReportBranding` (`organization`, `footer`, `accent_color` validated as `#rgb`/`#rrggbb`); CLI `export --template --organization --footer --accent` (see below) and desktop Reports page controls; HTML stays offline with inline CSS, CSP and escaped text.
- **Signed manifests** — `diag-evidence` gains Ed25519 detached signatures over the exact manifest file bytes: `generate_keypair`, `SigningKeyFile` (local key file with explicit warning; optional Argon2id + AES-256-GCM encryption), `sign_manifest_bytes`, `ManifestSignature`, `verify_manifest_json_signed`, `SignatureStatus` (`Valid` / `Invalid` / `KeyMismatch` / `Malformed`). `VerificationReport.signature` is reported separately; `authenticity` becomes `signed_trusted` only when integrity passes, the signature is valid and the supplied expected public key matches the embedded key. A valid signature without an expected key stays `not_verified`.
- **`diag-merge`** — cross-host bundle merge: `merge_bundles` builds a merged UTC timeline (dated events sorted UTC → host → path → line → id; undated kept separate), per-host summaries and findings, and anchor-based correlation clusters (`window_seconds`, `max_events`, max 500 clusters, `cross_host` flag when events span more than one bundle), with notes about clock-skew assumptions and truncation.
- **`diag-notebook`** — deterministic saved analysis notebooks: declarative `NotebookQuery` (search, timeline, findings filters — no scripts), `run_notebook` against a bundle, bounded hits/events with truncation notes.
- **`diag-store` schema v3** — `notebooks` table (`save_notebook`, `list_notebooks`, `get_notebook`, `find_notebook`, `delete_notebook`) with name/description/query validation and unique names; v1/v2 databases migrate automatically.
- **Nested archive inspection** — `diag-archive` in-memory readers for nested ZIP/7z/TAR/TAR.GZ/TAR.XZ (`open_nested_bytes`, `open_nested_entry`) that never extract to disk and enforce the same name validation, duplicate, size, ratio, encrypted-rejection and depth checks; CLI `nested <bundle> [entry] [--file --max-bytes --max-depth --max-total-bytes]`.
- **CLI** — new commands `keygen`, `merge`, `nested`, `notebook` (`add` / `list` / `run` / `delete`); new flags `manifest --sign-key [--signature-out]`, `verify --signature [--public-key]`, `export --template --organization --footer --accent`. Signature failure exits 6; `--public-key` without `--signature` is a usage error (exit 5).
- **Fuzz harnesses** — `fuzz/` directory (detached workspace, `cargo-fuzz` metadata) with `fuzz_archive` (now covering 7z), `fuzz_parser` and `fuzz_redact` targets and `fuzz/README.md`. Smoke-run locally with nightly Rust + `cargo-fuzz` (2,000 / 3,000 / 77 runs, no crash; on Windows the MSVC ASAN DLL directory must be on `PATH`); `.github/workflows/fuzz.yml` now runs the targets on a weekly schedule (Mondays 03:17 UTC) and on manual dispatch with a configurable per-target duration (default 60 s) and uploads artifacts on failure. These short runs are still not sustained fuzzing.
- **Desktop WebDriver E2E** — `apps/desktop/e2e/desktop-e2e.mjs` (raw W3C WebDriver over `tauri-driver` + `msedgedriver`, no npm dependencies) drives the real release build on Windows: imports a temporary directory bundle through the Import page and checks the Dashboard, Findings (`ERR-001`, `Inferred`), Explorer, Settings and Evidence pages. `apps/desktop/src-tauri/tauri.e2e.conf.json` (test-only `--remote-debugging-port=0`, separate from production `tauri.conf.json`), npm scripts `build:e2e` and `e2e`, and a `DIAGHARBOR_DATA_DIR` override for an isolated E2E data directory. Passed locally on Windows 11 with `tauri-driver` 2.2.0 and msedgedriver 159.0.4402.78.
- **Upstream public bundle validation** — `crates/diag-tests/tests/upstream_public_bundles.rs` with env-gated (`DIAGHARBOR_UPSTREAM_BUNDLES_DIR`) `#[ignore]` tests against public upstream samples: sosreport test data (adapter `sosreport`, TAR.XZ, >7,000 files, no colon/backslash keys, schema valid), Replicated Troubleshoot support bundles, and a troubleshoot bundle without `version.yaml` falling back to `generic`. The real sosreport sample drove the portable path-encoding fix.
- **CI additions** — `.github/workflows/ci.yml` now also runs the frontend Vitest suite and the desktop backend tests; `.github/workflows/fuzz.yml` runs the fuzz targets weekly/manually.
- **Property-based tests** — `proptest` 1.12 suite in `crates/diag-tests/tests/property_based.rs` (17 tests): path normalisation safety/idempotency, traversal/absolute path rejection, timestamp offset conversion and strictness, redaction idempotency and whitelist, search UTF-8 hit ranges, diff reflexivity/antisymmetry, HTML report escaping and arbitrary-byte robustness.

### Changed

- Workspace gains the `diag-adapter-wasm`, `diag-merge` and `diag-notebook` members and `proptest`, `wat`, `ed25519-dalek`, `rand_core`, `aes-gcm` and `argon2` dependencies; `zip` features now include `aes-crypto`. Desktop dev-dependencies add `tempfile` and `wat`; frontend dev-dependencies add `vitest`, `jsdom`, `@testing-library/react` and `@testing-library/dom`.
- Desktop backend grows to 42 Tauri commands (plus 5 backend unit tests); desktop `export_report` accepts `template`, `organization`, `footer`, `accentColor`; `verify_bundle` accepts optional `signaturePath` and `publicKey`; frontend has 12 pages and 13 Vitest tests.
- Rust test count: **231 workspace tests** (229 unit/integration + 2 doc tests; 3 env-gated upstream tests ignored by default; was 219 in the previous Unreleased draft and 142 in 0.1.0); CLI integration suite 18 tests; archive security 19; adapter end-to-end 9; WASM integration 20; archive unit 21; store 9. Desktop backend 5 tests; frontend 13 Vitest tests; WebDriver E2E script 1 scenario.
- Workspace and desktop `rust-version` raised to **1.93** (`sevenz-rust2 0.30` requires it); MSRV-aware clippy lints addressed (`as_chunks`, `repeat_n`, `is_none_or`, struct update syntax, tail returns).

### Known limitations (0.2.0)

- Encrypted archives: AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (content and headers) with a passphrase are supported. ZipCrypto entries are rejected explicitly (the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure); other encrypted containers (RAR, encrypted TAR variants) are unsupported.
- Plugins: detached Ed25519 signatures can be verified against an expected public key, but unsigned plugins are still accepted. Module SHA-256 is recorded and desktop-persisted plugins are re-checked against it at start-up; there is no central trusted-plugin list.
- Plugin wall-clock deadline is hard in the CLI and desktop app (helper runner subprocess killed at the deadline); library embedders that do not supply a runner fall back to the soft worker-thread deadline.
- Signed manifests use local key files, not a PKI or transparency log; keys are unencrypted by default (optional passphrase protection). A valid signature without a supplied or pinned expected key stays `not_verified`.
- Desktop Merge, Notebooks, Nested and Evidence pages show bounded previews (merged timeline and undated events are paged, default page 500); full results are available via the CLI or by raising the limit. WebDriver/tauri-driver E2E (`apps/desktop/e2e/desktop-e2e.mjs`) covers import, Dashboard, Findings, Explorer, Settings and Evidence on Windows with an E2E-config build; it is not run in CI and requires `tauri-driver` plus a matching `msedgedriver`.
- Nested archive reading is on-demand and bounded; AES-encrypted nested ZIPs and 7z archives are supported with the same passphrase, ZipCrypto nested entries remain rejected.
- Update detection re-hashes regular files and directory trees with SHA-256 (metadata-only changes are reported as unchanged with a note). Update detection is desktop-only.
- `cargo-fuzz` harnesses are present under `fuzz/`, smoke-run locally (2,000 / 3,000 / 77 runs, no crash) and scheduled weekly in `.github/workflows/fuzz.yml` (60 s per target by default); this is still not sustained fuzzing, and arbitrary-byte `proptest` suites remain the repeatable coverage.
- SOSReport and Replicated Troubleshoot have been validated against public upstream sample bundles; SUSE supportconfig, DevDiag and ReproPack remain `beta` and have only synthetic fixtures. Validation against real (authorized, redacted) vendor bundles for those three is still required.
- Windows 11 x64 is fully verified (Rust workspace, desktop backend, frontend and WebDriver E2E). The Rust workspace and desktop frontend checks also pass in Linux Docker containers; the Linux Tauri desktop bundle (WebKitGTK) has not been built and macOS has not been built or tested, so neither Linux desktop installers nor macOS are claimed as supported.

## [0.1.0] — 2026-12-28

First complete development line (Phases 0–6): core crates, CLI, desktop app and documentation.

### Added

- **Workspace** — 14 library/binary crates plus `diag-tests` and the reference adapter crate `diag-adapter-example`.
- **`diag-core`** — Unified Diagnostic IR (`DiagnosticBundle` and supporting records), `Fact<T>` (`Observed`/`Inferred`/`Unknown`), `TrustState`, `AuthenticityStatus`, provenance `EvidenceRef`, stable `DiagError` codes and exit codes, deterministic analysis rules.
- **`diag-archive`** — content-based detection for ZIP, TAR, TAR.GZ, TAR.XZ and directories; streaming read-only `ArchiveReader` with `read_entry`/`read_range`/`source_hash`; name validation (traversal, absolute, ADS, reserved names, control chars, duplicates); symlink/special-file listing without following; limits for entries, entry size, total uncompressed size, compression ratio and nesting depth; cooperative cancellation.
- **`diag-schema`** — JSON Schema Draft 2020-12 validation for bundles, events, findings and manifests; schema version compatibility checks.
- **`diag-parser`** — text decoding (UTF-8, BOM, UTF-16, lossy replacement with error flag), strict timestamp parsing (UTC/offset only; naive, syslog and `-00:00` stay undated), JSON/JSONL/YAML/TOML/ENV parsing without shell expansion, log-line parsing.
- **`diag-adapters`** — `DiagnosticAdapter` trait, `AdapterRegistry` (ordered detection, confidence selection, explicit unsupported-version rejection, `register` for third-party adapters), import pipeline with progress stages, and adapters:
  - SOSReport (`stable`)
  - Replicated Troubleshoot Support Bundle (`stable`)
  - DevDiag Capsule (`beta`, schema 0.1)
  - ReproPack (`beta`, schema_version 1)
  - Generic Archive fallback (`stable`)
- **`diag-search`** — streaming literal/regex search with case sensitivity, context lines, path/extension filters, hit cap and truncation flag; path search.
- **`diag-timeline`** — UTC-normalised merged timeline, separate undated list, range/kind/severity/source/text filters, context windows.
- **`diag-diff`** — structured diff for system fields, runtime, packages, services, containers, network, files, log files and event counts; line-level text diffs; three-valued change status with `unknown`; path-only matching.
- **`diag-evidence`** — SHA-256 manifest generation, no-overwrite file writing, manifest schema validation, file and bundle-field verification, explicit integrity ≠ authenticity statement.
- **`diag-redact`** — 11 built-in categories, custom regex rules, whitelist, before/after match spans, category counts, idempotent placeholders.
- **`diag-report`** — standalone offline HTML (inline CSS, CSP, escaped data, no scripts/external resources), Markdown summary and JSON exports; optional diff and verification sections; redaction applied by default.
- **`diag-store`** — SQLite persistence for bundles, reports and settings via bundled `rusqlite`.
- **`diag-cli`** — `diag-harbor` with `inspect`, `files`, `search`, `timeline`, `diff`, `manifest`, `verify`, `export`, `adapters`; `--json`; stable exit codes; overwrite and input protection.
- **Desktop app (`apps/desktop`)** — Tauri 2 backend with 27 commands delegating to the core crates; React 19 + TypeScript + Tailwind UI with Dashboard, Import, Explorer (three-pane, chunked viewer, formatting, content/path search), Timeline, Compare, Findings, Reports (redaction preview, sandboxed HTML preview, history), Settings; strict CSP and minimal capabilities.
- **`diag-adapter-example`** — reference third-party adapter for the synthetic AcmeDiag capsule format with integration tests.
- **Tests** — 142 passing Rust tests: unit tests across crates, archive security suite (18), adapter end-to-end suite (7), pipeline end-to-end suite (5), CLI integration suite (9), example adapter suite (5).
- **Documentation** — README, ARCHITECTURE, DATA_MODEL, FORMAT_SUPPORT, ADAPTER_SDK, SECURITY, TESTING, ROADMAP, CONTRIBUTING, CHANGELOG, SECURITY policy, LICENSE (Apache-2.0).
- **CI** — GitHub Actions workflows for Rust formatting, clippy and tests, frontend lint/typecheck/build, and multi-OS builds.

### Known limitations

- Verified on Windows 11 x64 only; Linux and macOS builds are configured in CI but not verified in the development environment.
- WASM plugin isolation is a design proposal, not implemented.
- Nested archives are flagged but not recursed into.
- Encrypted archives are not supported.
- Property-based/fuzz harnesses and desktop UI end-to-end tests are not yet present.
- DevDiag and ReproPack adapters are `beta`.

[Unreleased]: https://github.com/zandermode/diagharbor/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/zandermode/diagharbor/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/zandermode/diagharbor/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/zandermode/diagharbor/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/zandermode/diagharbor/compare/v0.5.3...v0.6.0
[0.5.3]: https://github.com/zandermode/diagharbor/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/zandermode/diagharbor/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/zandermode/diagharbor/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/zandermode/diagharbor/compare/v0.4.2...v0.5.0
[0.4.2]: https://github.com/zandermode/diagharbor/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/zandermode/diagharbor/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/zandermode/diagharbor/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/zandermode/diagharbor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/zandermode/diagharbor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/zandermode/diagharbor/releases/tag/v0.1.0
