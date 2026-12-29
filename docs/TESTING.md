# Testing

DiagHarbor is verified with unit tests, cross-crate integration tests, adversarial archive fixtures, end-to-end pipeline tests, property-based tests, sandboxed WASM plugin tests and (optionally) public upstream sample bundles. **All committed fixtures are synthetic and generated in code** — no real bundles, customer data or credentials are committed. The upstream validation tests are `#[ignore]`d by default and only read files from a directory you point them at (`DIAGHARBOR_UPSTREAM_BUNDLES_DIR`).

## Commands

```powershell
# Rust workspace: format, lints, tests
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Desktop frontend
cd apps\desktop
npm run lint
npm run typecheck
npm test
npm run build
```

The last full run in this environment (Windows 11 x64, Rust 1.100.1, v0.9.0) passed: **297 workspace Rust tests** (0 failed; 3 env-gated upstream tests and 1 `diag-plugin-sdk` doctest marked `ignore` are skipped by default), clippy with `-D warnings`, `cargo fmt --check`, plus CLI integration tests for the `issue` command against a local mock tracker server and for the `center` command against a real in-process diagnostic center, the reference WASM plugin built for `wasm32-unknown-unknown` and loaded with `diag-harbor --plugin ... inspect ... --json`, and a manual `diag-harbor collect` run on Windows (directory and `.zip` output, redacted log tail, `inspect` roundtrip, zh-CN help), **5 desktop backend unit tests** plus the headless `diagharbor-desktop --smoke-test` and `cargo clippy --all-targets -- -D warnings` in `apps/desktop/src-tauri`, and frontend lint/typecheck/**19 Vitest tests**/build. With `DIAGHARBOR_UPSTREAM_BUNDLES_DIR` set, all 3 upstream public bundle tests also pass (see below). See [Platform verification](#platform-verification) for the Linux container and CI results.

## Rust test inventory

| Crate / suite | Tests | Focus |
| --- | --- | --- |
| `diag-core` unit | 14 | `Fact<T>` states, error codes and exit codes, id determinism, analysis helpers, English/Simplified-Chinese error and finding localization (`i18n`) |
| `diag-archive` unit | 21 | Format detection, range reads, directory hashing, in-memory nested ZIP/7z/TAR/TAR.GZ/TAR.XZ readers, depth and size limits, 7z hardened reader (limits, traversal, AES-256 content/header decryption, wrong passphrase), AES-encrypted ZIP (AE-1/AE-2) with passphrases, ZipCrypto rejection, portable path encoding |
| `diag-parser` unit | 25 | Encoding/UTF-16/BOM, timestamp strictness (naive, syslog, `-00:00`), JSON/YAML/TOML/JSONL/ENV, log lines, binary detection |
| `diag-schema` unit | 7 | Schema validation, version compatibility, invalid documents |
| `diag-collect` unit | 5 | Local collection: directory and ZIP output roundtrip, overwrite refusal (`Export`), redaction of collected log files and manifest, missing explicit log error, `os-release` parsing, captured output decoding |
| `diag-adapters` unit | 22 | Detector/parser tests per adapter (including SUSE supportconfig and the `diagharbor-collect` collection adapter for directory/ZIP collections and unsupported schema versions), unsupported version rejection |
| `diag-search` unit | 6 | Literal/regex, case, context, filters, truncation, path search |
| `diag-timeline` unit | 5 | Ordering, undated separation, filters, context windows |
| `diag-evidence` unit | 10 | Hashing, manifest round-trip, overwrite refusal, verification failure modes, Ed25519 signing, expected-key trust rules, tamper detection, key-file validation, encrypted key files (Argon2id + AES-256-GCM), plugin signature exact bytes |
| `diag-redact` unit | 8 | Built-in categories, custom rules, whitelist, idempotency, invalid regex |
| `diag-report` unit | 7 | HTML/Markdown/JSON structure, escaping, CSP, redaction, templates (`standard`/`executive`/`minimal`), branding and accent-colour validation |
| `diag-store` unit | 9 | Save/list/get/delete bundles, reports, settings, persistence, schema migration (v1 → v3), notebook CRUD/lookup/validation, content-hash source update detection (regular files and directory trees) |
| `diag-merge` unit | 4 | Cross-host merge ordering, label disambiguation, undated separation, correlation clusters (cross-host flag, window, limits), truncation notes |
| `diag-notebook` unit | 2 | Declarative query validation, search/timeline/findings filters, bounded hits/events with truncation notes |
| `diag-cli` unit + integration | 7 + 27 | Every CLI command, `--json`, error codes/exit codes, overwrite and input protection, redaction defaults, `--plugin` loading (unsigned and signed), signed manifest keygen/sign/verify/tamper, passphrase-protected signing keys, AES-encrypted ZIP via `--archive-passphrase-env`, export template/branding flags, merge, notebook round-trip, nested listing and bounded file preview, `collect` (directory and `.zip` output, default redaction and `--no-redact`, overwrite protection exit 7, missing `--log` exit 3, `inspect` roundtrip through the `diagharbor-collect` adapter), `spec`/`schema`/`plugin-verify` (spec fields, schema list/raw/all, exit 5 on unknown schema, exit 6 on tampered or wrong-key signature), `--require-plugin-signature` policy, `issue` (GitHub/GitLab/Jira drafts, `--create` against a local mock tracker with auth header and payload checks, `--out` overwrite protection, `--collect` one-click bundles, missing token/exit 5 and tracker error/exit 10 paths), `center` (health, whoami, push with dedupe, list, show, report to stdout and to files with overwrite protection, timeline, search literal/regex, analyze, download, delete, users, user-add, user-delete, role errors, missing server URL/token and invalid URL exit 5, wrong token exit 10 against a real `CenterServer` on `127.0.0.1:0`); CLI localization (`--lang zh-CN` help rendering, `DIAGHARBOR_LANG` detection, every help string has a Chinese translation) |
| `diag-adapter-wasm` unit + integration + doc | 3 + 20 + 1 | WASM plugin runtime: identity, ABI, sandbox limits, soft and hard (runner-killed) wall-clock deadlines, IR sanitisation, probe restrictions, signed loading (see below); plus the `diagharbor-plugin-runner` binary (0 tests) |
| `diag-adapter-example` unit + integration + doc | 1 + 5 + 1 | Reference adapter: detection, parse, unsupported version, registry registration, wrapper directory |
| `diag-plugin-sdk` unit + doc | 6 (+1 `ignore`) | Guest SDK: info/detect/parse JSON dispatch, error mapping, unknown op, `FileEntry` lookups, ABI envelope; the `export_plugin!` doctest is compiled only for `wasm32` |
| `diag-plugin-example` unit | 5 | Reference WASM plugin: info, root-only detection, parse into a schema-valid bundle, finding on error field, malformed capsule rejection |
| `diag-issue` unit + integration | 6 + 6 | Draft rendering for GitHub/GitLab/Jira, redaction of secrets in title/body, severity ordering and truncation, input validation, token lookup; integration tests against a local `TcpListener` mock tracker (request line, auth headers, payloads, response parsing, 401/403/404/422/500 error mapping, credential validation) |
| `diag-center` unit + integration | 4 + 6 | Roles and names, users file round-trip and token-hash lookup, query/segment helpers, limit parsing; integration tests against a real server on `127.0.0.1:0` via `CenterClient`: health/auth/user management, upload/list/show/report/timeline/search/download/delete, role permissions (viewer/member/admin, uploader-only delete, last admin protection), multi-bundle `analyze` and persistence across restart, oversized/invalid/excess upload rejection, client URL and unknown-endpoint validation |
| `diagharbor` integration + doc | 3 + 1 | Facade crate: exposed versions, open/search/timeline/diff/merge/report/collect round trip, redaction helper, `issue::submit` / `collect_and_submit` one-click draft flow |
| `diag-tests` — `archive_security.rs` | 19 | See below |
| `diag-tests` — `adapters_end_to_end.rs` | 9 | See below |
| `diag-tests` — `pipeline_end_to_end.rs` | 5 | See below |
| `diag-tests` — `property_based.rs` | 17 | See below |
| `diag-tests` — `upstream_public_bundles.rs` | 3 (`#[ignore]`, env-gated) | See below |

### Archive security suite (`crates/diag-tests/tests/archive_security.rs`)

Covers:

- Round-trip reads for ZIP, 7z, TAR, TAR.GZ, TAR.XZ/directory bundles (`read_entry`, `read_range`, `source_hash`)
- Content-based detection ignoring extensions
- Empty archives and empty directories
- Malicious ZIP and TAR names: traversal, absolute, drive/UNC, control characters, NUL
- Non-portable names (ADS-like `:`, reserved device names, `?*<>"|`, trailing dot/space) are percent-encoded into safe portable keys and read back through the escaped key; encoding is idempotent
- Duplicate normalised paths
- Symlinks, hardlinks, FIFOs and device entries: listed but never read (`NotRegularFile`)
- Entry count, per-entry size and total size limits
- ZIP deflate bomb, TAR.GZ bomb, TAR.XZ bomb, gzip bomb hidden after a valid TAR, gzip total limit
- Nested archive depth limit
- Cooperative cancellation before open and during reads
- Range length bound
- Deterministic directory hash and symlink skip

### Adapter end-to-end suite (`crates/diag-tests/tests/adapters_end_to_end.rs`)

- Generic ZIP import: progress stages monotonic, IR validates against schema
- SOSReport TAR.GZ and TAR.XZ: service, packages, kernel, hostname, manifest path
- SOSReport with real-world non-portable paths (sysfs `pci0000:00/...`, cgroup names with `\x2d:` and colons, `ahci[0000:00:1f.2]`): imports, keys are percent-encoded with no `:` or `\`, escaped keys are readable
- SUSE supportconfig TAR.XZ: summary.xml fields, rpm table, systemd list-units, logs, contact details kept raw
- Replicated Troubleshoot TAR.GZ
- DevDiag ZIP: `DEVDIAG-PORT_IN_USE` finding `Inferred`, recommendation excludes `kill 1`, ERR-001 `Inferred`
- ReproPack TAR.GZ: runtime `rustc`, `REPRO-001`, "never executed" limitation, `run.sh` inert
- Unsupported versions rejected explicitly (DevDiag 0.2, ReproPack schema_version 2 → `UnsupportedFormat`, exit 5)
- Name-only bundle falls back to generic

### Pipeline end-to-end suite (`crates/diag-tests/tests/pipeline_end_to_end.rs`)

- Import → search → timeline → diff → evidence → reports → store on synthetic bundles
- Search: literal, case, regex, context, path filter, extension filter, max hits, invalid regex
- Timeline: UTC/offset dated, naive/syslog undated, range/severity/kind filters, context
- Diff: files added/removed/modified/unchanged, text line diff, event counts
- Evidence: manifest write refuses overwrite, verify OK, verify after change fails with mismatches/missing/unexpected, invalid manifest schema
- Reports: secrets redacted, XSS escaped, no `<script`/`<link`/remote URLs, CSP header; unredacted report proves the secret was present
- Store: save/list/get/upsert/reports/settings/delete/reopen persistence; originals unchanged
- Structured parsers (JSON/YAML/TOML/JSONL/ENV without shell expansion) and timestamp rules
- Redaction idempotency, whitelist, custom rule, bad regex
- Encoding errors, UTF-16, BOM, binary skip

### WASM plugin suite (`crates/diag-adapter-wasm`)

Fixtures are small WAT modules assembled at test time with the `wat` crate — no binary fixtures are committed.

Unit tests (3): plugin id validation; reserved/malformed `PluginInfo` rejection; UTF-8-safe truncation.

Integration tests (`tests/wasm_plugin.rs`, 20):

- Load identity and wrap as a `DiagnosticAdapter`
- Detect + parse a bundle; spoofed metadata, source hash, timestamps, evidence and `observed` findings are overwritten or downgraded; authenticity forced to `NotVerified`; schema validated
- Registry selects the plugin and falls back to Generic for unknown bundles
- Unsupported version is rejected explicitly (`E_UNSUPPORTED_FORMAT`), not fallen back
- Modules with host imports are rejected at load
- Wrong ABI version is rejected
- Fuel budget is enforced per call (a spinning loop is stopped; `detect` becomes a non-match, `parse` returns `E_LIMIT`)
- Soft wall-clock deadline is enforced before fuel runs out (`E_LIMIT` mentions the wall-clock deadline; `wall_clock_timeout_ms = 0` falls back to fuel)
- Runner process executes a normal plugin through `diagharbor-plugin-runner` (`load_with_runner`)
- Hard wall-clock deadline kills the runner process: a spinning plugin loaded with a generous load deadline and `with_wall_clock_timeout_ms(20)` returns `E_LIMIT` mentioning the wall-clock deadline and that the runner process was killed, well before the fuel budget (50M) could be exhausted
- Memory limit is enforced (excessive initial memory fails)
- Output size limit is enforced
- Probe files must be regular files in the index (traversal, absolute path, missing entry, non-file and too many probes are rejected)
- Probe reads are bounded and truncation is reported
- Invalid JSON and schema violations are rejected
- Malformed detect responses are rejected (non-finite/out-of-range confidence, missing `supported`)
- Invalid plugin identity is rejected
- `from_file` reads regular files only and reports missing files as `E_NOT_FOUND`
- Signed plugin loading requires the matching expected key and exact module bytes (tampered bytes/signature/wrong key rejected)
- A no-match plugin is reported honestly

### Upstream public bundle suite (`crates/diag-tests/tests/upstream_public_bundles.rs`)

Three `#[ignore]`d tests read public upstream sample bundles from `DIAGHARBOR_UPSTREAM_BUNDLES_DIR` (nothing is downloaded or committed by the tests):

```powershell
# Example: copies of upstream samples under D:\Temp\diagharbor-bundles
#   sosreport-cleanertest-2021-08-03-qpkxdid.tar.xz   (sosreport/sos test_data)
#   support-bundle.tar.gz, missing-version.tar.gz     (replicatedhq/troubleshoot)
$env:DIAGHARBOR_UPSTREAM_BUNDLES_DIR = 'D:\Temp\diagharbor-bundles'
cargo test -p diag-tests --test upstream_public_bundles -- --ignored
```

- `public_sosreport_sample_imports_with_non_portable_paths`: the real 10.6 MB sosreport TAR.XZ (9,421 entries, 7,471 regular files) imports through the `sosreport` adapter, the path list contains no `:` or `\`, sysfs PCI paths are escaped (`sys/devices/pci0000%3A00/...`), and the bundle validates against the schema. This test initially failed on 377 colon entries and 161 backslash entries in sysfs/cgroup paths, which led to the portable path-encoding fix.
- `public_troubleshoot_samples_import`: Replicated Troubleshoot `support-bundle.tar.gz` and its baseline import through the `replicated` adapter.
- `public_troubleshoot_missing_version_falls_back_to_generic`: a troubleshoot sample without `version.yaml` falls back to `generic` rather than guessing a version.

Last run in this environment: 3 passed (0 failed), ~136 s in a debug build.

### Property-based suite (`crates/diag-tests/tests/property_based.rs`)

Uses `proptest` 1.12 with 16–512 generated cases per property:

- Path normalisation is safe (no leading `/`, `\`, `//`, `:`, control/NUL, `.`/`..` segments), bounded and idempotent
- Traversal segments, absolute paths, drive/UNC paths are always rejected
- Explicit UTC offsets convert to the correct UTC instant with timezone metadata preserved
- Naive timestamps never become UTC; `-00:00` is treated as unknown; extraction never panics on arbitrary text
- Redaction is idempotent on arbitrary text; bearer tokens and password assignments never survive
- Whitelisted values are never redacted
- Search hits are valid UTF-8 char-boundary ranges with matching line text and limits respected
- Regex metacharacters in literal queries never fail
- Diff is reflexive (zero changes against itself) and antisymmetric for additions/deletions and line counts
- HTML report escapes arbitrary titles (no raw `<script>`, CSP present)
- Arbitrary bytes never panic in `decode_text`, `parse_log_bytes` or redaction

## Synthetic fixture builders

`crates/diag-tests/src/lib.rs` provides dependency-light builders used across suites:

- `RawZipEntry` / `raw_zip` — writes ZIP files byte-for-byte so malicious names, symlink modes and crafted central directories can be tested
- `RawTarEntry` / `raw_tar` — manual 512-byte USTAR headers with checksums for traversal, symlink, hardlink, FIFO and device entries
- `simple_zip`, `deflated_zip`, `gzip_bytes`, `xz_bytes` — valid archives and compression-bomb inputs
- `sample_entries()` — a small synthetic Linux-like tree (`etc/os-release`, `proc/meminfo`, `var/log/app.log` with three ERROR lines)

CLI tests build their own synthetic bundles with the `zip` crate and invoke the real binary through `env!("CARGO_BIN_EXE_diag-harbor")`.

## Desktop backend tests (standalone workspace)

`apps/desktop/src-tauri` is a separate Cargo workspace. Run `cargo test` there to execute 5 unit tests in `src/lib.rs`:

- `parse_duration_seconds` accepts `s`/`m`/`h` and plain seconds, rejects empty input, `ms` and non-numeric text
- `resolve_public_key` accepts a hex key or a JSON file with a `public_key` field and rejects files without one
- `normalize_public_key_hex` and the trusted-key settings prefix validate and round-trip pinned keys
- `complete_utf8_len` never returns a split multi-byte character boundary
- `load_plugin_adapter` checks the recorded SHA-256 (rejecting a changed module) and verifies detached plugin signatures (accepting the matching key, rejecting a wrong key or tampered signature)

The 42 Tauri commands themselves are thin wrappers over the core crates (which are covered by the workspace suites); their glue is checked by `cargo clippy --all-targets -- -D warnings` and `cargo check --all-targets`. Backend localization (English/Simplified Chinese API errors, adapter names and bundle-derived data) is covered by the `diag-core` i18n unit tests and exercised by the headless smoke test below.

### Headless smoke test (`--smoke-test`)

`diagharbor-desktop --smoke-test` runs the real desktop library (`diagharbor_desktop_lib::smoke_test()`) without opening a window or requiring a WebView:

- resolves the language from `DIAGHARBOR_LANG` (default English) and sets the backend language
- builds the adapter registry and requires at least one registered adapter
- writes a synthetic bundle (`etc/os-release`, `etc/hostname`, `var/log/app.log`) into a temporary directory, imports it through `import_bundle_with_registry`, renders both Markdown and HTML reports, opens a SQLite store in a temporary data directory and lists notebooks
- checks that a `NotFound` error localized to Simplified Chinese contains `未找到`
- prints a JSON summary (`ok`, `app`, `version`, `lang`, `adapters`, `bundle_id`, `files`, `events`, `findings`, `report_*_bytes`, `notebooks`) and exits 0; failures print a JSON error to stderr and exit 1

It is run in `.github/workflows/ci.yml` for Windows, Linux and macOS after the release build, and locally against the built binary:

```powershell
$exe = 'apps\desktop\src-tauri\target\release\diagharbor-desktop.exe'
# The release binary uses the Windows GUI subsystem, so capture stdout via Start-Process.
Start-Process -FilePath $exe -ArgumentList '--smoke-test' -Wait -NoNewWindow -RedirectStandardOutput smoke-en.json
Get-Content smoke-en.json
$env:DIAGHARBOR_LANG = 'zh-CN'
Start-Process -FilePath $exe -ArgumentList '--smoke-test' -Wait -NoNewWindow -RedirectStandardOutput smoke-zh.json
Get-Content smoke-zh.json
Remove-Item Env:DIAGHARBOR_LANG
```

## Desktop frontend tests (Vitest)

`npm test` in `apps/desktop` runs 19 Vitest tests in jsdom with the Tauri IPC layer mocked:

- `src/lib/api.test.ts` (5): error mapping (`ApiError`, JSON strings, plain strings), `importBundle` passphrase normalization, `loadPlugin` signature/public-key arguments, signing/verification/trusted-key argument normalization, rejected invokes wrapped in `ApiError`
- `src/lib/format.test.ts` (4): byte sizes, Windows/POSIX path helpers, hash shortening, labels and line counts
- `src/lib/i18n.test.ts` (5): English passthrough, Simplified-Chinese lookup, variable interpolation, missing-key fallback, unknown-placeholder preservation
- `src/lib/i18n-provider.test.tsx` (1): the provider renders children and exposes the translation function
- `src/pages/Settings.test.tsx` (3): Settings plugin loading requires signature and public key together, forwards both when supplied, and loads unsigned plugins when omitted
- `src/pages/Merge.test.tsx` (1): Merge pages the 700-event timeline (500 → Show 200 more) and 250 undated events (200 → Show more) instead of hard-capping them

These are component/unit tests with mocked IPC, **not** WebDriver/tauri-driver end-to-end tests of the packaged app.

## Desktop end-to-end test

`apps/desktop/e2e/desktop-e2e.mjs` is a dependency-free Node script that talks W3C WebDriver directly to `tauri-driver`, which drives the real release executable through the platform WebDriver (`msedgedriver`/WebView2 on Windows, `WebKitWebDriver`/WebKitGTK on Linux). The script selects `diagharbor-desktop.exe` and `msedgedriver` on Windows, and `diagharbor-desktop` and `WebKitWebDriver` elsewhere; both can be overridden with `DIAGHARBOR_E2E_APP`, `MSEDGEDRIVER` and `TAURI_DRIVER`.

Requirements (Windows, verified locally):

- `tauri-driver` 2.2.0 on `PATH` (or `TAURI_DRIVER=/path/to/tauri-driver.exe`)
- `msedgedriver` matching the installed WebView2/Edge version (or `MSEDGEDRIVER=/path/to/msedgedriver.exe`); verified with 159.0.4402.78
- An **E2E-config** release build: `npm run build:e2e` (= `tauri build --config src-tauri/tauri.e2e.conf.json --no-bundle`). `tauri.e2e.conf.json` is a test-only overlay that adds `"additionalBrowserArgs": "--remote-debugging-port=0"` to the main window; the production `tauri.conf.json` is untouched. Rebuild the normal release (`npm run tauri build`) before shipping.
- A host where WebView2 accepts remote debugging. On elevated Windows hosts with UAC disabled, WebView2 ≥150 ignores environment/`WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` injection, which is why the E2E config sets the argument through Tauri's window configuration instead.

Requirements (Linux, configured for CI but not yet observed on a real machine here):

- `webkit2gtk-driver` (provides `WebKitWebDriver`), `xvfb`, and the same Tauri/WebKitGTK build dependencies as the desktop build job
- `tauri-driver` installed with `cargo install tauri-driver --locked`
- The E2E-config build, then `xvfb-run -a node e2e/desktop-e2e.mjs` with `WEBKIT_DISABLE_COMPOSITING_MODE=1` and `WEBKIT_DISABLE_DMABUF_RENDERER=1`

```powershell
cd apps\desktop
npm run build:e2e
$env:MSEDGEDRIVER = 'D:\Temp\diagharbor-driver\bin\msedgedriver.exe'   # optional override
npm run e2e
```

What the script does: starts `tauri-driver` (ports 4455/5455), creates a WebDriver session for `diagharbor-desktop.exe` with an isolated temporary `DIAGHARBOR_DATA_DIR`, writes a temporary directory bundle (`etc/os-release` "E2E Linux 1", `etc/hostname`, `var/log/app.log` with three ERROR lines), then through the real UI:

- Dashboard loads and shows "Local only" / "No uploads" (or the Chinese equivalents)
- Import page imports the directory bundle and shows `Imported`/`已导入`, adapter `generic` and "E2E Linux 1"
- Findings page shows `ERR-001` marked `Inferred`/`推断`
- Explorer lists `hostname` and `os-release`
- Settings page loads
- Evidence page loads and mentions the manifest

Last run in this environment: PASS (Windows 11 x64, v0.5.0 E2E-config build). The Linux GUI E2E job (`desktop-e2e-linux` in `.github/workflows/ci.yml`) passed in GitHub Actions CI on the v0.5.2 main run (run 52452795080): ubuntu-22.04 with `webkit2gtk-driver`, `xvfb` and `tauri-driver` 2.2.0 drove the real Linux release build through `WebKitWebDriver`. v0.5.2 passes the absolute `/usr/bin/WebKitWebDriver` path because `tauri-driver --native-driver` requires a path rather than a bare command name (v0.5.1 failed with `can not find the supplied binary path WebKitWebDriver`). macOS has no WebDriver E2E because `tauri-driver` does not support macOS.

## Platform verification

| Platform | Rust workspace (fmt/clippy/test) | Desktop backend | Frontend (lint/typecheck/Vitest/build) | Desktop app / E2E |
| --- | --- | --- | --- | --- |
| Windows 11 x64 (Rust 1.100.1, Node 22) | Passed for v0.5.0 (243 tests + 3 ignored upstream), v0.6.0 (252 tests + 3 ignored upstream), v0.7.0 (267 tests + 3 ignored upstream + 1 ignored SDK doctest) v0.8.0 (284 tests + 3 ignored upstream + 1 ignored SDK doctest) and v0.9.0 (297 tests + 3 ignored upstream + 1 ignored SDK doctest; clippy `-D warnings`; fmt) | Passed for v0.5.0 (5 tests, clippy `-D warnings`, fmt, `--smoke-test` in English and zh-CN) | Passed for v0.5.0 (19 Vitest tests incl. i18n translation/provider, lint, typecheck, build) | Release build + WebDriver E2E passed for v0.5.0; NSIS installer built |
| Linux Docker (`rust:1.100.1-bookworm`, Node 22.24.0) | Passed for v0.5.0 (243 tests + 3 ignored upstream; clippy `-D warnings`; fmt) | Built in Linux for v0.3.0 (`cargo test` not run inside Docker) | Passed for v0.3.0 (lint, typecheck, 13 Vitest tests, Vite build; run in `node:22-bookworm`); v0.5.0 frontend run pending in CI | `DiagHarbor_0.3.0_amd64.deb` and `DiagHarbor-0.3.0-1.x86_64.rpm` built with WebKitGTK 4.1; not installed/launched in a GUI; AppImage not built locally |
| Linux GitHub Actions (`ubuntu-latest` / `ubuntu-22.04`) | Passed on `ubuntu-latest` for v0.2.0, v0.5.2, v0.6.0, v0.7.0, v0.8.0 and v0.9.0 (Rust workspace tests; v0.6.0 run 52483874792, v0.7.0 run 52493923320, v0.8.0 run 52498077583, v0.9.0 run 52499187501) | `ubuntu-22.04` desktop build failed on v0.2.0 at apt install (`libappindicator3-dev` conflicts with `libayatana-appindicator3-dev`); fixed in v0.3.0; v0.5.2, v0.6.0, v0.7.0, v0.8.0 and v0.9.0 desktop build (`deb`) and `--smoke-test` passed | Passed on `ubuntu-latest` for v0.2.0, v0.5.2, v0.6.0, v0.7.0, v0.8.0 and v0.9.0 (lint, typecheck, 19 Vitest tests, build) | v0.5.2, v0.6.0, v0.7.0, v0.8.0 and v0.9.0: `desktop-e2e-linux` GUI E2E **passed** under `xvfb` with `WebKitWebDriver`; Release workflow uploaded `.deb` and `.AppImage` (v0.6.0 run 52483884281, v0.7.0 run 52493936676, v0.8.0 run 52498087872, v0.9.0 run 52499194501) |
| macOS GitHub Actions (`macos-15-intel`) | Passed (Rust workspace tests) for v0.2.0 on `macos-latest`; on 2026-12-29 GitHub-hosted arm64 `macos-latest` runners were capacity-constrained (`The job was not acquired by Runner of type hosted even after multiple attempts`), so v0.5.0–v0.5.2 macOS jobs stayed queued/cancelled. v0.5.3 moved macOS CI and Release jobs to the Intel `macos-15-intel` runner: `Rust (macos-15-intel)` passed on the v0.5.3 main run 52469322782, the v0.6.0 run 52483874792, the v0.7.0 run 52493923320 and the v0.9.0 run 52499187501; on the v0.8.0 CI run 52498077583 the macOS jobs were cancelled because the v0.9.0 push to `main` superseded the run (`concurrency: cancel-in-progress`), and the v0.8.0 code was verified on macOS by the v0.9.0 run on the superset commit | Passed on `macos-15-intel` for v0.5.3 (run 52469322782), v0.6.0 (run 52483874792), v0.7.0 (run 52493923320) and v0.9.0 (run 52499187501): `--smoke-test` + universal `x86_64` + `arm64` app bundle; v0.8.0 macOS app build and upload passed in Release run 52498087872; passed (5 backend tests + app/dmg build) for v0.2.0 | Not run on macOS (frontend job runs on Ubuntu) | `DiagHarbor_0.2.0_aarch64.dmg` and `.app.tar.gz` built by the Release workflow for v0.2.0; v0.5.3 Release run 52469329994, v0.6.0 run 52483884281, v0.7.0 run 52493936676, v0.8.0 run 52498087872 and v0.9.0 run 52499194501 uploaded `DiagHarbor_<version>_universal.dmg` and `DiagHarbor_universal.app.tar.gz`; not launched interactively or covered by E2E (no `tauri-driver` support for macOS) |
| macOS local | Not built or tested locally (no macOS host in this environment) | — | — | — |

The Linux Rust verification is run as:

```powershell
docker run --rm -v "D:\DiagHarbor:/src" -v dh-linux-target:/tmp/target -w /src -e CARGO_TARGET_DIR=/tmp/target rust:1.100.1-bookworm bash -c 'export PATH=/usr/local/cargo/bin:$PATH; rustup component add rustfmt clippy && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace'
```

The Linux frontend verification copies `apps/desktop` (excluding `node_modules` and `src-tauri/target`) into `node:22-bookworm` and runs `npm ci`, `npm run lint`, `npm run typecheck`, `npm test` and `npm run build`.

The Linux desktop packages are built in `rust:1.100.1-bookworm` with WebKitGTK 4.1 dev packages (`libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libxdo-dev`, `libssl-dev`, `patchelf`, `rpm`), Node 22.24.0, and `npm run tauri build -- --bundles deb,rpm`; the script copies the repository (excluding build outputs) into the container and writes the `.deb`/`.rpm` to an output directory. The same Linux dependency set (minus the removed `libappindicator3-dev`) is used by `.github/workflows/ci.yml` and `release.yml`.

## What is not covered yet

- **Real vendor bundles for three adapters**: SOSReport and Replicated Troubleshoot are validated against public upstream samples (above); SUSE supportconfig, DevDiag Capsule and ReproPack still rely on synthetic fixtures modeled on upstream source. Real authorized, redacted vendor bundles are still needed.
- **Fuzz harnesses run only in bounded sessions**: `fuzz/` contains `cargo-fuzz` targets (`fuzz_archive`, `fuzz_parser`, `fuzz_redact`) with its own detached workspace and README. They were smoke-run locally on Windows (2,000 / 3,000 / 77 runs, no crash) and run for longer in Linux Docker (`rust:1.100.1-bookworm`, nightly, `cargo-fuzz 0.13.2`): `fuzz_archive` 1,982,141 runs in 180 s, `fuzz_parser` 567,480 runs in 180 s, `fuzz_redact` 1,223 runs in 90 s, all no crash. `.github/workflows/fuzz.yml` schedules them weekly on `ubuntu-latest` (Mondays 03:17 UTC, 60 s per target by default, manual dispatch supported). The Windows nightly/ASAN fuzz build currently fails linking `sevenz_rust2.dll` (`LNK2001 main`), so fuzzing runs on Linux. These sessions are not a substitute for sustained fuzzing; arbitrary-byte `proptest` cases remain the regular coverage. See [fuzz/README.md](../fuzz/README.md).
- **Desktop E2E scope**: the WebDriver script covers import, Dashboard, Findings, Explorer, Settings and Evidence only; Timeline, Compare, Nested, Merge, Notebooks, Reports and the plugin-loading UI are covered by Vitest component tests and core-crate tests, not E2E. It runs on Windows locally and is configured to run in CI on Linux under `xvfb` (`desktop-e2e-linux` job); macOS has no `tauri-driver` support and therefore no E2E. It needs the E2E-config build and a matching platform WebDriver (`msedgedriver` or `WebKitWebDriver`).
- **Desktop command glue** for `check_bundle_updates`, `export_report` templates/branding, `list_nested_archives` / `inspect_nested_archive`, `merge_bundles`, notebook commands, signing/trusted-key commands and encrypted-bundle session passphrases (covered by `cargo clippy`/`cargo check` and core-crate tests, not by desktop integration tests)
- **Runtime testing of Linux and macOS desktop apps**: the headless `--smoke-test` runs the desktop library on CI operating systems where a runner is available (Windows and Linux passed on v0.5.2; on v0.5.3 the macOS `--smoke-test` also passed on `macos-15-intel`, run 52469322782, after arm64 `macos-latest` runners were unavailable on 2026-12-29), and the Linux GUI E2E job passed on v0.5.2 and v0.6.0, driving the real Linux build under `xvfb` with `WebKitWebDriver`. On v0.6.0 the smoke test passed on all three platforms in CI run 52483874792. However no physical Linux or macOS machine was available in this environment, so neither app has been installed from a package, launched on real desktop hardware, or manually exercised. macOS is not covered by WebDriver E2E. AppImage and `.deb` are produced by the Release workflow; the local Docker script can also build `.rpm`.
- **Localization coverage**: UI, backend Rust API errors/findings/bundle-derived fields, and CLI help/human-readable output are localized (see [LOCALIZATION.md](LOCALIZATION.md)). Report templates (HTML/Markdown headings and labels), producer/third-party finding text, raw log/file content, OS/package names and some low-level Rust/OS/SQLite error details remain English.
- **ZipCrypto-encrypted archives** (rejected explicitly by design; AES-encrypted ZIP and 7z have fixtures). Other encrypted containers (RAR, encrypted TAR variants) are unsupported.
