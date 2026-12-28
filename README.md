# DiagHarbor

**Every Diagnostic. One Workbench.**

DiagHarbor is a universal, format-agnostic, privacy-first support bundle workbench. It imports diagnostic bundles from many sources, normalises them into one epistemic Intermediate Representation (IR), and lets you explore, search, correlate, compare, verify, redact and report on the evidence — **entirely on your own machine**.

It is not a log viewer and not a monitoring tool. It is an evidence workbench for support engineers, SREs, platform teams and incident responders who receive diagnostic bundles from customers, field engineers and production hosts.

> Status: **v0.4.0 — Simplified Chinese (简体中文) language pack and Chinese introduction.** v0.4.0 adds a switchable Simplified Chinese language pack covering the whole desktop UI (sidebar, all 12 pages, badges, dialogs and settings; English remains the default fallback). Since v0.1.0: a sandboxed WebAssembly plugin runtime (`diag-adapter-wasm`, CLI `--plugin`, desktop Settings page) with optional detached plugin signatures, a hard wall-clock deadline enforced by killing a helper runner process in the CLI and desktop app, and persisted desktop plugin records; AES-encrypted ZIP (AE-1/AE-2) and AES-256 encrypted 7z archives (including encrypted headers) with passphrases via CLI `--archive-passphrase-env` and a session-only desktop passphrase; portable percent-encoding of non-portable entry names so real Linux bundles (sosreport, troubleshoot) import; encrypted signing key files (Argon2id + AES-256-GCM) and desktop key generation/signing with a local pinned trusted-key list; content-hash bundle update detection (files and directory trees); report templates and branding; Ed25519 signed manifests; cross-host bundle merge (`diag-merge`); saved analysis notebooks (`diag-notebook`); in-memory nested archive inspection (ZIP/7z/TAR/GZ/XZ); a SUSE `supportconfig` adapter; `proptest` suites; `cargo-fuzz` targets under `fuzz/` with a weekly scheduled CI workflow; Vitest component tests and a WebDriver/tauri-driver end-to-end script for the desktop UI; validation against public upstream sample bundles; Linux desktop `.deb`/`.rpm` packages built in Docker; and GitHub Actions builds/tests on Windows, Linux and macOS (Rust workspace tests, frontend checks, desktop backend tests and app bundles). See [docs/TESTING.md](docs/TESTING.md) for the exact platform verification matrix. Everything described below as implemented is backed by real code and tests; everything not implemented or only partially exposed is listed explicitly under [Not implemented / limitations](#not-implemented--limitations). See [docs/ROADMAP.md](docs/ROADMAP.md).

---

## 中文简介

**DiagHarbor（诊断港）** 是一个完全本地运行、隐私优先的通用支持包（support bundle）取证工作台。

它可以从内容而非扩展名识别并流式读取 ZIP / 7z / TAR / TAR.GZ / TAR.XZ 与普通目录，借助可扩展的适配器（SOSReport、SUSE supportconfig、Replicated Troubleshoot、DevDiag、ReproPack 及通用归档回退）将各类诊断包归一化为统一的中间表示（IR），然后提供安全浏览、全文搜索、UTC 时间线、跨主机合并与关联、前后版本对比、基于规则的发现、嵌套归档内存检查、声明式笔记本查询、脱敏预览，以及带 SHA-256 清单与可选 Ed25519 签名校验的离线报告导出。

设计原则：

- **不释放、不执行、不上传**：诊断包只读流式读取，绝不释放到磁盘；导入内容仅作为惰性文本渲染，绝不执行其中脚本；没有任何网络调用、遥测或自动上传。
- **认知诚实**：每个值和发现都明确标注为 `Observed`（已观测）、`Inferred`（推断）或 `Unknown`（未知）；完整性校验绝不被伪装成真实性证明。
- **界面支持中文**：桌面端内置简体中文语言包，可在侧边栏或“设置”页随时切换 English / 简体中文，语言偏好保存在本地。

> 说明：桌面端界面已提供完整简体中文语言包；后端返回的 Rust 错误信息、诊断细节以及 CLI 输出仍为英文。

---

## Why DiagHarbor

- **Format-agnostic import** — ZIP, 7z, TAR, TAR.GZ, TAR.XZ and plain directories, detected from content rather than file extensions; AES-encrypted ZIP entries and AES-256 encrypted 7z archives (including encrypted headers) can be read with a passphrase (ZipCrypto is still rejected).
- **Adapter system** — independent adapters for SOSReport, SUSE supportconfig, Replicated Troubleshoot Support Bundle, DevDiag Capsule, ReproPack, plus a Generic Archive fallback. Unsupported upstream versions are rejected explicitly instead of guessed.
- **Epistemic honesty** — every value and finding is `Observed`, `Inferred` or `Unknown`. Findings are always `Inferred`. Integrity is never presented as authenticity.
- **Hardened archive reading** — no extraction to disk, no symlink following, bounded entry count / sizes / compression ratio / nesting depth, cooperative cancellation.
- **Local-only by design** — no network calls, no telemetry, no automatic uploads. The desktop CSP blocks all remote origins.
- **Offline reports** — standalone HTML with inline CSS, strict CSP, escaped data, no scripts, no external requests; Markdown and JSON exports too.

## Features

| Area | What works |
| --- | --- |
| Universal Import | Content-based detection of ZIP / 7z / TAR / TAR.GZ / TAR.XZ / directory; streaming reads; progress events and cancellation; strict limits against bombs, traversal, symlinks, devices, FIFOs, duplicate paths; non-portable names (`:`, `?`, `*`, reserved device names, trailing dots) are percent-encoded into safe keys |
| Adapters | SOSReport, SUSE supportconfig (`beta`, supportutils 3.x), Replicated Troubleshoot, DevDiag Capsule, ReproPack, Generic Archive; adapter registry with confidence-based selection and explicit unsupported-version rejection |
| Encrypted archives | AES-encrypted ZIP (AE-1/AE-2) and AES-256 encrypted 7z archives (including encrypted headers) decrypted in memory with a passphrase (CLI `--archive-passphrase-env`, desktop Import passphrase field kept in memory for the session); ZipCrypto entries are rejected explicitly |
| Unified IR | `DiagnosticBundle` with metadata, source, host, OS, hardware, runtime, packages, services, containers, processes, network, files, logs, events, findings and evidence, each with provenance and trust state; JSON Schema Draft 2020-12 validation |
| Explorer | Three-pane UI (file tree, safe viewer, metadata); raw chunked viewer with encoding-error reporting and binary hex preview; pretty-printing of JSON/YAML/TOML; content/log search and path search; SHA-256 per file |
| Timeline | UTC-normalised merged timeline from multiple log sources; only explicit UTC / numeric-offset timestamps become dated; naive, syslog and `-00:00` timestamps stay undated with raw text preserved; kind/severity/source/text/range filters; surrounding-event context |
| Bundle Diff | Before vs after diff for system fields, runtime, packages, services, containers, network, files, log files, event counts and per-source counts; line-level text diffs; ADDED / REMOVED / MODIFIED / UNCHANGED / UNKNOWN; files matched by normalised path only |
| Evidence & Integrity | SHA-256 manifest generation, schema validation, file + bundle-field verification, explicit integrity ≠ authenticity statement; optional detached Ed25519 signatures (`keygen`, `manifest --sign-key`, `verify --signature --public-key`) that upgrade to `signed_trusted` only when integrity passes, the signature is valid and the expected key matches; optional passphrase-protected key files (Argon2id + AES-256-GCM); CLI exit code 6 on verification failure; desktop Evidence page previews/saves manifests, generates keys, signs manifests, pins trusted public keys locally and verifies optional signatures |
| Nested archives | Nested ZIP/7z/TAR/TAR.GZ/TAR.XZ entries are flagged at import and can be opened on demand **in memory** (never extracted) with explicit depth/total/size budgets and the same name/symlink/ratio checks — CLI `nested` and desktop Nested page |
| Redaction | Built-in detectors for API keys, access tokens, passwords, JWT, Bearer tokens, private keys, database URLs, emails, IPs, phone numbers and sensitive env vars; custom regex rules; whitelist; before/after preview; originals never modified |
| Reports | Standalone offline HTML (inline CSS, `default-src 'none'` CSP), Markdown summary and JSON export; templates `standard` / `executive` / `minimal`; optional organization, footer and validated accent colour; automatic redaction by default; optional diff section and verification section; refuses to overwrite inputs or existing outputs |
| Merge & Notebooks | `diag-merge`: merged UTC timeline across bundles with per-host labels, host summaries and anchor-based correlation clusters (`cross_host` flagged) — CLI `merge` and desktop Merge page; `diag-notebook`: declarative, deterministic saved queries (search, timeline, findings filters — no scripts) stored in the local SQLite database — CLI `notebook` and desktop Notebooks page |
| Desktop app | Tauri 2 + React 19 + TypeScript + Tailwind with 12 pages: Dashboard (with content-hash source-change detection and in-place re-import), Import (optional archive passphrase), Explorer, Timeline, Compare, Findings, Nested, Merge (paged previews), Notebooks, Reports (templates and branding), Evidence (manifests, key generation, signing, pinned trusted keys and signed verification), Settings (language selector, WASM plugin load/remove, optional signature verification) — every view calls the real Rust backend; bilingual UI with switchable English / 简体中文 (hand-maintained Chinese dictionary, English fallback) |
| CLI | `diag-harbor` with `inspect`, `files`, `search`, `timeline`, `diff`, `manifest`, `verify`, `export`, `adapters`, `keygen`, `plugin-sign`, `merge`, `nested`, `notebook` (`add`/`list`/`run`/`delete`); `--json`; stable error codes and exit codes |
| Extensibility | `DiagnosticAdapter` trait, `AdapterRegistry::register`, reference adapter crate [`crates/diag-adapter-example`](crates/diag-adapter-example), sandboxed WebAssembly plugins via `diag-adapter-wasm` with CLI `--plugin` and desktop Settings loading (zero host imports, memory/fuel/size limits, hard 30 s wall-clock deadline enforced by killing a helper runner process, optional detached Ed25519 plugin signatures, host-side IR sanitisation), [docs/ADAPTER_SDK.md](docs/ADAPTER_SDK.md) |

## Quick start

### Prerequisites

- Rust 1.93+ (tested with Rust 1.100.1, MSVC toolchain on Windows 11)
- Node.js 20+ and npm (for the desktop UI)
- Tauri 2 prerequisites for your platform (WebView2 on Windows)

### Build and test the core + CLI

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```

The CLI binary is `target/debug/diag-harbor` (or `target/release/diag-harbor`).

### Use the CLI

```powershell
# Summary of a bundle (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or a directory)
diag-harbor inspect C:\bundles\sosreport-host-2026.tar.xz

# Full Unified Diagnostic IR as JSON
diag-harbor inspect --json C:\bundles\sosreport-host-2026.tar.xz

# List entries, filtered
diag-harbor files C:\bundles\bundle.zip --path var/log --category log

# Streaming content search with regex, context and filters
diag-harbor search C:\bundles\bundle.zip "connection refused" --regex --context 2 --ext .log

# UTC timeline; undated events are reported separately
diag-harbor timeline C:\bundles\bundle.zip --from 2025-01-01T00:00:00Z --severity error,warning

# Compare two bundles (before vs after)
diag-harbor diff C:\bundles\before.tar.gz C:\bundles\after.tar.gz --json

# Integrity manifest (refuses to overwrite) and verification (exit 6 on failure)
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json
diag-harbor verify C:\bundles\bundle.zip --manifest C:\evidence\manifest.json

# Signed manifest: generate a local Ed25519 key, sign the exact manifest bytes, verify with the expected public key
diag-harbor keygen C:\keys\diagharbor.key.json
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json --sign-key C:\keys\diagharbor.key.json
diag-harbor verify C:\bundles\bundle.zip --manifest C:\evidence\manifest.json --signature C:\evidence\manifest.json.sig.json --public-key C:\keys\diagharbor.key.json

# Passphrase-protected signing key (Argon2id + AES-256-GCM) read from an environment variable
$env:DIAG_KEY_PASSPHRASE = "..."
diag-harbor keygen C:\keys\diagharbor.key.json --passphrase-env DIAG_KEY_PASSPHRASE
diag-harbor manifest C:\bundles\bundle.zip -o C:\evidence\manifest.json --sign-key C:\keys\diagharbor.key.json --passphrase-env DIAG_KEY_PASSPHRASE

# AES-encrypted ZIP or 7z bundle: passphrase is read from an environment variable, never a command-line value
$env:DIAG_ARCHIVE_PASSPHRASE = "..."
diag-harbor --archive-passphrase-env DIAG_ARCHIVE_PASSPHRASE inspect C:\bundles\encrypted.zip

# Offline HTML report with default redaction; optional diff + verification sections; templates and branding
diag-harbor export C:\bundles\bundle.zip --format html -o report.html --diff-with C:\bundles\after.zip --manifest C:\evidence\manifest.json
diag-harbor export C:\bundles\bundle.zip --format html -o exec.html --template executive --organization "Platform SRE" --footer "Confidential" --accent "#1f6feb"

# Merge several bundles into one UTC timeline with cross-host correlation clusters
diag-harbor merge C:\bundles\web-01.zip C:\bundles\db-01.zip --label web --label db --window 5m

# Inspect a nested archive in memory (list candidates, then preview a bounded file)
diag-harbor nested C:\bundles\bundle.zip
diag-harbor nested C:\bundles\bundle.zip logs/support.tar.gz --file var/log/app.log --max-bytes 8192

# Saved deterministic notebooks (stored in the local SQLite database)
diag-harbor notebook add "errors-last-day" --description "Errors and warnings in logs" --search "error" --ext .log --min-finding-severity error
diag-harbor notebook list
diag-harbor notebook run errors-last-day C:\bundles\bundle.zip --max-hits 100

# Load a sandboxed third-party WebAssembly adapter plugin (repeatable global flag)
diag-harbor --plugin C:\plugins\acme-adapter.wasm inspect C:\bundles\bundle.zip --json
diag-harbor --plugin C:\plugins\acme-adapter.wasm adapters --json

# Sign a plugin's exact .wasm bytes and load it with signature verification
diag-harbor plugin-sign C:\plugins\acme-adapter.wasm --sign-key C:\keys\diagharbor.key.json
diag-harbor --plugin C:\plugins\acme-adapter.wasm --plugin-signature C:\plugins\acme-adapter.wasm.sig.json --plugin-public-key C:\keys\diagharbor.key.json adapters --json
```

The notebook database defaults to the platform data directory (`%APPDATA%\dev.diagharbor.workbench\diagharbor.db` on Windows) and can be overridden with `--db` or `DIAGHARBOR_DB`. The desktop app stores its database and reports in `%APPDATA%\dev.diagharbor.workbench\` by default; set `DIAGHARBOR_DATA_DIR` to isolate it (used by the end-to-end tests).

Every command supports `--json`; errors are emitted as JSON on stderr and exit codes are stable:

| Exit code | Meaning | Error code |
| --- | --- | --- |
| 0 | Success | — |
| 2 | CLI usage error (Clap) | — |
| 3 | Not found / IO | `E_NOT_FOUND`, `E_ENTRY_NOT_FOUND`, `E_IO` |
| 4 | Invalid archive / security violation / limit exceeded | `E_INVALID_ARCHIVE`, `E_SECURITY`, `E_LIMIT` |
| 5 | Unsupported format / parse / schema / adapter error | `E_UNSUPPORTED_FORMAT`, `E_PARSE`, `E_SCHEMA`, `E_ADAPTER` |
| 6 | Verification failed | `E_VERIFICATION` |
| 7 | Export refused or failed (e.g. overwrite protection) | `E_EXPORT` |
| 8 | Database error | `E_DATABASE` |
| 10 | Other | `E_OTHER` |
| 130 | Cancelled | `E_CANCELLED` |

### Run the desktop app

```powershell
cd apps\desktop
npm install
npm run tauri dev        # development: Vite on :1420 + Tauri window
```

Build a release binary and Windows NSIS installer:

```powershell
cd apps\desktop
npm run tauri build -- --bundles nsis
```

Artifacts are written under `apps\desktop\src-tauri\target\release\` (executable) and `apps\desktop\src-tauri\target\release\bundle\nsis\` (installer). See [Building the Windows installer](#building-the-windows-installer).

### Frontend checks

```powershell
cd apps\desktop
npm run lint
npm run typecheck
npm test          # Vitest component/unit tests with mocked Tauri IPC
npm run build
```

Desktop WebDriver end-to-end test (Windows, optional — requires `tauri-driver` on `PATH` and a matching `msedgedriver`):

```powershell
cd apps\desktop
npm run build:e2e     # release build using src-tauri/tauri.e2e.conf.json (test-only remote debugging)
npm run e2e           # node e2e/desktop-e2e.mjs; DIAGHARBOR_APP / MSEDGEDRIVER / TAURI_DRIVER override defaults
```

The E2E configuration is separate from the production `tauri.conf.json` and is only used by `build:e2e`; rebuild the normal release (`npm run tauri build`) before shipping. See [docs/TESTING.md](docs/TESTING.md#desktop-end-to-end-test).

## Project layout

```
DiagHarbor/
├── Cargo.toml                     # Rust workspace
├── LICENSE                        # Apache-2.0
├── README.md
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── docs/
│   ├── ARCHITECTURE.md            # Layers, data flow, crate responsibilities
│   ├── ADAPTER_SDK.md             # Writing, versioning and sandboxing adapters (WASM ABI v1)
│   ├── DATA_MODEL.md              # Unified Diagnostic IR and epistemic rules
│   ├── FORMAT_SUPPORT.md          # Archives, adapters, upstream references, limits
│   ├── SECURITY.md                # Threat model and hardening controls
│   ├── ROADMAP.md                 # Phases, status, future work
│   └── TESTING.md                 # Test strategy, fixtures, how to run
├── schemas/
│   ├── diagnostic-bundle.schema.json
│   ├── diagnostic-event.schema.json
│   ├── diagnostic-finding.schema.json
│   └── manifest.schema.json
├── crates/
│   ├── diag-core/                 # IR model, errors, deterministic analysis rules
│   ├── diag-archive/              # Format detection + hardened archive readers
│   ├── diag-schema/               # JSON Schema validation + version compatibility
│   ├── diag-parser/               # Text decoding, timestamps, structured docs, log lines
│   ├── diag-adapters/             # Adapter trait/registry, import pipeline, adapters
│   ├── diag-adapter-wasm/         # Sandboxed WebAssembly plugin runtime (wasmi, ABI v1)
│   ├── diag-search/               # Streaming content search + path search
│   ├── diag-timeline/             # Timeline construction and context windows
│   ├── diag-diff/                 # Structured and line-level bundle diff
│   ├── diag-evidence/             # SHA-256 manifests, Ed25519 signatures, verification
│   ├── diag-redact/               # Built-in + custom redaction rules
│   ├── diag-report/               # Offline HTML / Markdown / JSON reports, templates, branding
│   ├── diag-store/                # SQLite persistence (bundles, reports, settings, notebooks)
│   ├── diag-merge/                # Cross-host bundle merge and correlation clusters
│   ├── diag-notebook/             # Deterministic saved analysis notebooks
│   ├── diag-cli/                  # `diag-harbor` command-line interface
│   ├── diag-tests/                # Cross-crate security, adapter and pipeline tests
│   └── diag-adapter-example/      # Reference third-party adapter (AcmeDiag, toy format)
├── fuzz/                          # cargo-fuzz harnesses (detached workspace; weekly CI schedule)
├── apps/
│   └── desktop/
│       ├── package.json
│       ├── src/                   # React + TypeScript UI (12 pages)
│       ├── scripts/               # Icon generator
│       └── src-tauri/             # Tauri 2 backend (thin layer over core crates)
└── .github/workflows/             # CI: Rust checks, frontend checks, multi-OS builds
```

## Architecture in one minute

```
                 ┌──────────────────────────────────────────────────────┐
  Bundle path ──▶│ diag-archive: detect format from content, validate   │
  (ZIP/7z/TAR/   │ names, enforce limits, expose streaming read_range   │
   GZ/XZ/dir)    └───────────────────────────┬──────────────────────────┘
                                             ▼
                 ┌──────────────────────────────────────────────────────┐
                 │ diag-adapters: run detectors → best supported match  │
                 │ (or reject unsupported version, or Generic fallback) │
                 │ parse into Unified Diagnostic IR (diag-core)         │
                 └───────┬───────────────┬───────────────┬──────────────┘
                         ▼               ▼               ▼
                  diag-search      diag-timeline     diag-diff
                  diag-redact      diag-evidence     diag-report
                         │               │               │
                         └───────────────┴───────────────┘
                                         ▼
                        diag-cli  ·  Tauri commands  ·  diag-store (SQLite)
```

All analysis crates operate on `diag_core::DiagnosticBundle` and `diag_archive::ArchiveReader`, so the CLI and the desktop app share exactly the same behaviour. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Security highlights

- Archives are **never extracted**; entries are read on demand through a validated `ArchiveReader`. Nested archives are opened only on explicit request, entirely in memory, with depth/total/size budgets.
- Path traversal, absolute paths, drive/UNC paths, control characters and duplicate normalised paths are rejected at open time. Non-portable names that occur in real Linux bundles (colons in sysfs PCI addresses/cgroup names, `< > " | ? *`, trailing dots/spaces, reserved Windows device names) are percent-encoded into safe keys instead of aborting the import; normalized paths never contain a colon, backslash or reserved device name.
- Symlinks, hardlinks, FIFOs and devices are listed but never followed or opened (`E_SECURITY` / `NotRegularFile`).
- Limits (defaults): 50,000 entries, 128 MiB per entry, 1 GiB total uncompressed, 100:1 compression ratio above 1 MiB, nesting depth 2. Stricter limits are used by tests.
- Imported content is untrusted text. The viewer renders React text nodes only; report HTML escapes every bundle-derived value (including branding fields); the desktop app has a strict CSP and the HTML report preview runs in a `sandbox=""` iframe.
- Redaction is a safety net, not a guarantee — always preview before exporting. SHA-256 integrity verification proves internal consistency, **not** authenticity or origin. A signed manifest reaches `signed_trusted` only when integrity passes, the Ed25519 signature is valid over the exact manifest bytes and the expected public key you supply matches; local key files are not a PKI. Keys are unencrypted by default, with optional Argon2id + AES-256-GCM passphrase protection; passphrases are read from environment variables or desktop input fields and never written to disk.
- Encrypted archives: AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (including encrypted headers) are decrypted in memory. ZipCrypto-encrypted ZIP entries are rejected explicitly because the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure. Other encrypted containers (RAR, encrypted TAR variants) are not supported. Desktop archive passphrases are kept in memory for the current app session only.
- WebAssembly adapter plugins (`--plugin` / desktop Settings) run in a `wasmi` sandbox with zero host imports, a fresh store per call, a 64 MiB memory ceiling, a deterministic fuel budget, a 30 s wall-clock deadline, bounded input/output/probe reads and host-side IR sanitisation (findings forced to `Inferred`, authenticity forced to `NotVerified`, schema validated). In the CLI and desktop app each plugin call runs in a helper subprocess that is **killed at the deadline** (hard preemption); library embedders without a runner keep the soft worker-thread deadline. Detached Ed25519 plugin signatures can be verified against an expected public key; unsigned plugins are still accepted. Desktop-loaded plugins are persisted as path + SHA-256 + optional signature info and re-validated at startup.

Full details: [docs/SECURITY.md](docs/SECURITY.md) and [SECURITY.md](SECURITY.md).

## Building the Windows installer

Requirements: Rust MSVC toolchain, Node.js, WebView2 (preinstalled on Windows 11), and network access on first build so Tauri can fetch NSIS if it is not already cached.

```powershell
cd apps\desktop
npm install
npm run tauri build -- --bundles nsis
```

Outputs:

- Executable: `apps\desktop\src-tauri\target\release\diagharbor-desktop.exe`
- Installer: `apps\desktop\src-tauri\target\release\bundle\nsis\DiagHarbor_0.4.0_x64-setup.exe`
- Linux packages (built in Docker, attached to the GitHub Release): `DiagHarbor_0.4.0_amd64.deb`, `DiagHarbor-0.4.0-1.x86_64.rpm`

The installer uses per-user install mode (`currentUser`) and the identifier `dev.diagharbor.workbench`.

## Not implemented / limitations

DiagHarbor is honest about what it does not do. The following are **not** implemented, or only partially exposed, in the current codebase:

- **WASM plugin isolation — partial** — the sandboxed runtime (`diag-adapter-wasm`, ABI v1), CLI `--plugin` flag and desktop Settings loading are implemented and tested. Detached Ed25519 plugin signatures can be verified (`plugin-sign`, `--plugin-signature`/`--plugin-public-key`, desktop Settings fields); unsigned plugins are still accepted, and plugin signatures reuse the local key-file trust model rather than a PKI. The 30 s wall-clock deadline is a hard deadline in the CLI and desktop app (each plugin call runs in a helper `diagharbor-plugin-runner` subprocess that is killed at the deadline); library embedders that do not use a runner fall back to a soft, cooperative worker-thread deadline backed by the fuel budget. The ABI is JSON-over-linear-memory rather than WASI (see [docs/ADAPTER_SDK.md](docs/ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1)).
- **Signed manifests — partial** — Ed25519 detached signing and verification exist in `diag-evidence`, the CLI (`keygen`, `manifest --sign-key`, `verify --signature --public-key`) and the desktop Evidence page (manifest preview/save, key generation, signing, local pinned trusted keys, verification). Keys are local files, not a PKI or transparency log; passphrase-protected key files are optional (unencrypted by default). A signature only counts as `signed_trusted` when you supply an expected public key or pin it in the desktop trusted-key list; without one a valid signature remains `not_verified`.
- **Bundle merge, notebooks and nested archive inspection** — implemented and tested in `diag-merge`, `diag-notebook` and `diag-archive` with CLI commands `merge`, `notebook`, `nested` and matching desktop pages (Merge, Notebooks, Nested). Notebooks are declarative queries only — no scripts are executed. The desktop Merge page pages its timeline (500 per step) and undated list (200 per step) with Show more / Show all; the CLI prints the full bounded result.
- **Encrypted archives — partial** — AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (content and headers) are decrypted in memory with a passphrase (CLI `--archive-passphrase-env`, desktop Import passphrase field kept in session memory). ZipCrypto-encrypted ZIP entries are rejected explicitly (the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure). Other encrypted containers (RAR, encrypted TAR variants) are not supported.
- **Nested archive recursion during import** — nested archives are flagged at import and opened only on explicit request (`nested`), never auto-extracted or recursively parsed.
- **Binary file content analysis** — binaries are listed, hashed and shown as hex preview only.
- **Remediation actions** — DiagHarbor never modifies the analysed host or runs bundle scripts.
- **Cloud/remote import, collaboration, telemetry** — intentionally out of scope; no network code exists.
- **Platform verification — Windows fully verified; Linux built/tested; macOS built/tested in CI but not interactively run** — the core, CLI, desktop backend and desktop frontend have been built and tested on **Windows 11 x64**, including the WebDriver E2E script. In Linux Docker containers the Rust workspace (fmt, clippy, tests) and frontend checks passed, and Linux desktop `.deb` and `.rpm` packages were built (not installed or run in a GUI). GitHub Actions CI has run the Rust workspace tests on Windows, Linux and macOS, the frontend checks, and desktop backend tests + app builds on Windows and macOS; the Ubuntu desktop build failed on v0.2.0 due to an apt package conflict, fixed in v0.3.0. macOS has not been launched interactively or covered by E2E; Linux/macOS runtime behaviour and installers other than the built `.deb`/`.rpm`/`.dmg`/NSIS artifacts are not claimed as verified. See [docs/TESTING.md](docs/TESTING.md#platform-verification).
- **Fuzz harnesses** — `proptest` property-based tests are implemented in `crates/diag-tests/tests/property_based.rs`. `cargo-fuzz` targets under [`fuzz/`](fuzz/README.md) (`fuzz_archive`, `fuzz_parser`, `fuzz_redact`) were smoke-run on Windows and run for longer in Linux Docker (`fuzz_archive` 1,982,141 runs in 180 s, `fuzz_parser` 567,480 runs in 180 s, `fuzz_redact` 1,223 runs in 90 s; no crash). A scheduled GitHub Actions workflow (`.github/workflows/fuzz.yml`, weekly on `ubuntu-latest`, default 60 s per target) runs them on demand. The Windows nightly/ASAN fuzz build currently fails linking `sevenz_rust2.dll` (`LNK2001 main`), so fuzzing runs on Linux. These bounded sessions are **not sustained fuzzing** and are not part of the default pull-request test suite.
- **Internationalization — UI only** — the desktop UI ships a hand-maintained Simplified Chinese dictionary (`apps/desktop/src/lib/locales/`, 898 keys) with a language switcher in the sidebar and Settings; missing keys fall back to the English source string rather than failing the build. Backend (Rust) error messages, diagnostic detail strings, bundle-derived data (finding titles/descriptions, adapter names, limitation notes) and CLI output remain English.
- **Desktop UI automated tests — partial** — Vitest component/unit tests cover the API argument/error layer, format helpers, i18n translation/interpolation/fallback and language switching, Settings plugin loading validation and Merge pagination with mocked Tauri IPC (`npm test`, 19 tests). The backend has 5 unit tests plus `cargo clippy --all-targets -- -D warnings`. A WebDriver/tauri-driver end-to-end script (`apps/desktop/e2e/desktop-e2e.mjs`) drives the real release build on Windows: import a directory bundle via the UI, then verify the Dashboard, Findings, Explorer, Settings and Evidence pages. It requires `tauri-driver`, a matching `msedgedriver`, an E2E-config build (`npm run build:e2e`) and a non-elevated/WebView2-compatible host; it is not run in CI.
- **More adapters** — SUSE `supportconfig` (supportutils 3.x) was added as `beta` from upstream source with synthetic fixtures. Other candidates such as `journalctl` bundles, Kubernetes cluster dumps, `docker save` diagnostics or Windows `Get-ComputerInfo`/`msinfo` bundles require upstream verification first and are not included.
- **Real-bundle validation — partial** — the SOSReport and Replicated Troubleshoot adapters have been validated against public upstream sample bundles (see [docs/FORMAT_SUPPORT.md](docs/FORMAT_SUPPORT.md#fixtures-and-provenance) and the env-gated tests in `crates/diag-tests/tests/upstream_public_bundles.rs`). The first real sosreport sample exposed colon/backslash entry names in sysfs/cgroup paths, which led to the portable percent-encoding fix. SUSE supportconfig, DevDiag Capsule and ReproPack still rely on synthetic fixtures; validation against real, authorized, redacted vendor bundles is still required.
- **Beta adapters** — SUSE supportconfig, DevDiag Capsule and ReproPack are `beta`: implemented from upstream source with synthetic fixtures; upstream formats may evolve.
- **SOSReport and Replicated Troubleshoot adapters are `stable`** for the synthetic fixtures and public upstream samples verified here; other real-world bundles may contain variations not yet covered. Fields from `sos_reports/manifest.json` are deliberately not mapped because that schema is not treated as stable. Fields inside supportconfig `summary.xml` `<customer>`/`<products>` are likewise preserved as raw evidence only.
- **Bundle update detection** — the desktop compares the source's SHA-256 content hash (regular files by size/mtime/SHA-256; directory sources by a tree hash over relative path, size and content hash, so in-place content edits are detected); metadata-only changes are reported as unchanged with a note. It is not exposed as a CLI command.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Data Model](docs/DATA_MODEL.md)
- [Format Support](docs/FORMAT_SUPPORT.md)
- [Adapter SDK](docs/ADAPTER_SDK.md)
- [Security](docs/SECURITY.md)
- [Testing](docs/TESTING.md)
- [Roadmap](docs/ROADMAP.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Upstream format references

Adapter implementations were written against upstream sources and documentation:

- SOSReport — [`sosreport/sos`](https://github.com/sosreport/sos)
- SUSE supportconfig — [`openSUSE/supportutils`](https://github.com/openSUSE/supportutils) (`bin/supportconfig`, `bin/supportconfig.rc`, script version 3.2.14)
- Replicated Troubleshoot Support Bundle — [`replicatedhq/troubleshoot`](https://github.com/replicatedhq/troubleshoot)
- DevDiag Capsule — [`meedoomastafa/devdiag`](https://github.com/meedoomastafa/devdiag)
- ReproPack — [`snarang181/repropack`](https://github.com/snarang181/repropack)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
