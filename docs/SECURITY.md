# Security Model

DiagHarbor processes hostile input by nature: support bundles come from customer machines, the field and the internet. This document describes the threat model, the controls that exist, and the controls that deliberately do not.

## Assets and trust boundaries

| Asset | Why it matters |
| --- | --- |
| The analyst's workstation | Bundles may try to escape the archive, exhaust memory/disk or execute code |
| Original bundles | Evidence integrity — must never be modified or overwritten |
| Sensitive data inside bundles | Credentials, tokens, keys, emails, IPs, phone numbers must not leak through reports |
| Report readers | Exported HTML must not execute scripts or contact remote hosts |

Trust boundary: **everything inside a bundle is untrusted** — archive names, headers, file contents, JSON/YAML/TOML, timestamps, log lines, manifests and embedded scripts.

## Threats and controls

### 1. Path traversal and malicious entry names

**Threat:** entries named `../../etc/passwd`, `/etc/shadow`, `C:\Windows\...`, `\\server\share`, `file:stream`, `CON`, `NUL`, control characters or NUL bytes.

**Control:** `diag-archive` normalises and validates every entry name at open time, before any content is read. Traversal, absolute/drive/UNC paths, control characters and NUL bytes fail closed with `E_SECURITY` (`PathTraversal`, `AbsolutePath`, `InvalidName`) and exit code 4. Names that are legitimate on Linux but not portable to Windows — `:` (for example sysfs `pci0000:00`), `< > " | ? *`, trailing dots/spaces and reserved device names (`CON`, `NUL`, `COM1`, ...) — are percent-encoded into the normalized key (`file:stream` → `file%3Astream`, `CON` → `%43ON`) rather than aborting the whole archive; the encoding is idempotent, never leaves a colon/backslash/reserved name in a normalized path, and a literal name colliding with an encoded form is rejected as a duplicate (`DuplicatePath`). Duplicate normalised paths are rejected. Nothing is ever extracted to disk.

**Tests:** `crates/diag-tests/tests/archive_security.rs` — `rejects_malicious_zip_entry_names`, `rejects_malicious_tar_entry_names`, `non_portable_entry_names_are_encoded_into_safe_keys`, duplicate path tests; `crates/diag-archive/src/path.rs` unit tests and the `normalize_entry_path_is_safe_and_idempotent` proptest.

### 2. Symlinks, hardlinks and special files

**Threat:** a symlink inside a bundle pointing at `/etc/shadow` or a host file; FIFOs or device nodes that block or have side effects when opened.

**Control:** entry kinds are classified from archive metadata (ZIP external attributes, TAR type flags). Non-regular entries are listed in the tree but reading them returns `NotRegularFile`; targets are never resolved or followed. Directory bundles do not follow symlinks. Deterministic directory hashing skips non-regular entries.

**Tests:** symlink/hardlink/FIFO/device entries in both ZIP and TAR fixtures; `read_entry` on a symlink returns `NotRegularFile`.

### 3. Compression bombs and resource exhaustion

**Threat:** a small archive that expands to gigabytes (zip bomb, gzip bomb, xz bomb), millions of entries, or deeply nested archives.

**Control:** `ArchiveLimits` enforced while streaming, not after the fact:

| Limit | Default |
| --- | --- |
| `max_entries` | 50,000 |
| `max_entry_size` | 128 MiB |
| `max_total_uncompressed` | 1 GiB |
| `max_compression_ratio` | 100:1 (checked above 1 MiB uncompressed) |
| `max_nested_depth` | 2 |
| `MAX_RANGE_LENGTH` | 4 MiB per range read |

Counting decompressors abort as soon as the uncompressed counter or ratio check trips. Nested archives are flagged (`is_nested_archive`) and never extracted or recursed into implicitly. On explicit request (`diag_archive::open_nested_bytes` / `open_nested_entry`, CLI `nested`), a nested ZIP/7z/TAR/TAR.GZ/TAR.XZ entry can be opened **in memory** through the same readers, name validation, duplicate/size/ratio/encrypted-entry checks and explicit depth/total budgets (CLI defaults: depth 2, total 256 MiB, per-entry size bounded by the total; depth clamped to 1–4, total to ≤ 2 GiB). The 7z decoder is single-threaded and given a memory limit derived from `max_entry_size` (clamped to 1 MiB–256 MiB); declared entry sizes, counts, totals and ratios are re-checked by the reader. Nested readers hold the archive bytes in memory and never write to disk. Search, text diff, formatting and report generation all have additional size caps.

**Tests:** deflate ZIP bomb, TAR.GZ bomb, TAR.XZ bomb, gzip bomb hidden after a valid TAR, entry count/size/total limits, nested depth, range length bound.

### 4. Code execution from bundle content

**Threat:** bundle files containing shell scripts (`run.sh`), HTML/JavaScript, or content designed to be rendered as active content.

**Control:**

- Bundle files are never executed. ReproPack `run.sh`, DevDiag reproduction commands and Replicated `analysis.json` are preserved as inert evidence only.
- The Explorer renders file content as React text nodes (`CodeView`), never `dangerouslySetInnerHTML`.
- HTML reports escape every bundle-derived string and include a restrictive Content-Security-Policy; no scripts or external resources are emitted.
- The desktop app has a strict CSP (`default-src 'self'`; `frame-src 'none'`; `object-src 'none'`; `base-uri 'none'`; `form-action 'none'`).
- HTML reports are previewed in an `<iframe sandbox="">` (scripts, forms, same-origin and navigation disabled).
- The Tauri capability file allows only `core:default` and `dialog:default`.

**Tests:** HTML injection/XSS tests in `pipeline_end_to_end.rs` (script tags, event handlers and URLs in bundle data are escaped; report contains no `<script` or remote URLs); ReproPack test asserts `run.sh` content is not executed and the limitation is recorded.

### 5. Sensitive data leakage in exports

**Threat:** reports, diffs or verification output copying credentials, tokens, private keys, database URLs, emails, IPs or phone numbers to a wider audience.

**Control:** `diag-redact` provides built-in categories (`api_key`, `access_token`, `password`, `jwt`, `bearer`, `private_key`, `database_url`, `email`, `ip_address`, `phone_number`, `sensitive_env_var`), custom regex rules and a whitelist. The CLI applies default redaction unless `--no-redact` is passed; the desktop Reports page enables all categories by default and requires explicit opt-out. Redaction is applied to report content before writing or storing, including report branding fields (organization name and footer note). Branding values are HTML-escaped, length-capped and the accent colour must be a hex colour (`#rgb`/`#rrggbb`) before being interpolated into CSS. Originals are never modified. Matches are replaced with `[REDACTED:<category>]`.

**Important:** redaction is a best-effort safety net based on pattern matching, not a guarantee. Novel secret formats or unusual encodings may not match. Always preview (`preview_redaction` / Reports preview) and review before sharing.

**Tests:** redaction unit tests (8), idempotency, whitelist, custom rules, invalid regex, report redaction tests, CLI export default-redaction vs `--no-redact` tests.

### 6. Overwriting evidence

**Threat:** an export or manifest command overwriting the original bundle, comparison bundle or manifest.

**Control:**

- Manifest writing refuses to overwrite an existing file (`E_EXPORT`, exit 7). Signing key files, manifest files written with `--sign-key` and signature files (default `<manifest>.sig.json`) are likewise created only if they do not exist.
- Report export refuses to overwrite existing output unless `--force` / `force` is set, and **always** refuses to write to the input bundle, the comparison bundle or the manifest path, even with `--force`.
- Deleting a bundle from the desktop library removes only the SQLite record; the source file on disk is untouched. Re-import replaces the database record only; the source file is re-read, never written.
- Deleting a notebook removes only the SQLite row.
- All bundle access is read-only.

**Tests:** CLI overwrite refusal (exit 7), input protection with `--force`, manifest no-overwrite, desktop export protection logic (shared helper `write_text_file`).

### 7. Network exfiltration and telemetry

**Threat:** diagnostic data leaving the machine.

**Control:** There is no network client in the core crates, the CLI or the Tauri backend. The desktop CSP restricts `connect-src` to local IPC and the Vite dev server, and there are no analytics or update checks. The Settings page and README state this explicitly. No code path uploads data.

### 8. Unsupported or spoofed formats

**Threat:** a bundle claiming a format version the adapter does not understand, or unrelated files with a suggestive name.

**Control:** detection uses content markers (manifest fields and directory structure), never filenames alone. Unsupported upstream versions produce `E_UNSUPPORTED_FORMAT` (exit 5) with the detected version in the message instead of a best-effort parse. A file named like an sosreport without the structure falls back to Generic Archive. Unknown fields are never coerced into known fields; they stay `Fact::Unknown` or remain raw evidence.

**Tests:** `adapters_end_to_end.rs` — unsupported DevDiag `0.2` and ReproPack `schema_version: 2` rejected; name-only bundle falls back to generic; example adapter rejects version 2.

### 9. Integrity vs authenticity

**Threat:** users treating a matching SHA-256 manifest as proof that a bundle is authentic.

**Control:** manifests and verification reports carry an explicit statement that integrity verification only proves the bundle matches the manifest; it does not authenticate the origin or prove the bundle was not tampered with before hashing. Plain verification never upgrades `AuthenticityStatus`. Findings are always `Inferred` and marked as signals, not proven root causes. Reports include a limitations section.

Optional detached signatures (`diag-evidence`, CLI `keygen`, `manifest --sign-key`, `verify --signature --public-key`) use Ed25519 over the exact manifest file bytes:

- The signature file records the public key, a key id (first 8 bytes of SHA-256 of the public key, hex), `manifest_sha256` and the signature. Verification checks the manifest hash, the signature and — when `--public-key` is supplied — that the embedded key equals the expected key.
- `authenticity` becomes `signed_trusted` **only** when integrity verification passes, the signature status is `Valid` and an expected public key was supplied and matches. A valid signature without an expected key leaves authenticity at `not_verified` (the embedded key is self-asserted). `KeyMismatch`, `Invalid` and `Malformed` leave it at `not_verified` and cause `verify` to exit 6.
- This is local key-file signing, **not** a PKI, certificate chain or transparency log: whoever holds the expected public key out of band decides whom to trust. Signing keys are unencrypted hex seeds by default (written with an explicit warning). A key file can instead be passphrase-protected (`keygen --passphrase-env`, desktop key generation): the private seed is encrypted with AES-256-GCM using a key derived with Argon2id (19 MiB memory, 2 iterations, parallelism 1, per-file salt); the plaintext `private_key` field is omitted. Passphrases are read from environment variables or desktop input fields and are never written to disk or logs.
- The desktop Evidence page generates keys, signs manifests, pins trusted public keys in a local settings list (user-managed local pins, not a PKI), verifies optional signatures with an expected public key or a pinned key (`verify_bundle` accepts `signature_path` / `public_key`, falling back to pinned keys), and displays signature status, expected-key match and manifest-digest match separately from integrity. A valid signature without an expected or pinned key remains `not_verified`.

**Tests:** `diag-evidence` signed-manifest tests (expected key required, tampered manifest/archive invalidates signed trust, key-file round-trip and validation, encrypted key-file round-trip and wrong-passphrase/tamper failures, plugin signature exact bytes), the CLI `signed_manifest_keygen_verify_and_tamper_detection` and `passphrase_protected_signing_key_roundtrip` integration tests, and desktop backend unit tests for public-key resolution and trusted-key normalization/storage.

### 10. Third-party adapter plugins (WebAssembly)

**Threat:** a malicious or buggy third-party adapter loaded at runtime trying to read host files, access the network or environment, exhaust memory/CPU, request files outside the bundle, forge evidence metadata, or present derived conclusions as observed facts.

**Control:** `diag-adapter-wasm` runs plugins in a `wasmi` interpreter sandbox (`crates/diag-adapter-wasm/src/lib.rs`; full ABI and limits in [ADAPTER_SDK.md](ADAPTER_SDK.md#webassembly-plugin-runtime-abi-v1)):

- **Zero host imports.** Modules declaring any import are rejected at load. Plugins have no filesystem, network, environment, clock, random or WASI access.
- **Fresh store per call** (`info`, `detect`, `parse`) with its own memory and fuel budget — no state or resources carry over between calls.
- **Limits:** module size (8 MiB), linear memory (64 MiB, growth failure traps), fuel per call (200,000,000 instructions — deterministic instruction-based budget; a spinning plugin stops when fuel runs out), wall-clock deadline per call (`wall_clock_timeout_ms`, default 30,000 ms; 0 disables), input (4 MiB) and output (8 MiB) exchange buffers, file index (10,000 entries), probe files (8 files × 512 KiB max). Every guest pointer/length is bounds-checked.
- **Hard wall-clock preemption in the CLI and desktop app.** Each plugin call runs in a helper subprocess (the same executable invoked with the internal `__diagharbor-plugin-call` argument; `diag-adapter-wasm` also ships a dedicated `diagharbor-plugin-runner` binary). The parent sends the wasm bytes, limits and request as JSON over stdin (hex-encoded, 64 MiB cap), polls the child and **kills it at the deadline**, returning `E_LIMIT` stating that the runner process was killed. The helper disables its own soft deadline and keeps all other limits. Library embedders that call `WasmPlugin::from_file`/`load` without a runner fall back to the soft in-process deadline: the call runs on a worker thread and the host returns `E_LIMIT` on timeout while the abandoned guest thread continues burning its remaining bounded fuel.
- **Bounded, validated probe reads.** The plugin can only name regular files that exist in the archive index. Traversal, absolute paths, symlinks, directories, missing entries, duplicate probes and excessive probe counts are rejected. Reads go through the hardened `ArchiveReader`.
- **Host-side IR sanitisation.** The plugin's `DiagnosticBundle` is parsed into the strongly-typed IR and host-controlled fields are overwritten: bundle id, adapter identity/version, schema version, format, source file name/SHA-256, entry count, total size, timestamps, source kind/version, and authenticity (forced to `NotVerified`). Invalid `root_prefix`/`manifest_path` are cleared with warnings. All findings are forced to `Inferred` (downgrades are counted in a warning). Evidence trust is host-assigned (`Observed` only for a regular file in the archive). A limitation note records plugin id, version and module SHA-256 prefix. The result is validated against `diagnostic-bundle.schema.json`.
- **Identity and response validation.** Plugin ids must match `[a-z0-9_-]{1,32}`, cannot be `generic`, and cannot collide with an already-registered adapter (CLI refuses with `E_ADAPTER`; the desktop `load_plugin` command rejects collisions too). Detection confidence must be finite and in `0..=1`; lists and strings are length-capped.
- **Content hash and optional signatures.** The SHA-256 of the `.wasm` module is computed at load and logged at `-v` by the CLI. Detached Ed25519 signatures over the exact `.wasm` bytes can be verified with an expected public key (`WasmPlugin::load_signed`/`from_file_signed`, CLI `plugin-sign` + `--plugin-signature`/`--plugin-public-key`, desktop Settings optional signature/key fields). Unsigned plugins are still accepted; plugin signatures use the same local key-file trust model, not a PKI.
- **Desktop loading.** The Settings page can load/remove `.wasm` plugins through `load_plugin` / `remove_plugin`. Plugins use the same sandbox and limits as the CLI. Each loaded plugin is persisted as a settings record containing the module path, SHA-256 and optional signature path/public key (never module bytes or passphrases). At start-up each record is re-validated: the file must still exist and match its recorded SHA-256, signed plugins are re-verified against the stored expected key, and id collisions are rejected; any failure skips the plugin with a stderr diagnostic instead of loading unverified code.

**Tests:** `crates/diag-adapter-wasm/tests/wasm_plugin.rs` (20 integration tests: host imports, wrong ABI, fuel, soft wall-clock deadline, hard runner-process deadline with kill, normal runner execution, memory, output limit, probe restrictions, spoofed IR sanitisation, malformed responses, invalid identity, signed load), 3 unit tests, the CLI `--plugin` and signed-plugin integration tests, and a desktop backend test covering hash mismatch and signed/unsigned plugin loading.

## Desktop-specific controls

- Tauri capabilities: `core:default`, `dialog:default` only; one window (`main`).
- CSP as configured in `tauri.conf.json`.
- File dialogs are user-driven; the backend validates all paths and refuses to overwrite protected inputs.
- Backend errors are returned as `{ code, message }`; the UI displays them without executing content.
- Preview redaction is capped at 2 MiB of input text.

## Known limitations and residual risk

- Redaction is pattern-based and best-effort (see above).
- Text decoding is lossy for invalid UTF-8 (replacement characters are shown and flagged, original bytes are unchanged).
- Encrypted archives: AES-encrypted ZIP entries (AE-1/AE-2) and AES-256 encrypted 7z archives (including encrypted headers) are decrypted in memory. ZipCrypto-encrypted ZIP entries are rejected explicitly because the `zip` crate documents its ZipCrypto decryption as unreviewed and potentially insecure. Other encrypted container formats (RAR, encrypted TAR variants) are not supported. Desktop archive passphrases are held in session memory only.
- No antivirus/YARA scanning of bundle contents is performed.
- The core, CLI and desktop app have been fully tested on Windows 11 x64 (including WebDriver E2E). Linux Rust workspace/frontend checks and Linux `.deb`/`.rpm` builds were verified in Docker; macOS Rust workspace tests and desktop app/dmg builds were verified in GitHub Actions. Linux/macOS desktop apps have not been launched interactively or covered by E2E, so no runtime support claim is made for them. (Details: [TESTING.md](TESTING.md).)
- Third-party code linked via `AdapterRegistry::register` runs in-process with full privileges; only register adapters you trust. The WASM plugin sandbox (`--plugin`, desktop Settings page) is the lower-privilege path, but it is **not a formal verification boundary**: `wasmi` is an interpreter and plugins are **unsigned unless you verify a detached signature**. The CLI and desktop app enforce the wall-clock deadline by killing a helper runner process; library embedders that do not configure a runner keep the soft worker-thread deadline. Only load `.wasm` files you trust, and prefer plugins whose SHA-256 or signature you have verified.
- Signed manifests use local Ed25519 key files, not a PKI; a signature proves possession of the private key matching the expected public key (or desktop pinned key) you supply, nothing more. Signing keys are stored unencrypted by default unless you choose a passphrase-protected key file. Key generation, signing and verification are available in the CLI and the desktop Evidence page.
- Nested archive inspection holds the nested archive in memory within explicit depth/total/size budgets; it is not a recursive auto-extractor. Available in the CLI and desktop Nested page.
- Notebooks are declarative queries (search, timeline, findings filters) evaluated by Rust code; no user-supplied script is ever executed. Merge, notebooks and nested inspection are available in the CLI and desktop pages; desktop tables show paged previews.
- Update detection compares the source's SHA-256 content hash for files and directories (directory hashing walks the tree and hashes relative paths, entry kinds and file contents; legacy records without a stored hash fall back to metadata comparison).
- Redaction, arbitrary-byte and diff properties are covered by `proptest` suites; `cargo-fuzz` targets under `fuzz/` were smoke-run locally (2,000 / 3,000 / 77 runs, no crash) and are scheduled weekly in `.github/workflows/fuzz.yml` (60 s per target by default); this is not a substitute for a sustained fuzzing campaign.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) in the repository root.
