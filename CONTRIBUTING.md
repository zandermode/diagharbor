# Contributing to DiagHarbor

Thank you for your interest. DiagHarbor values correctness, honest labelling of uncertainty, and fail-closed handling of untrusted input over feature count.

## Development setup

Prerequisites:

- Rust 1.93+ (stable) with `rustfmt` and `clippy`
- Node.js 20+ and npm (desktop UI)
- Platform prerequisites for Tauri 2 (WebView2 on Windows)

```powershell
# Core + CLI
cargo build --workspace
cargo test --workspace

# Desktop frontend
cd apps\desktop
npm install
npm run lint
npm run typecheck
npm run build

# Desktop app in development
npm run tauri dev
```

## Before opening a pull request

Run and make pass:

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

and in `apps/desktop`:

```powershell
npm run lint
npm run typecheck
npm run build
```

CI runs the same checks on Windows and Linux, plus frontend checks. Do not weaken or skip tests, lints or security checks to make a change pass.

## Ground rules

1. **No mock data in the product.** The desktop UI must call real backend commands. If something is not implemented, show an honest empty/error state and document it.
2. **No logic in entry points.** Put behaviour in library crates with tests; keep `main.rs` and Tauri command handlers thin.
3. **Respect the epistemic model.** Use `Fact::Observed` only for values read directly from evidence, `Fact::Inferred` for deterministic derivations, and leave everything else `Fact::Unknown`. Findings are always `TrustState::Inferred`.
4. **Never execute bundle content.** No shelling out, no evaluating scripts, no rendering HTML/JS from bundles.
5. **No network calls.** DiagHarbor is local-only. Do not add telemetry, update checks or remote fetches.
6. **Never overwrite originals.** Input bundles, comparison bundles and manifests are protected from report output.
7. **Fail closed.** New limits and validations must return errors with stable codes rather than silently truncating or skipping.
8. **Synthetic fixtures only.** Never commit real support bundles, credentials, hostnames or personal data. Build fixtures in code.
9. **Adapters are independent.** Do not make one adapter call another. Detection must use content markers, not filenames.
10. **Mark unfinished work.** Update `docs/ROADMAP.md` and README's "Not implemented / limitations" when adding partial features.

## Adding an adapter

See [docs/ADAPTER_SDK.md](docs/ADAPTER_SDK.md). In short:

1. Verify the upstream format from real upstream source or documentation; cite the files in the module header.
2. Create an independent adapter module or crate implementing `DiagnosticAdapter`.
3. Add synthetic fixtures and tests covering detection, parsing, provenance, unsupported versions and unknown fields.
4. Register it in `AdapterRegistry::new()` (built-ins) or document `register` usage (third-party).
5. Update `docs/FORMAT_SUPPORT.md`.

## Adding a CLI command or desktop command

- CLI: add a Clap subcommand in `crates/diag-cli/src/main.rs`, keep the logic in a library crate, support `--json`, document exit codes.
- Desktop: add a `#[tauri::command]` in `apps/desktop/src-tauri/src/lib.rs`, mirror the DTO in `src/types.ts`, add a typed wrapper in `src/lib/api.ts`, and wire the UI to it. Heavy commands should be `async`.

## Code style

- Rust: `cargo fmt` defaults; clippy with `-D warnings`; prefer small modules and explicit error types.
- TypeScript: strict mode (`noUncheckedIndexedAccess`, `noUnusedLocals`), no `any` (ESLint error), Tailwind utility classes with the shared primitives in `src/components/ui.tsx`.
- Comments explain *why* and security invariants, not *what*.

## Commit and PR guidance

- Keep commits focused; describe the behaviour change and tests run.
- Reference the roadmap phase or issue where applicable.
- For security-sensitive changes (archive parsing, path validation, HTML rendering, redaction, overwrite logic), add or update adversarial tests.

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
