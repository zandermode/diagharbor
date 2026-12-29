# Localization (English / 简体中文)

DiagHarbor keeps its **canonical data model, database rows, JSON output and
evidence in English**. Localization happens at the presentation boundary so
that stored bundles, manifests, reports and API payloads stay deterministic and
comparable across languages.

## Desktop app

- **Frontend** (`apps/desktop/src/lib/i18n.tsx`, `src/lib/locales/`): English
  source strings are the catalog keys; the Simplified Chinese dictionary lives
  in its own module and is emitted by Vite as a separate lazy chunk
  (`zh-CN-*.js`). `main.tsx` preloads the active language before the first
  render, and switching language in the sidebar or Settings loads the dictionary
  on demand. Missing keys fall back to the English source string.
- **Backend** (`apps/desktop/src-tauri/src/lib.rs`): a process-wide language
  (`BACKEND_LANG`) is set by the `set_language` Tauri command (called by the
  frontend on start-up and on every switch). The following are localized at the
  API boundary:
  - `ApiError` messages and `DiagError` envelopes (`DiagError::localized`);
  - adapter display names (`localize_adapter_name`);
  - bundle-derived data: built-in finding titles/descriptions
    (`localize_finding`), adapter limitations, warnings, notes and source-check
    details (`localize_bundle_derived`, `localize_summary_derived`);
  - progress messages from `import_bundle` and merge/notebook notes.
- The SQLite database, imported bundle IR and exported JSON data keep English
  values.

## CLI (`diag-harbor`)

- Language selection: `--lang <en|zh-CN>` (global flag) or the
  `DIAGHARBOR_LANG` environment variable; default is English.
- `crates/diag-cli/src/text.rs` holds the process-wide language, catalog lookup
  (`t` / `tf`), clap help localization (`localize_command`) and a small set of
  clap parse-error phrase replacements. `crates/diag-cli/src/text/zh.rs` is the
  Chinese catalog (keys are the English source strings; `{name}` placeholders
  are interpolated).
- Localized: `--help` for every command and argument, human-readable text
  output of all commands (`inspect`, `files`, `search`, `nested`, `timeline`,
  `diff`, `merge`, `manifest`, `verify`, `plugin-sign`, `keygen`, `export`,
  `collect`, `notebook`, `adapters`, `spec`, `schema`, `plugin-verify`, `issue`, `center`), log lines (`-v`), CLI-owned error messages, error
  envelopes (`error[CODE]: ...`), and bundle-derived values (findings,
  limitations, adapter names, notes) via the `diag-core` catalog.
- `--json` output keeps stable English keys and enum values; only the
  human-readable error `message` field is localized.
- The unit test `every_help_string_has_chinese_translation` fails if a new clap
  help string is added without a Chinese entry.

## Shared catalog (`crates/diag-core/src/i18n`)

`diag_core::i18n` provides `Lang`, `tr`/`trf`, `localize_text` (exact catalog
match, template patterns with `{placeholder}` matching, and source-check
composites), `DiagError::localized`, `SecurityViolation::localized`,
`localize_finding`, `localize_adapter_name`, `localize_bundle_derived`,
`localize_summary_derived` and `localize_text_list`. Unknown strings are
returned unchanged.

## Known limitations

- **Report templates stay English.** HTML/Markdown/JSON reports exported from
  the CLI or the desktop Reports page keep English section headings and labels;
  bundle-derived content (findings, limitations, notes) is localized before
  rendering. Report templates are treated as shareable archival artifacts.
- **Third-party / producer data is not translated.** Log lines, file contents,
  adapter-produced findings from imported bundles (for example DevDiag or
  ReproPack capsule findings), OS/package/service names and raw evidence stay
  exactly as captured.
- **Some low-level details remain English.** Rust standard-library/OS error
  text (`I/O error: ...` details), SQLite messages, internal enum identifiers
  embedded in free-form detail strings that have no catalog pattern, and
  clap's built-in parse-error phrasing beyond the common replacements in
  `localize_clap_error` are shown in English.
- **Desktop UI strings not present in the dictionary** fall back to English by
  design; the zh dictionary is hand-maintained.
