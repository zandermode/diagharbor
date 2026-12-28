# Fuzz harnesses

`cargo-fuzz` (libFuzzer) targets for the parsers that consume untrusted bytes:

| Target | Crate | Focus |
| --- | --- | --- |
| `fuzz_archive` | `diag-archive` | In-memory nested archive readers (ZIP, 7z, TAR, TAR.GZ, TAR.XZ) with strict limits |
| `fuzz_parser` | `diag-parser` | Text decoding, log parsing, timestamp extraction, JSON/YAML/TOML/JSONL/env parsers |
| `fuzz_redact` | `diag-redact` | Arbitrary UTF-8 redaction and idempotency (`second pass adds no matches`) |

## Running

Requires a nightly Rust toolchain and `cargo-fuzz`:

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_archive
cargo +nightly fuzz run fuzz_parser
cargo +nightly fuzz run fuzz_redact
```

Seed corpus (optional): run `cargo +nightly fuzz cmin fuzz_archive corpus/fuzz_archive`
after copying a few small synthetic ZIP/TAR fixtures into `corpus/fuzz_archive/`.

## Status in this repository

The targets are **not part of the default test suite or pull-request CI** (CI
uses stable Rust only), but `.github/workflows/fuzz.yml` runs all three targets
on a weekly schedule (Mondays 03:17 UTC) and on manual `workflow_dispatch`
(input `seconds`, default 60 per target). The workflow installs nightly Rust and
`cargo-fuzz`, runs each target with `-max_total_time`, and uploads
`fuzz/artifacts/<target>/` on failure.

They have also been built and smoke-run locally on Windows 11 x64 (MSVC) with
`rustc 1.103.0-nightly` and `cargo-fuzz 0.13.2`:

| Target | Smoke run | Result |
| --- | --- | --- |
| `fuzz_parser` | 2,000 runs (~3 s) | no crash |
| `fuzz_archive` | 3,000 runs (<1 s) | no crash |
| `fuzz_redact` | 77 runs (~21 s, slow due to sanitizer + regex) | no crash |

Longer local sessions were then run on Linux in Docker (`rust:1.100.1-bookworm`
with `nightly` installed via rustup, `cargo-fuzz 0.13.2`, `rustc
1.103.0-nightly`):

| Target | Session | Result |
| --- | --- | --- |
| `fuzz_archive` | 180 s, 1,982,141 runs | no crash |
| `fuzz_parser` | 180 s, 567,480 runs | no crash |
| `fuzz_redact` | 90 s, 1,223 runs (slow due to sanitizer + regex) | no crash |

On Windows MSVC, `cargo-fuzz` builds with AddressSanitizer by default and the
produced executable needs `clang_rt.asan_dynamic-x86_64.dll` on `PATH` (it
ships with the Visual Studio C++ build tools under
`VC\Tools\MSVC\<version>\bin\Hostx64\x64`). Add that directory to `PATH`
before invoking `cargo +nightly fuzz run`. `-s none` currently fails to link on
MSVC (`__stop___sancov_pcs`), so keep the default sanitizer.

With `sevenz-rust2 0.30` (whose library declares `crate-type = ["cdylib",
"rlib"]`) the Windows nightly/ASAN build of the fuzz workspace currently fails
while linking `sevenz_rust2.dll` (`LNK2001: unresolved external symbol main`),
so the local longer sessions and the weekly CI workflow run on Linux. The
stable-toolchain workspace build and tests are unaffected.

These local sessions and the scheduled 60-second CI runs are not a substitute
for a sustained fuzzing campaign. The `proptest` suite in
`crates/diag-tests/tests/property_based.rs` provides stable-toolchain
arbitrary-byte coverage in the regular test suite.
