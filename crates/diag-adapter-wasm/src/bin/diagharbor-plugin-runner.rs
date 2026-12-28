//! Helper process for hard wall-clock plugin timeouts.
//!
//! Reads one JSON request from stdin, loads the supplied WASM module under the
//! supplied limits, runs one operation and writes one JSON response to stdout.

fn main() {
    std::process::exit(diag_adapter_wasm::run_runner_stdio());
}
