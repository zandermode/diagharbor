// Prevents an additional console window on Windows in release builds.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Internal helper mode for hard wall-clock WASM plugin timeouts: the app
    // re-executes itself with this argument and kills the child on timeout.
    if std::env::args().nth(1).as_deref() == Some(diag_adapter_wasm::RUNNER_ARG) {
        std::process::exit(diag_adapter_wasm::run_runner_stdio());
    }
    diagharbor_desktop_lib::run()
}
