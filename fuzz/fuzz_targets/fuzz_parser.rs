#![no_main]

use libfuzzer_sys::fuzz_target;

// Exercise text decoding, log parsing, timestamp extraction and the structured
// parsers with arbitrary bytes. None of these parsers execute input content.
fuzz_target!(|data: &[u8]| {
    let _ = diag_parser::parse_log_bytes("var/log/fuzz.log", data, 256);
    let decoded = diag_parser::decode_text(data);
    let _ = diag_parser::extract_timestamp(&decoded.text);
    let _ = diag_parser::parse_json(&decoded.text);
    let _ = diag_parser::parse_yaml(&decoded.text);
    let _ = diag_parser::parse_toml(&decoded.text);
    let _ = diag_parser::parse_jsonl(&decoded.text);
    let _ = diag_parser::parse_env(&decoded.text);
});
