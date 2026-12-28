#![no_main]

use diag_redact::{redact_text, RedactionConfig};
use libfuzzer_sys::fuzz_target;

// Redaction must never panic on arbitrary UTF-8 and must be idempotent:
// running the default rules over already-redacted output adds no new matches.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let config = RedactionConfig::default();
        if let Ok(first) = redact_text(text, &config) {
            if let Ok(second) = redact_text(&first.text, &config) {
                assert_eq!(
                    second.text, first.text,
                    "redaction must be idempotent"
                );
                assert_eq!(second.total_redactions, 0);
            }
        }
    }
});
