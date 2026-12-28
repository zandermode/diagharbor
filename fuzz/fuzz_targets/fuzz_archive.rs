#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::Arc;

// Feed arbitrary bytes into the in-memory nested archive readers (ZIP, 7z, TAR,
// TAR.GZ, TAR.XZ). Strict limits keep iteration fast and exercise the same
// path, size, ratio and depth checks used for nested bundle entries.
fuzz_target!(|data: &[u8]| {
    let options = diag_archive::ArchiveOptions::new(diag_archive::ArchiveLimits::strict());
    if let Ok(reader) = diag_archive::open_nested_bytes(Arc::from(data), "fuzz", &options, 1) {
        for entry in reader.entries() {
            if entry.kind == diag_archive::EntryKind::File {
                let _ = reader.read_range(&entry.path, 0, 256);
            }
        }
    }
});
