//! Generic archive adapter: the always-available fallback.
//!
//! It does not guess a vendor format. It inventories every file, interprets
//! well-known system files and log files, and leaves everything else as raw
//! evidence in the Explorer.

use crate::common::{
    self, candidate_roots, dir_exists, find_file, DEFAULT_MAX_EVENTS_PER_LOG,
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_TOTAL_EVENTS,
};
use crate::{AdapterStatus, DetectionResult, DiagnosticAdapter};
use diag_archive::ArchiveReader;
use diag_core::{DiagResult, DiagnosticBundle, ParseStatus};

#[derive(Debug, Clone, Copy)]
pub struct GenericAdapter;

impl DiagnosticAdapter for GenericAdapter {
    fn id(&self) -> &'static str {
        "generic"
    }

    fn name(&self) -> &'static str {
        "Generic Archive"
    }

    fn status(&self) -> AdapterStatus {
        AdapterStatus::Stable
    }

    fn detect(&self, _source: &dyn ArchiveReader) -> DetectionResult {
        DetectionResult {
            adapter_id: self.id().to_string(),
            adapter_name: self.name().to_string(),
            matched: true,
            confidence: 0.1,
            detected_version: None,
            supported: true,
            status: self.status(),
            reasons: vec![
                "generic fallback: inventories all files and interprets only well-known system files and logs".into(),
            ],
            warnings: Vec::new(),
        }
    }

    fn parse(&self, source: &dyn ArchiveReader) -> DiagResult<DiagnosticBundle> {
        let prefix = detect_generic_root(source);
        let prefix_ref = prefix.as_deref();
        let mut bundle = common::base_bundle(
            source,
            self.id(),
            self.name(),
            self.version(),
            "generic",
            prefix_ref,
        )?;
        common::apply_common_system_files(source, &mut bundle, prefix_ref);
        common::collect_logs(
            source,
            &mut bundle,
            prefix_ref,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_EVENTS_PER_LOG,
            DEFAULT_MAX_TOTAL_EVENTS,
        );
        bundle.metadata.limitations.push(
            "No source-specific adapter matched. Only the archive inventory, well-known system files and log files were interpreted; all other files are preserved as raw evidence.".into(),
        );
        if bundle.logs.is_empty() {
            bundle.metadata.limitations.push(
                "No files were recognized as logs, so no timeline events were extracted.".into(),
            );
        }
        common::finalize_status(&mut bundle);
        Ok(bundle)
    }
}

/// Choose a logical root for generic bundles: prefer the archive root, then a
/// single top-level directory containing conventional system/log directories.
pub fn detect_generic_root(source: &dyn ArchiveReader) -> Option<String> {
    let candidates = candidate_roots(source);
    for prefix in candidates {
        let p = if prefix.is_empty() {
            None
        } else {
            Some(prefix.as_str())
        };
        let score = [
            find_file(source, p, "etc/os-release").is_some(),
            dir_exists(source, p, "etc"),
            dir_exists(source, p, "var/log"),
            dir_exists(source, p, "logs"),
            dir_exists(source, p, "proc"),
            dir_exists(source, p, "host-collectors"),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if score >= 2 {
            return if prefix.is_empty() {
                None
            } else {
                Some(prefix)
            };
        }
    }
    None
}

/// Status for a bundle where no specific adapter matched, exposed for docs/tests.
pub fn generic_parse_status(bundle: &DiagnosticBundle) -> ParseStatus {
    bundle.metadata.parse_status
}

#[cfg(test)]
mod tests {
    use super::*;
    use diag_archive::{ArchiveOptions, EntryKind};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn generic_adapter_reads_os_and_logs_from_directory() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc")).unwrap();
        fs::create_dir_all(dir.path().join("var/log")).unwrap();
        fs::write(
            dir.path().join("etc/os-release"),
            "NAME=\"Demo Linux\"\nID=demo\nVERSION_ID=\"1.2\"\nPRETTY_NAME=\"Demo Linux 1.2\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("etc/hostname"), "demo-host\n").unwrap();
        fs::write(
            dir.path().join("var/log/app.log"),
            "2025-01-01T00:00:00Z ERROR boom\n",
        )
        .unwrap();
        fs::write(dir.path().join("notes.bin"), [0u8, 1, 2, 3]).unwrap();

        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let adapter = GenericAdapter;
        let detection = adapter.detect(&*reader);
        assert!(detection.matched);
        assert!(reader
            .entries()
            .iter()
            .any(|e| e.kind == EntryKind::File && e.path == "notes.bin"));
        let bundle = adapter.parse(&*reader).unwrap();
        assert_eq!(bundle.metadata.adapter_id, "generic");
        assert_eq!(
            bundle.operating_system.name.value().map(String::as_str),
            Some("Demo Linux")
        );
        assert_eq!(
            bundle.operating_system.version.value().map(String::as_str),
            Some("1.2")
        );
        assert_eq!(
            bundle.host.hostname.value().map(String::as_str),
            Some("demo-host")
        );
        assert_eq!(bundle.events.len(), 1);
        assert_eq!(bundle.metadata.parse_status, ParseStatus::Parsed);
    }
}
