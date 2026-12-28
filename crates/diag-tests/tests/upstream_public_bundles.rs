//! Validation against real, public upstream sample bundles.
//!
//! No customer data and no binary fixtures are committed to this repository.
//! These tests are ignored by default and run only when
//! `DIAGHARBOR_UPSTREAM_BUNDLES_DIR` points at a directory containing sample
//! bundles downloaded from the upstream adapter projects:
//!
//! - `sosreport-cleanertest.tar.xz` from `sosreport/sos`
//!   (`tests/test_data/sosreport-cleanertest-2021-08-03-qpkxdid.tar.xz`)
//! - `troubleshoot-support-bundle.tar.gz` and `troubleshoot-baseline.tar.gz`
//!   from `replicatedhq/troubleshoot` (`testdata/supportbundle/support-bundle.tar.gz`
//!   and `test/baselines/supportbundle/baseline.tar.gz`)
//! - `troubleshoot-missing-version.tar.gz` from `replicatedhq/troubleshoot`
//!   (`testdata/supportbundle/missing-version.tar.gz`)
//!
//! Run with:
//!
//! ```text
//! DIAGHARBOR_UPSTREAM_BUNDLES_DIR=/path/to/bundles \
//!   cargo test -p diag-tests --test upstream_public_bundles -- --ignored
//! ```

use diag_adapters::{import_bundle, ImportOptions};
use diag_schema::validate_bundle;
use std::path::PathBuf;

fn bundles_dir() -> PathBuf {
    PathBuf::from(
        std::env::var("DIAGHARBOR_UPSTREAM_BUNDLES_DIR")
            .expect("set DIAGHARBOR_UPSTREAM_BUNDLES_DIR to the public upstream sample directory"),
    )
}

#[test]
#[ignore = "requires public upstream sample bundles; set DIAGHARBOR_UPSTREAM_BUNDLES_DIR"]
fn public_sosreport_sample_imports_with_non_portable_paths() {
    let path = bundles_dir().join("sosreport-cleanertest.tar.xz");
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {})
        .expect("public sosreport sample must import");
    assert_eq!(bundle.metadata.adapter_id, "sosreport");
    assert_eq!(bundle.source.archive_format, "tar.xz");
    // 9,421 archive entries in total; 7,471 of them are regular files.
    assert!(bundle.files.len() > 7_000, "files: {}", bundle.files.len());
    // The real sample contains sysfs/procfs/cgroup paths with ':' and literal
    // backslashes; normalized keys must be portable and never contain either.
    assert!(bundle
        .files
        .iter()
        .all(|f| !f.path.contains(':') && !f.path.contains('\\')));
    assert!(bundle
        .files
        .iter()
        .any(|f| f.path.contains("sys/devices/pci0000%3A00/")));
    assert!(validate_bundle(&bundle).is_ok());
}

#[test]
#[ignore = "requires public upstream sample bundles; set DIAGHARBOR_UPSTREAM_BUNDLES_DIR"]
fn public_troubleshoot_samples_import() {
    let dir = bundles_dir();
    for name in [
        "troubleshoot-support-bundle.tar.gz",
        "troubleshoot-baseline.tar.gz",
    ] {
        let bundle = import_bundle(dir.join(name), &ImportOptions::default(), |_| {})
            .unwrap_or_else(|e| panic!("{name} must import: {e}"));
        assert_eq!(bundle.metadata.adapter_id, "replicated", "{name}");
        assert!(bundle.files.len() > 100, "{name}: {}", bundle.files.len());
        assert!(validate_bundle(&bundle).is_ok(), "{name}");
    }
    let support = import_bundle(
        dir.join("troubleshoot-support-bundle.tar.gz"),
        &ImportOptions::default(),
        |_| {},
    )
    .unwrap();
    assert!(!support.containers.is_empty());
    assert!(!support.events.is_empty());
}

#[test]
#[ignore = "requires public upstream sample bundles; set DIAGHARBOR_UPSTREAM_BUNDLES_DIR"]
fn public_troubleshoot_missing_version_falls_back_to_generic() {
    let path = bundles_dir().join("troubleshoot-missing-version.tar.gz");
    let bundle = import_bundle(&path, &ImportOptions::default(), |_| {}).unwrap();
    // Without version.yaml the Troubleshoot adapter deliberately refuses to
    // claim the bundle; the generic archive adapter preserves it as evidence.
    assert_eq!(bundle.metadata.adapter_id, "generic");
    assert!(validate_bundle(&bundle).is_ok());
}
