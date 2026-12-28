//! Archive format, hardening and resource-limit tests using synthetic fixtures.

use diag_archive::{
    detect_format, normalize_entry_path, open, open_with_depth, open_with_options, ArchiveFormat,
    ArchiveLimits, ArchiveOptions, EntryKind, MAX_RANGE_LENGTH,
};
use diag_core::{DiagError, SecurityViolation};
use diag_tests::*;
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tempfile::tempdir;

fn security(err: DiagError) -> SecurityViolation {
    match err {
        DiagError::Security(v) => v,
        other => panic!("expected security violation, got {other:?}"),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[test]
fn round_trips_zip_tar_tar_gz_and_tar_xz() {
    let dir = tempdir().unwrap();
    let entries = sample_entries();
    let zip_bytes = simple_zip(&entries);
    let tar_bytes = raw_tar(
        &entries
            .iter()
            .map(|(n, d)| RawTarEntry::file(*n, d.to_vec()))
            .collect::<Vec<_>>(),
    );

    let cases: Vec<(std::path::PathBuf, ArchiveFormat, Vec<u8>)> = vec![
        (
            write_bytes(&dir.path().join("bundle.zip"), &zip_bytes),
            ArchiveFormat::Zip,
            zip_bytes,
        ),
        (
            write_bytes(&dir.path().join("bundle.tar"), &tar_bytes),
            ArchiveFormat::Tar,
            tar_bytes.clone(),
        ),
        (
            write_bytes(&dir.path().join("bundle.tar.gz"), &gzip_bytes(&tar_bytes)),
            ArchiveFormat::TarGz,
            gzip_bytes(&tar_bytes),
        ),
        (
            write_bytes(&dir.path().join("bundle.tar.xz"), &xz_bytes(&tar_bytes)),
            ArchiveFormat::TarXz,
            xz_bytes(&tar_bytes),
        ),
    ];

    for (path, expected_format, raw) in cases {
        assert_eq!(detect_format(&path).unwrap(), expected_format);
        let reader = open(&path).unwrap();
        assert_eq!(reader.format(), expected_format);
        let paths: Vec<&str> = reader.entries().iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            paths,
            vec!["etc/os-release", "proc/meminfo", "var/log/app.log"]
        );
        for (name, data) in &entries {
            let entry = reader.entry(name).expect("entry indexed");
            assert_eq!(entry.kind, EntryKind::File);
            assert_eq!(entry.size, data.len() as u64);
            assert_eq!(reader.read_entry(name).unwrap(), *data);
        }
        // Range reads, including partial ranges and EOF behavior.
        let app = entries[2].1;
        assert_eq!(
            reader.read_range("var/log/app.log", 0, 4).unwrap(),
            &app[..4]
        );
        assert_eq!(
            reader.read_range("var/log/app.log", 4, 1_000_000).unwrap(),
            &app[4..]
        );
        assert!(reader
            .read_range("var/log/app.log", app.len() as u64, 10)
            .unwrap()
            .is_empty());
        assert_eq!(
            reader
                .read_range("var/log/app.log", app.len() as u64 + 50, 10)
                .unwrap(),
            Vec::<u8>::new()
        );
        // Source hash is the SHA-256 of the archive file itself.
        assert_eq!(reader.source_hash().unwrap(), sha256_hex(&raw));
        assert!(matches!(
            reader.read_entry("does/not/exist"),
            Err(DiagError::EntryNotFound(_))
        ));
        assert_eq!(reader.nested_depth(), 0);
        assert!(!reader.is_cancelled());
    }
}

#[test]
fn format_detection_uses_content_not_extension() {
    let dir = tempdir().unwrap();
    let zip_bytes = simple_zip(&sample_entries());
    let disguised = write_bytes(&dir.path().join("looks-like.txt"), &zip_bytes);
    assert_eq!(detect_format(&disguised).unwrap(), ArchiveFormat::Zip);
    let reader = open(&disguised).unwrap();
    assert_eq!(reader.format(), ArchiveFormat::Zip);

    let tar_bytes = raw_tar(&[RawTarEntry::file("a.txt", b"hello".to_vec())]);
    let tar_named_zip = write_bytes(&dir.path().join("actually.tar.zip"), &tar_bytes);
    assert_eq!(detect_format(&tar_named_zip).unwrap(), ArchiveFormat::Tar);

    let garbage = write_bytes(&dir.path().join("garbage.zip"), b"not an archive at all");
    assert!(matches!(
        detect_format(&garbage),
        Err(DiagError::UnsupportedFormat(_))
    ));
    assert!(matches!(
        detect_format(&dir.path().join("missing.zip")),
        Err(DiagError::NotFound(_))
    ));
}

#[test]
fn empty_archives_open_with_no_entries() {
    let dir = tempdir().unwrap();

    let empty_zip = write_bytes(&dir.path().join("empty.zip"), &raw_zip(&[]));
    assert_eq!(detect_format(&empty_zip).unwrap(), ArchiveFormat::Zip);
    let reader = open(&empty_zip).unwrap();
    assert!(reader.entries().is_empty());

    let empty_tar = write_bytes(&dir.path().join("empty.tar"), &raw_tar(&[]));
    assert_eq!(detect_format(&empty_tar).unwrap(), ArchiveFormat::Tar);
    let reader = open(&empty_tar).unwrap();
    assert!(reader.entries().is_empty());

    let empty_tgz = write_bytes(&dir.path().join("empty.tar.gz"), &gzip_bytes(&raw_tar(&[])));
    assert_eq!(detect_format(&empty_tgz).unwrap(), ArchiveFormat::TarGz);
    assert!(open(&empty_tgz).unwrap().entries().is_empty());

    let empty_txz = write_bytes(&dir.path().join("empty.tar.xz"), &xz_bytes(&raw_tar(&[])));
    assert_eq!(detect_format(&empty_txz).unwrap(), ArchiveFormat::TarXz);
    assert!(open(&empty_txz).unwrap().entries().is_empty());

    let empty_dir = dir.path().join("empty-dir");
    std::fs::create_dir_all(&empty_dir).unwrap();
    assert_eq!(detect_format(&empty_dir).unwrap(), ArchiveFormat::Directory);
    assert!(open(&empty_dir).unwrap().entries().is_empty());
}

#[test]
fn rejects_malicious_zip_entry_names() {
    let dir = tempdir().unwrap();
    let cases: Vec<(&str, &str)> = vec![
        ("../evil.txt", "traversal"),
        ("a/../../b.txt", "traversal"),
        ("..\\windows\\evil.txt", "traversal"),
        ("/etc/passwd", "absolute"),
        ("C:/Windows/evil.txt", "absolute"),
        ("C:\\Windows\\evil.txt", "absolute"),
        ("\\\\server\\share\\evil.txt", "absolute"),
        ("bad\u{0007}name.txt", "control"),
        ("bad\0name.txt", "nul"),
    ];
    for (i, (name, label)) in cases.iter().enumerate() {
        let path = write_bytes(
            &dir.path().join(format!("bad-{i}.zip")),
            &raw_zip(&[RawZipEntry::file(*name, b"evil".to_vec())]),
        );
        let err = open(&path).err().unwrap_or_else(|| {
            panic!("archive with {label} name {name:?} should have been rejected")
        });
        let violation = security(err);
        match *label {
            "traversal" => assert!(
                matches!(violation, SecurityViolation::PathTraversal(_)),
                "{name}: {violation:?}"
            ),
            "absolute" => assert!(
                matches!(violation, SecurityViolation::AbsolutePath(_)),
                "{name}: {violation:?}"
            ),
            _ => assert!(
                matches!(violation, SecurityViolation::InvalidName(_)),
                "{name}: {violation:?}"
            ),
        }
    }
}

#[test]
fn rejects_malicious_tar_entry_names() {
    let dir = tempdir().unwrap();
    for (i, name) in [
        "../evil.txt",
        "a/../../b.txt",
        "..\\evil.txt",
        "/etc/passwd",
        "C:/evil.txt",
        "\\\\server\\share\\evil.txt",
        "ctrl\u{001b}name",
    ]
    .iter()
    .enumerate()
    {
        let bytes = raw_tar(&[RawTarEntry::file(*name, b"evil".to_vec())]);
        let path = write_bytes(&dir.path().join(format!("bad-{i}.tar")), &bytes);
        let err = open(&path)
            .err()
            .unwrap_or_else(|| panic!("tar entry {name:?} should have been rejected"));
        assert!(
            matches!(err, DiagError::Security(_)),
            "{name}: expected security error, got {err:?}"
        );
        // The same hostile archive wrapped in gzip must also be rejected.
        let gz = write_bytes(
            &dir.path().join(format!("bad-{i}.tar.gz")),
            &gzip_bytes(&bytes),
        );
        assert!(matches!(
            open(&gz).err().unwrap(),
            DiagError::Security(_) | DiagError::InvalidArchive(_)
        ));
    }
}

#[test]
fn non_portable_entry_names_are_encoded_into_safe_keys() {
    let dir = tempdir().unwrap();
    // Real Linux support bundles contain colons (sysfs PCI addresses, cgroup
    // names), so these must be indexable; the normalized key must never retain
    // an alternate-data-stream colon or a reserved Windows device name.
    let zip = raw_zip(&[
        RawZipEntry::file("sys/devices/pci0000:00/resource", b"pci".to_vec()),
        RawZipEntry::file("a/b:stream", b"ads".to_vec()),
        RawZipEntry::file("CON", b"dev".to_vec()),
        RawZipEntry::file("dir/NUL.txt", b"nul".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("portable.zip"), &zip);
    let reader = open(&path).unwrap();
    let paths: Vec<&str> = reader.entries().iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "%43ON",
            "a/b%3Astream",
            "dir/%4EUL.txt",
            "sys/devices/pci0000%3A00/resource",
        ]
    );
    for entry in reader.entries() {
        assert!(!entry.path.contains(':'), "{}", entry.path);
        assert!(!entry.path.contains('\\'), "{}", entry.path);
        assert!(!entry.path.split('/').any(|s| s.eq_ignore_ascii_case("CON")));
    }
    assert_eq!(
        reader
            .read_entry("sys/devices/pci0000%3A00/resource")
            .unwrap(),
        b"pci"
    );
    assert_eq!(reader.read_entry("a/b%3Astream").unwrap(), b"ads");
    // The normalized form is idempotent: re-encoding it is a no-op.
    for entry in reader.entries() {
        assert_eq!(normalize_entry_path(&entry.path, 4096).unwrap(), entry.path);
    }

    let tar = raw_tar(&[
        RawTarEntry::file("file.txt:ads", b"one".to_vec()),
        RawTarEntry::file("AUX", b"two".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("portable.tar"), &tar);
    let reader = open(&path).unwrap();
    let paths: Vec<&str> = reader.entries().iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, vec!["%41UX", "file.txt%3Aads"]);
    assert_eq!(reader.read_entry("file.txt%3Aads").unwrap(), b"one");
}

#[test]
fn rejects_duplicate_normalized_paths() {
    let dir = tempdir().unwrap();
    // "a/b" and "a//b" normalize to the same path.
    let zip = raw_zip(&[
        RawZipEntry::file("a/b", b"one".to_vec()),
        RawZipEntry::file("a//b", b"two".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("dup.zip"), &zip);
    assert!(matches!(
        security(open(&path).err().unwrap()),
        SecurityViolation::DuplicatePath(p) if p == "a/b"
    ));

    // Backslash variants collide with forward-slash variants after normalization.
    let zip = raw_zip(&[
        RawZipEntry::file("x/y.txt", b"one".to_vec()),
        RawZipEntry::file("x\\y.txt", b"two".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("dup2.zip"), &zip);
    assert!(matches!(
        security(open(&path).err().unwrap()),
        SecurityViolation::DuplicatePath(p) if p == "x/y.txt"
    ));

    let tar = raw_tar(&[
        RawTarEntry::file("a/b", b"one".to_vec()),
        RawTarEntry::file("./a/./b", b"two".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("dup.tar"), &tar);
    assert!(matches!(
        security(open(&path).err().unwrap()),
        SecurityViolation::DuplicatePath(p) if p == "a/b"
    ));
}

#[test]
fn zip_symlinks_and_special_entries_are_listed_but_never_read() {
    let dir = tempdir().unwrap();
    let zip = raw_zip(&[
        RawZipEntry::file("normal.txt", b"hello".to_vec()),
        RawZipEntry::symlink("link-to-passwd", "/etc/passwd"),
        RawZipEntry::file("fifo", Vec::new()).with_mode(0o010644),
        RawZipEntry::file("device", Vec::new()).with_mode(0o020644),
        RawZipEntry::dir("sub"),
    ]);
    let path = write_bytes(&dir.path().join("links.zip"), &zip);
    let reader = open(&path).unwrap();

    let link = reader.entry("link-to-passwd").unwrap();
    assert_eq!(link.kind, EntryKind::Symlink);
    assert_eq!(link.size, 0);
    // Reading a symlink entry fails closed; the target is never resolved or read.
    let err = reader.read_entry("link-to-passwd").unwrap_err();
    assert!(matches!(
        security(err),
        SecurityViolation::NotRegularFile(_)
    ));
    let err = reader.read_range("link-to-passwd", 0, 16).unwrap_err();
    assert!(matches!(
        security(err),
        SecurityViolation::NotRegularFile(_)
    ));
    assert!(matches!(
        security(reader.read_entry("fifo").unwrap_err()),
        SecurityViolation::NotRegularFile(_)
    ));
    assert!(matches!(
        security(reader.read_entry("device").unwrap_err()),
        SecurityViolation::NotRegularFile(_)
    ));
    assert_eq!(reader.entry("sub").unwrap().kind, EntryKind::Directory);
    assert_eq_regular(&*reader, "normal.txt", b"hello");
}

fn assert_eq_regular(reader: &dyn diag_archive::ArchiveReader, path: &str, expected: &[u8]) {
    assert_eq!(reader.entry(path).unwrap().kind, EntryKind::File);
    assert_eq!(reader.read_entry(path).unwrap(), expected);
}

#[test]
fn tar_symlinks_hardlinks_and_fifos_are_never_read() {
    let dir = tempdir().unwrap();
    let tar = raw_tar(&[
        RawTarEntry::file("normal.txt", b"hello".to_vec()),
        RawTarEntry::symlink("sym", "/etc/passwd"),
        RawTarEntry::hardlink("hard", "normal.txt"),
        RawTarEntry::fifo("pipe"),
        RawTarEntry::dir("sub"),
    ]);
    for (name, bytes) in [
        ("links.tar", tar.clone()),
        ("links.tar.gz", gzip_bytes(&tar)),
        ("links.tar.xz", xz_bytes(&tar)),
    ] {
        let path = write_bytes(&dir.path().join(name), &bytes);
        let reader = open(&path).unwrap();
        for link in ["sym", "hard"] {
            let entry = reader.entry(link).unwrap();
            assert_eq!(entry.kind, EntryKind::Symlink, "{name}: {link}");
            assert_eq!(entry.size, 0);
            assert!(matches!(
                security(reader.read_entry(link).unwrap_err()),
                SecurityViolation::NotRegularFile(_)
            ));
            assert!(matches!(
                security(reader.read_range(link, 0, 8).unwrap_err()),
                SecurityViolation::NotRegularFile(_)
            ));
        }
        let pipe = reader.entry("pipe").unwrap();
        assert_eq!(pipe.kind, EntryKind::Special);
        assert!(matches!(
            security(reader.read_entry("pipe").unwrap_err()),
            SecurityViolation::NotRegularFile(_)
        ));
        assert_eq!(reader.entry("sub").unwrap().kind, EntryKind::Directory);
        assert_eq_regular(&*reader, "normal.txt", b"hello");
    }
}

#[test]
fn enforces_entry_count_and_size_limits() {
    let dir = tempdir().unwrap();
    let zip = raw_zip(&[
        RawZipEntry::file("a.txt", b"12345678".to_vec()),
        RawZipEntry::file("b.txt", b"abcdefgh".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("limits.zip"), &zip);

    let limits = ArchiveLimits {
        max_entries: 1,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::TooManyEntries { found: 2, limit: 1 }
    ));

    let limits = ArchiveLimits {
        max_entry_size: 4,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::EntryTooLarge {
            size: 8,
            limit: 4,
            ..
        }
    ));

    let limits = ArchiveLimits {
        max_total_uncompressed: 10,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(
        matches!(
            &err,
            DiagError::Security(SecurityViolation::TotalTooLarge {
                size: 16,
                limit: 10
            })
        ),
        "unexpected tar total-limit error: {err:?}"
    );
}

#[test]
fn enforces_tar_entry_and_total_size_limits_before_reading_content() {
    let dir = tempdir().unwrap();
    let tar = raw_tar(&[
        RawTarEntry::file("a.txt", b"12345678".to_vec()),
        RawTarEntry::file("b.txt", b"abcdefgh".to_vec()),
    ]);
    let path = write_bytes(&dir.path().join("limits.tar"), &tar);

    let limits = ArchiveLimits {
        max_entry_size: 4,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::EntryTooLarge {
            size: 8,
            limit: 4,
            ..
        }
    ));

    let limits = ArchiveLimits {
        max_total_uncompressed: 10,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    // For an uncompressed TAR the raw stream counter may trip before the
    // per-entry accounting; both are fail-closed TotalTooLarge errors.
    assert!(
        matches!(
            &err,
            DiagError::Security(SecurityViolation::TotalTooLarge { limit: 10, .. })
        ),
        "unexpected tar total-limit error: {err:?}"
    );

    let limits = ArchiveLimits {
        max_entries: 1,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::TooManyEntries { found: 2, limit: 1 }
    ));
}

#[test]
fn rejects_zip_deflate_compression_bomb() {
    let dir = tempdir().unwrap();
    // 4 MiB of zeros compresses to a few KiB: ratio far above the 100:1 limit.
    let bomb = vec![0u8; 4 * 1024 * 1024];
    let path = deflated_zip(&dir.path().join("bomb.zip"), &[("zeros.bin", &bomb)]);
    let compressed_len = std::fs::metadata(&path).unwrap().len();
    assert!(compressed_len < 64 * 1024, "bomb should be tiny on disk");
    let err = open(&path).err().expect("bomb must be rejected");
    match security(err) {
        SecurityViolation::CompressionRatio { path, ratio, limit } => {
            assert_eq!(path, "zeros.bin");
            assert!(ratio > limit);
            assert!(ratio > 100.0);
        }
        other => panic!("expected CompressionRatio, got {other:?}"),
    }
    // A slightly smaller bomb under a stricter limit is still rejected.
    let payload = vec![b'A'; 300 * 1024];
    let path = deflated_zip(&dir.path().join("bomb2.zip"), &[("a.txt", &payload)]);
    let limits = ArchiveLimits {
        ratio_check_min_bytes: 64 * 1024,
        max_compression_ratio: 10.0,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&path, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::CompressionRatio { .. }
    ));
}

#[test]
fn rejects_tar_gz_and_tar_xz_compression_bombs() {
    let dir = tempdir().unwrap();
    let big = vec![0u8; 4 * 1024 * 1024];
    let tar = raw_tar(&[RawTarEntry::file("zeros.bin", big)]);

    let gz = write_bytes(&dir.path().join("bomb.tar.gz"), &gzip_bytes(&tar));
    assert!(std::fs::metadata(&gz).unwrap().len() < 64 * 1024);
    let err = open(&gz).err().expect("tar.gz bomb must be rejected");
    assert!(
        matches!(
            security(err),
            SecurityViolation::CompressionRatio { .. } | SecurityViolation::TotalTooLarge { .. }
        ),
        "unexpected error kind"
    );

    let xz = write_bytes(&dir.path().join("bomb.tar.xz"), &xz_bytes(&tar));
    let err = open(&xz).err().expect("tar.xz bomb must be rejected");
    assert!(matches!(
        security(err),
        SecurityViolation::CompressionRatio { .. } | SecurityViolation::TotalTooLarge { .. }
    ));
}

#[test]
fn rejects_gzip_bomb_hidden_after_a_valid_tar() {
    let dir = tempdir().unwrap();
    // Valid tiny TAR followed by megabytes of padding inside the same gzip stream.
    let mut tar = raw_tar(&[RawTarEntry::file("tiny.txt", b"ok".to_vec())]);
    tar.extend(vec![0u8; 4 * 1024 * 1024]);
    let gz = write_bytes(&dir.path().join("trailing-bomb.tar.gz"), &gzip_bytes(&tar));
    assert!(std::fs::metadata(&gz).unwrap().len() < 64 * 1024);
    let err = open(&gz)
        .err()
        .expect("trailing compressed payload must be counted and rejected");
    assert!(
        matches!(
            security(err),
            SecurityViolation::CompressionRatio { .. } | SecurityViolation::TotalTooLarge { .. }
        ),
        "unexpected error kind"
    );
}

#[test]
fn enforces_total_decompressed_limit_for_gzip() {
    let dir = tempdir().unwrap();
    // Ratio stays under the limit (repeated pseudo-random data), but total size
    // exceeds the configured limit.
    let mut data = Vec::with_capacity(600 * 1024);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..600 * 1024 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
    }
    let tar = raw_tar(&[RawTarEntry::file("random.bin", data)]);
    let gz = write_bytes(&dir.path().join("large.tar.gz"), &gzip_bytes(&tar));
    let limits = ArchiveLimits {
        ratio_check_min_bytes: 10 * 1024 * 1024,
        // 600 KiB random data is under 1 MiB, so use a smaller total limit.
        max_total_uncompressed: 300 * 1024,
        ..ArchiveLimits::default()
    };
    let err = open_with_options(&gz, &ArchiveOptions::new(limits))
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            DiagError::Security(SecurityViolation::TotalTooLarge { .. })
                | DiagError::LimitExceeded(_)
                | DiagError::InvalidArchive(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[test]
fn enforces_nested_depth_limit() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("nested.zip"),
        &simple_zip(&[("inner.zip", b"PK\x05\x06".as_slice())]),
    );
    let reader = open(&path).unwrap();
    assert!(reader.entry("inner.zip").unwrap().is_nested_archive);

    let options = ArchiveOptions::default();
    assert!(open_with_depth(&path, &options, 2).is_ok());
    let err = open_with_depth(&path, &options, 3).err().unwrap();
    assert!(matches!(
        security(err),
        SecurityViolation::NestedDepth { depth: 3, limit: 2 }
    ));
    assert!(matches!(
        diag_archive::check_nested_depth(&options, 2, 3),
        Err(DiagError::Security(SecurityViolation::NestedDepth { .. }))
    ));
    assert!(diag_archive::check_nested_depth(&options, 1, 2).is_ok());
    assert!(diag_archive::check_nested_depth(&options, 1, 3).is_err());
}

#[test]
fn cooperative_cancellation_stops_open_and_reads() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("cancel.zip"),
        &simple_zip(&sample_entries()),
    );

    // Already-cancelled flag stops opening.
    let flag = Arc::new(AtomicBool::new(true));
    let options = ArchiveOptions::default().with_cancel(flag.clone());
    assert!(matches!(
        open_with_options(&path, &options).err().unwrap(),
        DiagError::Cancelled
    ));

    // Cancel after opening: metadata stays available, reads fail closed.
    let flag = Arc::new(AtomicBool::new(false));
    let options = ArchiveOptions::default().with_cancel(flag.clone());
    let reader = open_with_options(&path, &options).unwrap();
    assert!(!reader.is_cancelled());
    assert!(!reader.read_entry("etc/os-release").unwrap().is_empty());
    flag.store(true, Ordering::Relaxed);
    assert!(reader.is_cancelled());
    assert!(matches!(
        reader.read_entry("etc/os-release").unwrap_err(),
        DiagError::Cancelled
    ));
    assert!(matches!(
        reader.read_range("etc/os-release", 0, 4).unwrap_err(),
        DiagError::Cancelled
    ));
}

#[test]
fn range_requests_are_bounded() {
    let dir = tempdir().unwrap();
    let path = write_bytes(
        &dir.path().join("range.zip"),
        &simple_zip(&sample_entries()),
    );
    let reader = open(&path).unwrap();
    let err = reader
        .read_range("etc/os-release", 0, MAX_RANGE_LENGTH + 1)
        .unwrap_err();
    assert!(matches!(err, DiagError::LimitExceeded(_)));
    assert_eq!(err.code(), "E_LIMIT");
}

#[test]
fn directory_bundle_hashes_deterministically_and_skips_symlinks() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("dir-bundle");
    write_bytes(&root.join("a.txt"), b"alpha");
    write_bytes(&root.join("sub/b.txt"), b"beta");

    let first = open(&root).unwrap();
    let second = open(&root).unwrap();
    assert_eq!(first.format(), ArchiveFormat::Directory);
    assert_eq!(first.source_hash().unwrap(), second.source_hash().unwrap());
    let paths: Vec<&str> = first.entries().iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, vec!["a.txt", "sub", "sub/b.txt"]);
    assert_eq!(first.read_entry("sub/b.txt").unwrap(), b"beta");

    // Symlinks inside a directory bundle are listed but never followed.
    #[cfg(windows)]
    let link_result = std::os::windows::fs::symlink_file(
        dir.path().join("outside.txt"),
        root.join("escape-link.txt"),
    );
    #[cfg(unix)]
    let link_result = {
        write_bytes(&dir.path().join("outside.txt"), b"secret-outside");
        std::os::unix::fs::symlink(dir.path().join("outside.txt"), root.join("escape-link.txt"))
    };
    #[cfg(windows)]
    write_bytes(&dir.path().join("outside.txt"), b"secret-outside");

    if link_result.is_ok() {
        let reader = open(&root).unwrap();
        let link = reader.entry("escape-link.txt").unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert!(matches!(
            security(reader.read_entry("escape-link.txt").unwrap_err()),
            SecurityViolation::NotRegularFile(_)
        ));
        // The outside file is not indexed.
        assert!(reader.entry("outside.txt").is_none());
    }
}
