//! Hardened 7z reader built on `sevenz-rust2` (pure Rust).
//!
//! 7z archives are opened in memory only: metadata is validated before any
//! entry is decoded, decoder memory is bounded, and the same path, duplicate,
//! entry-count, entry-size, total-size and ratio checks as the other readers
//! apply. AES-256 encrypted archives (including encrypted headers) are
//! supported with a passphrase; wrong passphrases fail at open time because the
//! smallest encrypted regular file is decoded and CRC-checked during opening.
//! Unsupported compression methods and external headers are rejected
//! explicitly instead of being guessed at.

use crate::path::{looks_like_archive, normalize_entry_path};
use crate::{
    check_cancel, stream_file_sha256, validate_range_request, ArchiveEntry, ArchiveFormat,
    ArchiveLimits, ArchiveOptions, ArchiveReader, EntryKind,
};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use sevenz_rust2::{ArchiveReader as SevenZArchiveReader, Error as SevenZError, Password};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

/// Upper bound on decoder dictionary/header memory (KiB) regardless of the
/// configured archive limits. Larger dictionaries fail with `LimitExceeded`.
const MAX_SEVENZ_MEMORY_KB: usize = 256 * 1024;

trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

type BoxedSource = Box<dyn ReadSeek + Send>;

enum SevenZSource {
    File(PathBuf),
    Bytes { bytes: Arc<[u8]>, name: String },
}

pub(crate) struct SevenZReader {
    source: SevenZSource,
    entries: Vec<ArchiveEntry>,
    /// normalized path -> raw 7z entry name (used for lookups in the crate)
    names: HashMap<String, String>,
    /// normalized paths of files whose owning block is AES-encrypted
    encrypted: HashSet<String>,
    limits: ArchiveLimits,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
    passphrase: Option<String>,
}

impl SevenZReader {
    pub(crate) fn open(path: &Path, options: &ArchiveOptions, depth: u8) -> DiagResult<Self> {
        let source = SevenZSource::File(path.to_path_buf());
        Self::open_source(source, options, depth)
    }

    pub(crate) fn open_bytes(
        bytes: Arc<[u8]>,
        name: &str,
        options: &ArchiveOptions,
        depth: u8,
    ) -> DiagResult<Self> {
        let source = SevenZSource::Bytes {
            bytes,
            name: name.to_string(),
        };
        Self::open_source(source, options, depth)
    }

    fn open_source(source: SevenZSource, options: &ArchiveOptions, depth: u8) -> DiagResult<Self> {
        if options.passphrase.as_deref() == Some("") {
            return Err(DiagError::Parse(
                "archive passphrase must not be empty".into(),
            ));
        }
        let limits = options.limits.clone();
        let memory_limit_kb = sevenz_memory_limit_kb(&limits);
        let reader = open_reader_from(&source, options.passphrase.as_deref(), memory_limit_kb)?;
        let archive = reader.archive();

        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut names: HashMap<String, String> = HashMap::new();
        let mut encrypted: HashSet<String> = HashSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;

        for (index, file) in archive.files.iter().enumerate() {
            check_cancel(options.cancel.as_ref())?;
            if file.is_anti_item() {
                // Deletion markers carry no content and are not files.
                continue;
            }
            let raw_name = file.name().to_string();
            let normalized = normalize_entry_path(&raw_name, limits.max_path_len)?;
            if normalized.is_empty() {
                continue;
            }
            let kind = classify_entry(file);
            let is_encrypted = archive.is_file_encrypted(index);
            if is_encrypted {
                if options.passphrase.is_none() {
                    return Err(DiagError::Parse(format!(
                        "7z archive contains AES-encrypted entries; a passphrase is required ({normalized})"
                    )));
                }
                encrypted.insert(normalized.clone());
            }
            if !seen.insert(normalized.clone()) {
                return Err(SecurityViolation::DuplicatePath(normalized).into());
            }
            if entries.len() + 1 > limits.max_entries {
                return Err(SecurityViolation::TooManyEntries {
                    found: entries.len() + 1,
                    limit: limits.max_entries,
                }
                .into());
            }

            let declared_size = if kind == EntryKind::File {
                file.size()
            } else {
                0
            };
            let compressed = file.compressed_size;
            if kind == EntryKind::File {
                if declared_size > limits.max_entry_size {
                    return Err(SecurityViolation::EntryTooLarge {
                        path: normalized.clone(),
                        size: declared_size,
                        limit: limits.max_entry_size,
                    }
                    .into());
                }
                // Solid archives do not record a meaningful per-entry compressed
                // size, so the ratio check only applies when one is present.
                if compressed > 0 && declared_size >= limits.ratio_check_min_bytes {
                    let ratio = declared_size as f64 / compressed as f64;
                    if ratio > limits.max_compression_ratio {
                        return Err(SecurityViolation::CompressionRatio {
                            path: normalized.clone(),
                            ratio,
                            limit: limits.max_compression_ratio,
                        }
                        .into());
                    }
                }
                total = total.saturating_add(declared_size);
                if total > limits.max_total_uncompressed {
                    return Err(SecurityViolation::TotalTooLarge {
                        size: total,
                        limit: limits.max_total_uncompressed,
                    }
                    .into());
                }
            }

            entries.push(ArchiveEntry {
                path: normalized.clone(),
                kind,
                size: declared_size,
                compressed_size: if kind == EntryKind::File && compressed > 0 {
                    Some(compressed)
                } else {
                    None
                },
                modified: entry_modified(file),
                modified_raw: None,
                is_nested_archive: kind == EntryKind::File && looks_like_archive(&normalized),
            });
            names.insert(normalized, raw_name);
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));

        let reader = Self {
            source,
            entries,
            names,
            encrypted,
            limits,
            cancel: options.cancel.clone(),
            depth,
            passphrase: options.passphrase.clone(),
        };

        // Authenticate the passphrase at open time by decoding the smallest
        // encrypted regular file (CRC checked by the decoder). A wrong
        // passphrase therefore fails the open instead of surfacing later.
        if !reader.encrypted.is_empty() {
            if let Some(entry) = reader
                .entries
                .iter()
                .filter(|e| e.kind == EntryKind::File && reader.encrypted.contains(&e.path))
                .min_by_key(|e| (e.size, e.path.as_str()))
            {
                reader.read_raw_entry(entry)?;
            }
        }
        Ok(reader)
    }

    fn open_archive(&self) -> DiagResult<SevenZArchiveReader<BoxedSource>> {
        let memory_limit_kb = sevenz_memory_limit_kb(&self.limits);
        let mut reader =
            open_reader_from(&self.source, self.passphrase.as_deref(), memory_limit_kb)?;
        // Single-threaded decoding keeps decoder memory bounded by the limit.
        reader.set_thread_count(1);
        Ok(reader)
    }

    fn lookup(&self, path: &str) -> DiagResult<&ArchiveEntry> {
        let entry = self
            .entry(path)
            .ok_or_else(|| DiagError::EntryNotFound(path.to_string()))?;
        if entry.kind != EntryKind::File {
            return Err(SecurityViolation::NotRegularFile(format!(
                "{path} is a {}",
                entry.kind.as_str()
            ))
            .into());
        }
        Ok(entry)
    }

    fn read_raw_entry(&self, entry: &ArchiveEntry) -> DiagResult<Vec<u8>> {
        check_cancel(self.cancel.as_ref())?;
        let raw_name = self
            .names
            .get(&entry.path)
            .ok_or_else(|| DiagError::EntryNotFound(entry.path.clone()))?;
        let mut reader = self.open_archive()?;
        let data = reader.read_file(raw_name).map_err(map_sevenz_error)?;
        if data.len() as u64 > self.limits.max_entry_size {
            return Err(SecurityViolation::EntryTooLarge {
                path: entry.path.clone(),
                size: data.len() as u64,
                limit: self.limits.max_entry_size,
            }
            .into());
        }
        if data.len() as u64 != entry.size {
            return Err(SecurityViolation::SizeMismatch {
                path: entry.path.clone(),
                reason: format!(
                    "header declared {} bytes, decoded {} bytes",
                    entry.size,
                    data.len()
                ),
            }
            .into());
        }
        Ok(data)
    }
}

impl ArchiveReader for SevenZReader {
    fn format(&self) -> ArchiveFormat {
        ArchiveFormat::SevenZ
    }

    fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    fn entry(&self, path: &str) -> Option<&ArchiveEntry> {
        self.entries
            .binary_search_by(|e| e.path.as_str().cmp(path))
            .ok()
            .map(|i| &self.entries[i])
    }

    fn read_entry(&self, path: &str) -> DiagResult<Vec<u8>> {
        let entry = self.lookup(path)?;
        self.read_raw_entry(entry)
    }

    fn read_range(&self, path: &str, offset: u64, length: usize) -> DiagResult<Vec<u8>> {
        let entry = self.lookup(path)?;
        let expected = validate_range_request(length, offset, entry.size)?;
        if expected == 0 {
            return Ok(Vec::new());
        }
        let data = self.read_raw_entry(entry)?;
        let start = offset as usize;
        let end = start + expected;
        Ok(data[start..end].to_vec())
    }

    fn source_hash(&self) -> DiagResult<String> {
        match &self.source {
            SevenZSource::File(path) => stream_file_sha256(path),
            SevenZSource::Bytes { bytes, .. } => Ok(hex::encode(Sha256::digest(bytes))),
        }
    }

    fn source_name(&self) -> String {
        match &self.source {
            SevenZSource::File(path) => path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| path.display().to_string()),
            SevenZSource::Bytes { name, .. } => name.clone(),
        }
    }

    fn nested_depth(&self) -> u8 {
        self.depth
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(false)
    }
}

fn open_reader_from(
    source: &SevenZSource,
    passphrase: Option<&str>,
    memory_limit_kb: usize,
) -> DiagResult<SevenZArchiveReader<BoxedSource>> {
    let password = match passphrase {
        Some(passphrase) => Password::new(passphrase),
        None => Password::empty(),
    };
    let boxed: BoxedSource = match source {
        SevenZSource::File(path) => Box::new(File::open(path)?),
        SevenZSource::Bytes { bytes, .. } => Box::new(Cursor::new(Arc::clone(bytes))),
    };
    let mut reader = SevenZArchiveReader::new_with_memory_limit(boxed, password, memory_limit_kb)
        .map_err(map_sevenz_error)?;
    reader.set_thread_count(1);
    Ok(reader)
}

/// Decoder memory budget derived from archive limits: twice the single-entry
/// limit, clamped to `[1 MiB, 256 MiB]`.
fn sevenz_memory_limit_kb(limits: &ArchiveLimits) -> usize {
    let wanted = (limits.max_entry_size / 1024).saturating_mul(2);
    wanted.clamp(1024, MAX_SEVENZ_MEMORY_KB as u64) as usize
}

fn classify_entry(file: &sevenz_rust2::ArchiveEntry) -> EntryKind {
    // p7zip/7-Zip store Unix mode bits in the high 16 bits when the 0x8000
    // (FILE_ATTRIBUTE_UNIX_EXTENSION) flag is set.
    let attrs = file.windows_attributes();
    if file.has_windows_attributes && attrs & 0x8000 != 0 {
        let mode = (attrs >> 16) & 0xFFFF;
        let type_bits = mode & 0o170000;
        if type_bits != 0 {
            return match type_bits {
                0o120000 => EntryKind::Symlink,
                0o040000 => EntryKind::Directory,
                0o100000 => EntryKind::File,
                _ => EntryKind::Special,
            };
        }
    }
    if file.is_directory() {
        EntryKind::Directory
    } else if file.has_windows_attributes && attrs & 0x400 != 0 {
        // Windows reparse points (symlinks/junctions) are never followed.
        EntryKind::Symlink
    } else {
        EntryKind::File
    }
}

fn entry_modified(file: &sevenz_rust2::ArchiveEntry) -> Option<chrono::DateTime<chrono::Utc>> {
    if !file.has_last_modified_date {
        return None;
    }
    // Windows FILETIME: 100 ns ticks since 1601-01-01 UTC.
    const TICKS_PER_SEC: u64 = 10_000_000;
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let ticks = u64::from(file.last_modified_date());
    let secs = (ticks / TICKS_PER_SEC) as i64 - EPOCH_DIFF_SECS;
    let nanos = ((ticks % TICKS_PER_SEC) * 100) as u32;
    chrono::DateTime::from_timestamp(secs, nanos)
}

pub(crate) fn map_sevenz_error(err: SevenZError) -> DiagError {
    match err {
        SevenZError::PasswordRequired => {
            DiagError::Parse("7z archive is encrypted; a passphrase is required".into())
        }
        SevenZError::MaybeBadPassword(_) => DiagError::Parse(
            "7z decryption failed: wrong passphrase or corrupted encrypted data".into(),
        ),
        SevenZError::ChecksumVerificationFailed => DiagError::Parse(
            "7z decryption or integrity check failed (wrong passphrase or corrupted entry)".into(),
        ),
        SevenZError::NextHeaderCrcMismatch => DiagError::Parse(
            "7z decryption or integrity check failed (wrong passphrase or corrupted header)".into(),
        ),
        SevenZError::MaxMemLimited { max_kb, actaul_kb } => DiagError::LimitExceeded(format!(
            "7z decoder requires {actaul_kb} KiB of memory, limit is {max_kb} KiB"
        )),
        SevenZError::UnsupportedCompressionMethod(method) => {
            DiagError::UnsupportedFormat(format!("unsupported 7z compression method: {method}"))
        }
        SevenZError::UnsupportedVersion { major, minor } => {
            DiagError::UnsupportedFormat(format!("unsupported 7z format version {major}.{minor}"))
        }
        SevenZError::Unsupported(message) => {
            DiagError::UnsupportedFormat(format!("unsupported 7z feature: {message}"))
        }
        SevenZError::ExternalUnsupported => DiagError::UnsupportedFormat(
            "7z headers stored in an external stream are not supported".into(),
        ),
        SevenZError::EntryLimitExceeded { max, actual } => DiagError::LimitExceeded(format!(
            "7z archive declares {actual} entries, limit is {max}"
        )),
        SevenZError::TotalSizeLimitExceeded { max, actual } => DiagError::LimitExceeded(format!(
            "7z archive declares {actual} bytes total, limit is {max}"
        )),
        SevenZError::BadSignature(_) => DiagError::InvalidArchive("invalid 7z signature".into()),
        SevenZError::FileNotFound => DiagError::EntryNotFound("7z entry not found".into()),
        SevenZError::FileOpen(e, _) | SevenZError::Io(e, _) => DiagError::Io(e.to_string()),
        SevenZError::BadTerminatedStreamsInfo(_)
        | SevenZError::BadTerminatedUnpackInfo
        | SevenZError::BadTerminatedPackInfo(_)
        | SevenZError::BadTerminatedSubStreamsInfo
        | SevenZError::BadTerminatedHeader(_)
        | SevenZError::Other(_) => DiagError::InvalidArchive("malformed 7z archive".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_with_options;
    use sevenz_rust2::{ArchiveWriter, EncoderMethod};

    fn write_7z(path: &Path, files: &[(&str, &[u8])], password: Option<&str>) {
        let mut writer = ArchiveWriter::create(path).unwrap();
        if let Some(password) = password {
            writer.set_content_methods(vec![
                sevenz_rust2::encoder_options::AesEncoderOptions::new(Password::new(password))
                    .into(),
                EncoderMethod::LZMA2.into(),
            ]);
        }
        for (name, data) in files {
            let entry = sevenz_rust2::ArchiveEntry::new_file(name);
            writer
                .push_archive_entry(entry, Some(Cursor::new(data.to_vec())))
                .unwrap();
        }
        writer.finish().unwrap();
    }

    fn open_err(path: &Path, options: &ArchiveOptions) -> DiagError {
        match open_with_options(path, options) {
            Ok(_) => panic!("expected opening {} to fail", path.display()),
            Err(e) => e,
        }
    }

    #[test]
    fn detects_and_reads_plain_7z() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.7z");
        write_7z(
            &path,
            &[
                ("logs/app.log", b"line one\nline two\n"),
                ("empty.txt", b""),
            ],
            None,
        );
        let reader = open_with_options(&path, &ArchiveOptions::default()).unwrap();
        assert_eq!(reader.format(), ArchiveFormat::SevenZ);
        assert_eq!(reader.entries().len(), 2);
        assert_eq!(
            reader.read_entry("logs/app.log").unwrap(),
            b"line one\nline two\n"
        );
        assert_eq!(reader.read_range("logs/app.log", 5, 3).unwrap(), b"one");
        assert!(reader.read_entry("empty.txt").unwrap().is_empty());
        assert_eq!(reader.source_hash().unwrap().len(), 64);
    }

    #[test]
    fn aes_encrypted_7z_requires_the_correct_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.7z");
        write_7z(
            &path,
            &[
                ("secret.txt", b"top secret payload"),
                ("plain.txt", b"hello"),
            ],
            Some("open sesame"),
        );

        // No passphrase: the encrypted header cannot be decoded.
        let err = open_err(&path, &ArchiveOptions::default());
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");

        // Wrong passphrase fails at open time.
        let wrong = ArchiveOptions::default().with_passphrase("wrong passphrase");
        let err = open_err(&path, &wrong);
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");

        let good = ArchiveOptions::default().with_passphrase("open sesame");
        let reader = open_with_options(&path, &good).unwrap();
        assert_eq!(
            reader.read_entry("secret.txt").unwrap(),
            b"top secret payload"
        );
        assert_eq!(reader.read_range("secret.txt", 4, 6).unwrap(), b"secret");
        assert_eq!(reader.read_entry("plain.txt").unwrap(), b"hello");
    }

    #[test]
    fn detects_7z_magic_and_rejects_traversal_names() {
        assert_eq!(
            crate::detect_format_from_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04"),
            Some(ArchiveFormat::SevenZ)
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("evil.7z");
        write_7z(&path, &[("../escape.txt", b"x")], None);
        let err = open_err(&path, &ArchiveOptions::default());
        assert!(
            matches!(
                err,
                DiagError::Security(SecurityViolation::PathTraversal(_))
            ),
            "unexpected: {err}"
        );
    }

    #[test]
    fn enforces_entry_size_and_count_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.7z");
        write_7z(&path, &[("a.txt", b"0123456789"), ("b.txt", b"xy")], None);

        let limits = ArchiveLimits {
            max_entry_size: 4,
            ..ArchiveLimits::default()
        };
        let err = open_err(&path, &ArchiveOptions::new(limits));
        assert!(
            matches!(
                err,
                DiagError::Security(SecurityViolation::EntryTooLarge { .. })
            ),
            "unexpected: {err}"
        );

        let limits = ArchiveLimits {
            max_entries: 1,
            ..ArchiveLimits::default()
        };
        let err = open_err(&path, &ArchiveOptions::new(limits));
        assert!(
            matches!(
                err,
                DiagError::Security(SecurityViolation::TooManyEntries { .. })
            ),
            "unexpected: {err}"
        );
    }

    #[test]
    fn empty_passphrase_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.7z");
        write_7z(&path, &[("a.txt", b"data")], None);
        let err = open_err(&path, &ArchiveOptions::default().with_passphrase(""));
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");
    }
}
