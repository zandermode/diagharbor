//! Hardened archive reading for DiagHarbor.
//!
//! Design goals:
//! - never extract archives to disk for browsing;
//! - never trust headers (sizes, counts and ratios are re-checked while reading);
//! - never follow symlinks or special files;
//! - fail closed on traversal, absolute paths, bombs and duplicate names;
//! - stream large entries through bounded range reads.

pub mod path;

mod dir_reader;
mod nested;
mod sevenz_reader;
mod tar_reader;
mod zip_reader;

use chrono::{DateTime, Utc};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub use nested::{open_nested_bytes, open_nested_entry};
pub use path::{looks_like_archive, normalize_entry_path};

/// Hard upper bound for a single `read_range` call. The UI reads in 256 KiB
/// chunks; the extra headroom allows callers to request larger previews without
/// enabling unbounded allocations.
pub const MAX_RANGE_LENGTH: usize = 4 * 1024 * 1024;

/// Resource and security limits applied to every archive.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArchiveLimits {
    /// Maximum number of entries (files, directories, links) in one archive.
    pub max_entries: usize,
    /// Maximum sum of declared uncompressed sizes.
    pub max_total_uncompressed: u64,
    /// Maximum declared size of a single entry.
    pub max_entry_size: u64,
    /// Maximum uncompressed:compressed ratio for entries/archives at or above
    /// `ratio_check_min_bytes`.
    pub max_compression_ratio: f64,
    /// Small files are exempt from the ratio check to avoid false positives on
    /// tiny, extremely compressible configuration files.
    pub ratio_check_min_bytes: u64,
    /// Maximum nesting depth accepted by `open_with_depth`.
    pub max_nested_depth: u8,
    /// Maximum entry path length in bytes.
    pub max_path_len: usize,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        Self {
            max_entries: 50_000,
            max_total_uncompressed: 1024 * 1024 * 1024,
            max_entry_size: 128 * 1024 * 1024,
            max_compression_ratio: 100.0,
            ratio_check_min_bytes: 1024 * 1024,
            max_nested_depth: 2,
            max_path_len: 4096,
        }
    }
}

impl ArchiveLimits {
    /// Limits suitable for small, tightly bounded inputs such as plugin capsules.
    pub fn strict() -> Self {
        Self {
            max_entries: 5_000,
            max_total_uncompressed: 256 * 1024 * 1024,
            max_entry_size: 32 * 1024 * 1024,
            max_compression_ratio: 50.0,
            ratio_check_min_bytes: 256 * 1024,
            max_nested_depth: 1,
            max_path_len: 1024,
        }
    }
}

/// Options shared by all archive readers.
#[derive(Clone, Default)]
pub struct ArchiveOptions {
    pub limits: ArchiveLimits,
    /// Optional cooperative cancellation flag. Checked between entries and
    /// during long scans.
    pub cancel: Option<Arc<AtomicBool>>,
    /// Optional passphrase for AES-encrypted ZIP entries (WinZip AES, AE-1/AE-2)
    /// and AES-256 encrypted 7z archives (including encrypted headers).
    /// Held in memory only; never logged, serialized or persisted. Legacy
    /// ZipCrypto encryption is always rejected.
    pub passphrase: Option<String>,
}

impl std::fmt::Debug for ArchiveOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArchiveOptions")
            .field("limits", &self.limits)
            .field("cancel", &self.cancel)
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl ArchiveOptions {
    pub fn new(limits: ArchiveLimits) -> Self {
        Self {
            limits,
            cancel: None,
            passphrase: None,
        }
    }

    pub fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub fn with_passphrase(mut self, passphrase: impl Into<String>) -> Self {
        self.passphrase = Some(passphrase.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchiveFormat {
    Zip,
    SevenZ,
    Tar,
    TarGz,
    TarXz,
    Directory,
}

impl ArchiveFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::SevenZ => "7z",
            Self::Tar => "tar",
            Self::TarGz => "tar.gz",
            Self::TarXz => "tar.xz",
            Self::Directory => "directory",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Zip => "ZIP archive",
            Self::SevenZ => "7z archive",
            Self::Tar => "TAR archive",
            Self::TarGz => "TAR.GZ archive",
            Self::TarXz => "TAR.XZ archive",
            Self::Directory => "Directory bundle",
        }
    }

    pub fn is_archive(&self) -> bool {
        !matches!(self, Self::Directory)
    }
}

impl std::fmt::Display for ArchiveFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Directory,
    /// Symbolic or hard link. Listed for transparency, never followed or read.
    Symlink,
    /// FIFO, socket, block/character device or other non-regular entry.
    Special,
}

impl EntryKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Special => "special",
        }
    }
}

/// Metadata for one archive member. Content is never loaded while indexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveEntry {
    /// Normalized, relative, `/`-separated path.
    pub path: String,
    pub kind: EntryKind,
    /// Declared uncompressed size (0 for non-regular entries).
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compressed_size: Option<u64>,
    /// Modification time as a UTC instant, when the source provides one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified: Option<DateTime<Utc>>,
    /// Raw modification timestamp when it has no timezone (ZIP DOS time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_raw: Option<String>,
    /// Entry name looks like a nested archive. It is never auto-expanded.
    pub is_nested_archive: bool,
}

/// Read-only, object-safe archive interface used by adapters and analysis crates.
pub trait ArchiveReader: Send + Sync {
    fn format(&self) -> ArchiveFormat;
    /// Normalized entries sorted by path.
    fn entries(&self) -> &[ArchiveEntry];
    fn entry(&self, path: &str) -> Option<&ArchiveEntry>;
    /// Read a complete regular-file entry, bounded by `limits.max_entry_size`.
    fn read_entry(&self, path: &str) -> DiagResult<Vec<u8>>;
    /// Read up to `length` bytes starting at `offset`. Returns fewer bytes only at
    /// end of file. `length` must not exceed [`MAX_RANGE_LENGTH`].
    fn read_range(&self, path: &str, offset: u64, length: usize) -> DiagResult<Vec<u8>>;
    /// SHA-256 of the underlying archive file, or a deterministic content digest
    /// for directory bundles.
    fn source_hash(&self) -> DiagResult<String>;
    /// Human-readable source name (file name or directory name).
    fn source_name(&self) -> String;
    /// Nesting depth this reader was opened at (0 for a top-level bundle).
    fn nested_depth(&self) -> u8;
    fn is_cancelled(&self) -> bool;
}

/// Detect the container format from content, not from the file extension.
pub fn detect_format(path: &Path) -> DiagResult<ArchiveFormat> {
    let meta = std::fs::metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            DiagError::NotFound(format!("bundle not found: {}", path.display()))
        } else {
            DiagError::Io(format!("{}: {e}", path.display()))
        }
    })?;
    if meta.is_dir() {
        return Ok(ArchiveFormat::Directory);
    }
    if !meta.is_file() {
        return Err(DiagError::UnsupportedFormat(format!(
            "{} is neither a regular file nor a directory",
            path.display()
        )));
    }
    let mut file = File::open(path)?;
    let mut head = [0u8; 512];
    let n = read_up_to(&mut file, &mut head)?;
    let head = &head[..n];
    detect_format_from_bytes(head).ok_or_else(|| {
        DiagError::UnsupportedFormat(
            "unrecognized container (expected ZIP, 7z, TAR, TAR.GZ, TAR.XZ or a directory)".into(),
        )
    })
}

/// Content-based detection from the first bytes of a file.
pub fn detect_format_from_bytes(head: &[u8]) -> Option<ArchiveFormat> {
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
    {
        return Some(ArchiveFormat::Zip);
    }
    if head.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return Some(ArchiveFormat::SevenZ);
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return Some(ArchiveFormat::TarGz);
    }
    if head.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]) {
        return Some(ArchiveFormat::TarXz);
    }
    if head.len() >= 512
        && (looks_like_tar_header(&head[..512]) || head[..512].iter().all(|b| *b == 0))
    {
        return Some(ArchiveFormat::Tar);
    }
    None
}

/// Check a TAR header checksum and/or ustar magic.
pub fn looks_like_tar_header(header: &[u8]) -> bool {
    if header.len() < 512 {
        return false;
    }
    if &header[257..262] == b"ustar" && header[262] == 0 {
        return true;
    }
    // POSIX tar checksum: sum of all header bytes with the checksum field treated
    // as spaces. Old GNU and v7 archives do not carry ustar magic.
    let stored = std::str::from_utf8(&header[148..156])
        .ok()
        .map(|s| s.trim_matches(|c: char| c == '\0' || c == ' '))
        .and_then(|s| u64::from_str_radix(s, 8).ok());
    let Some(stored) = stored else {
        return false;
    };
    let sum: u64 = header
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if (148..156).contains(&i) {
                b' ' as u64
            } else {
                *b as u64
            }
        })
        .sum();
    sum == stored
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> DiagResult<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(filled)
}

/// Open a top-level bundle with default options.
pub fn open(path: impl AsRef<Path>) -> DiagResult<Box<dyn ArchiveReader>> {
    open_with_options(path, &ArchiveOptions::default())
}

/// Open a top-level bundle with explicit options.
pub fn open_with_options(
    path: impl AsRef<Path>,
    options: &ArchiveOptions,
) -> DiagResult<Box<dyn ArchiveReader>> {
    open_with_depth(path, options, 0)
}

/// Open a bundle at a known nesting depth. Depth above `limits.max_nested_depth`
/// is rejected before any content is read. Callers that recursively expand nested
/// archives must pass `depth + 1` for each nested level.
pub fn open_with_depth(
    path: impl AsRef<Path>,
    options: &ArchiveOptions,
    depth: u8,
) -> DiagResult<Box<dyn ArchiveReader>> {
    let path = path.as_ref();
    if depth > options.limits.max_nested_depth {
        return Err(SecurityViolation::NestedDepth {
            depth,
            limit: options.limits.max_nested_depth,
        }
        .into());
    }
    check_cancel(options.cancel.as_ref())?;
    let format = detect_format(path)?;
    let reader: Box<dyn ArchiveReader> = match format {
        ArchiveFormat::Zip => Box::new(zip_reader::ZipReader::open(path, options, depth)?),
        ArchiveFormat::SevenZ => Box::new(sevenz_reader::SevenZReader::open(path, options, depth)?),
        ArchiveFormat::Tar => Box::new(tar_reader::TarReader::open(
            path,
            options,
            depth,
            tar_reader::Compression::None,
        )?),
        ArchiveFormat::TarGz => Box::new(tar_reader::TarReader::open(
            path,
            options,
            depth,
            tar_reader::Compression::Gzip,
        )?),
        ArchiveFormat::TarXz => Box::new(tar_reader::TarReader::open(
            path,
            options,
            depth,
            tar_reader::Compression::Xz,
        )?),
        ArchiveFormat::Directory => Box::new(dir_reader::DirReader::open(path, options, depth)?),
    };
    Ok(reader)
}

/// Verify that a nested archive entry is within the configured depth limit.
/// This helper does not extract or parse the entry; callers materialize nested
/// archives themselves and reopen them with `open_with_depth`.
pub fn check_nested_depth(
    options: &ArchiveOptions,
    current_depth: u8,
    child_depth: u8,
) -> DiagResult<()> {
    if child_depth != current_depth.saturating_add(1) {
        return Err(DiagError::Other(
            "nested archive depth must increase by exactly one".into(),
        ));
    }
    if child_depth > options.limits.max_nested_depth {
        return Err(SecurityViolation::NestedDepth {
            depth: child_depth,
            limit: options.limits.max_nested_depth,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn check_cancel(cancel: Option<&Arc<AtomicBool>>) -> DiagResult<()> {
    if let Some(flag) = cancel {
        if flag.load(Ordering::Relaxed) {
            return Err(DiagError::Cancelled);
        }
    }
    Ok(())
}

pub(crate) fn stream_file_sha256(path: &Path) -> DiagResult<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[allow(dead_code)]
pub(crate) fn file_len(path: &Path) -> DiagResult<u64> {
    let mut f = File::open(path)?;
    Ok(f.seek(SeekFrom::End(0))?)
}

/// Shared helper for range requests.
pub(crate) fn validate_range_request(length: usize, offset: u64, size: u64) -> DiagResult<usize> {
    if length > MAX_RANGE_LENGTH {
        return Err(DiagError::LimitExceeded(format!(
            "range length {length} exceeds maximum {MAX_RANGE_LENGTH}"
        )));
    }
    if offset >= size {
        return Ok(0);
    }
    let remaining = size - offset;
    Ok((length as u64).min(remaining) as usize)
}
