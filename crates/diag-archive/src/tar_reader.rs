use crate::path::{looks_like_archive, normalize_entry_path};
use crate::{
    check_cancel, stream_file_sha256, validate_range_request, ArchiveEntry, ArchiveFormat,
    ArchiveLimits, ArchiveOptions, ArchiveReader, EntryKind,
};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use flate2::read::MultiGzDecoder;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tar::EntryType;
use xz2::read::XzDecoder;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Compression {
    None,
    Gzip,
    Xz,
}

/// Marker error used by `CountingReader` to fail closed on decompression bombs.
#[derive(Debug)]
struct LimitReached;

impl fmt::Display for LimitReached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("diagharbor decompressed size limit reached")
    }
}

impl std::error::Error for LimitReached {}

/// Counts every byte pulled from the decompressor. Unlike `io::take`, reaching the
/// limit is an error rather than a clean EOF, so a truncated bomb cannot look like
/// a valid end of archive.
pub(crate) struct CountingReader<R: Read> {
    inner: R,
    count: Arc<AtomicU64>,
    max: u64,
}

impl<R: Read> CountingReader<R> {
    pub(crate) fn new(inner: R, max: u64) -> Self {
        Self {
            inner,
            count: Arc::new(AtomicU64::new(0)),
            max,
        }
    }

    pub(crate) fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.count)
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let current = self.count.load(Ordering::Relaxed);
        if current > self.max {
            return Err(io::Error::other(LimitReached));
        }
        let allowed = (self.max + 1 - current).min(buf.len() as u64) as usize;
        if allowed == 0 {
            return Err(io::Error::other(LimitReached));
        }
        let n = self.inner.read(&mut buf[..allowed])?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

pub(crate) fn map_read_error(err: io::Error, limits: &ArchiveLimits) -> DiagError {
    if let Some(inner) = err.get_ref() {
        if inner.downcast_ref::<LimitReached>().is_some() {
            return SecurityViolation::TotalTooLarge {
                size: limits.max_total_uncompressed.saturating_add(1),
                limit: limits.max_total_uncompressed,
            }
            .into();
        }
    }
    DiagError::InvalidArchive(err.to_string())
}

pub(crate) struct TarReader {
    path: PathBuf,
    entries: Vec<ArchiveEntry>,
    /// normalized path -> ordinal among all TAR entries (including skipped roots)
    index: HashMap<String, usize>,
    limits: ArchiveLimits,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
    compression: Compression,
}

impl TarReader {
    pub(crate) fn open(
        path: &Path,
        options: &ArchiveOptions,
        depth: u8,
        compression: Compression,
    ) -> DiagResult<Self> {
        let limits = options.limits.clone();
        let compressed_len = std::fs::metadata(path)?.len();
        let decoder = open_decoder(path, compression, limits.max_total_uncompressed)?;
        let counter = decoder.counter();

        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;
        let mut tar_ordinal: usize = 0;

        {
            let mut archive = tar::Archive::new(decoder);
            let iter = archive.entries().map_err(|e| map_read_error(e, &limits))?;
            for entry_result in iter {
                check_cancel(options.cancel.as_ref())?;
                let entry = entry_result.map_err(|e| map_read_error(e, &limits))?;
                let ordinal = tar_ordinal;
                tar_ordinal += 1;

                let header = entry.header();
                let entry_type = header.entry_type();
                let size = entry.size();
                let mtime = header.mtime().ok();
                let path_bytes = entry.path_bytes().to_vec();
                let raw_name = std::str::from_utf8(&path_bytes).map_err(|_| {
                    DiagError::Security(SecurityViolation::InvalidName(format!(
                        "TAR entry name at index {ordinal} is not valid UTF-8"
                    )))
                })?;
                let normalized = normalize_entry_path(raw_name, limits.max_path_len)?;
                if normalized.is_empty() {
                    continue;
                }

                let kind = classify_tar_entry(entry_type);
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

                let stored_size = if kind == EntryKind::File { size } else { 0 };
                if kind == EntryKind::File {
                    if size > limits.max_entry_size {
                        return Err(SecurityViolation::EntryTooLarge {
                            path: normalized.clone(),
                            size,
                            limit: limits.max_entry_size,
                        }
                        .into());
                    }
                    total = total.saturating_add(size);
                    if total > limits.max_total_uncompressed {
                        return Err(SecurityViolation::TotalTooLarge {
                            size: total,
                            limit: limits.max_total_uncompressed,
                        }
                        .into());
                    }
                }

                let modified = mtime
                    .and_then(|secs| i64::try_from(secs).ok())
                    .and_then(|secs| chrono::DateTime::from_timestamp(secs, 0));
                entries.push(ArchiveEntry {
                    path: normalized.clone(),
                    kind,
                    size: stored_size,
                    compressed_size: if kind == EntryKind::File && compression == Compression::None
                    {
                        Some(size)
                    } else {
                        None
                    },
                    modified,
                    modified_raw: None,
                    is_nested_archive: kind == EntryKind::File && looks_like_archive(&normalized),
                });
                index.insert(normalized, ordinal);
            }

            // Drain any trailing bytes after the end-of-archive marker so that a
            // gzip/xz bomb appended after a tiny valid TAR is still detected.
            let mut inner = archive.into_inner();
            io::copy(&mut inner, &mut io::sink()).map_err(|e| map_read_error(e, &limits))?;
        }

        let decompressed = counter.load(Ordering::Relaxed);
        if decompressed > limits.max_total_uncompressed {
            return Err(SecurityViolation::TotalTooLarge {
                size: decompressed,
                limit: limits.max_total_uncompressed,
            }
            .into());
        }
        if compression != Compression::None
            && decompressed >= limits.ratio_check_min_bytes
            && compressed_len > 0
        {
            let ratio = decompressed as f64 / compressed_len as f64;
            if ratio > limits.max_compression_ratio {
                let name = path
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| path.display().to_string());
                return Err(SecurityViolation::CompressionRatio {
                    path: name,
                    ratio,
                    limit: limits.max_compression_ratio,
                }
                .into());
            }
        }

        entries.sort_by(|a, b| a.path.cmp(&b.path));

        Ok(Self {
            path: path.to_path_buf(),
            entries,
            index,
            limits,
            cancel: options.cancel.clone(),
            depth,
            compression,
        })
    }

    fn lookup(&self, path: &str) -> DiagResult<(&ArchiveEntry, usize)> {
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
        let ordinal = *self
            .index
            .get(path)
            .ok_or_else(|| DiagError::EntryNotFound(path.to_string()))?;
        Ok((entry, ordinal))
    }

    fn decoder(&self) -> DiagResult<CountingReader<Box<dyn Read + Send>>> {
        open_decoder(
            &self.path,
            self.compression,
            self.limits.max_total_uncompressed,
        )
    }
}

fn open_decoder(
    path: &Path,
    compression: Compression,
    max_total: u64,
) -> DiagResult<CountingReader<Box<dyn Read + Send>>> {
    let file = File::open(path)?;
    let reader: Box<dyn Read + Send> = match compression {
        Compression::None => Box::new(file),
        Compression::Gzip => Box::new(MultiGzDecoder::new(file)),
        Compression::Xz => Box::new(XzDecoder::new(file)),
    };
    Ok(CountingReader::new(reader, max_total))
}

pub(crate) fn open_bytes_decoder(
    bytes: Arc<[u8]>,
    compression: Compression,
    max_total: u64,
) -> CountingReader<Box<dyn Read + Send>> {
    let cursor = std::io::Cursor::new(bytes);
    let reader: Box<dyn Read + Send> = match compression {
        Compression::None => Box::new(cursor),
        Compression::Gzip => Box::new(MultiGzDecoder::new(cursor)),
        Compression::Xz => Box::new(XzDecoder::new(cursor)),
    };
    CountingReader::new(reader, max_total)
}

pub(crate) fn classify_tar_entry(t: EntryType) -> EntryKind {
    if t.is_dir() {
        EntryKind::Directory
    } else if t.is_file() || t == EntryType::Continuous {
        EntryKind::File
    } else if t.is_symlink() || t.is_hard_link() {
        EntryKind::Symlink
    } else {
        EntryKind::Special
    }
}

impl ArchiveReader for TarReader {
    fn format(&self) -> ArchiveFormat {
        match self.compression {
            Compression::None => ArchiveFormat::Tar,
            Compression::Gzip => ArchiveFormat::TarGz,
            Compression::Xz => ArchiveFormat::TarXz,
        }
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
        check_cancel(self.cancel.as_ref())?;
        let (entry, ordinal) = self.lookup(path)?;
        let decoder = self.decoder()?;
        let mut archive = tar::Archive::new(decoder);
        let iter = archive.entries().map_err_invalid(&self.limits)?;
        for (current, next) in iter.enumerate() {
            let mut tar_entry = next.map_err(|e| map_read_error(e, &self.limits))?;
            if current == ordinal {
                let cap = entry.size.min(self.limits.max_entry_size);
                let mut data = Vec::with_capacity(cap.min(1024 * 1024) as usize);
                let mut limited = tar_entry.by_ref().take(
                    entry
                        .size
                        .saturating_add(1)
                        .min(self.limits.max_entry_size + 1),
                );
                limited
                    .read_to_end(&mut data)
                    .map_err(|e| map_read_error(e, &self.limits))?;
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
                            "header declared {} bytes, read {} bytes",
                            entry.size,
                            data.len()
                        ),
                    }
                    .into());
                }
                return Ok(data);
            }
        }
        Err(DiagError::EntryNotFound(path.to_string()))
    }

    fn read_range(&self, path: &str, offset: u64, length: usize) -> DiagResult<Vec<u8>> {
        check_cancel(self.cancel.as_ref())?;
        let (entry, ordinal) = self.lookup(path)?;
        let expected = validate_range_request(length, offset, entry.size)?;
        if expected == 0 {
            return Ok(Vec::new());
        }
        let decoder = self.decoder()?;
        let mut archive = tar::Archive::new(decoder);
        let iter = archive.entries().map_err_invalid(&self.limits)?;
        for (current, next) in iter.enumerate() {
            let mut tar_entry = next.map_err(|e| map_read_error(e, &self.limits))?;
            if current == ordinal {
                let skipped = io::copy(&mut tar_entry.by_ref().take(offset), &mut io::sink())
                    .map_err(|e| map_read_error(e, &self.limits))?;
                if skipped != offset {
                    return Err(SecurityViolation::SizeMismatch {
                        path: entry.path.clone(),
                        reason: format!("unable to skip {offset} bytes, skipped {skipped}"),
                    }
                    .into());
                }
                let mut data = vec![0u8; expected];
                tar_entry.read_exact(&mut data).map_err(|e| {
                    if e.kind() == io::ErrorKind::UnexpectedEof {
                        DiagError::Security(SecurityViolation::SizeMismatch {
                            path: entry.path.clone(),
                            reason: "entry ended before its declared size".into(),
                        })
                    } else {
                        map_read_error(e, &self.limits)
                    }
                })?;
                return Ok(data);
            }
        }
        Err(DiagError::EntryNotFound(path.to_string()))
    }

    fn source_hash(&self) -> DiagResult<String> {
        stream_file_sha256(&self.path)
    }

    fn source_name(&self) -> String {
        self.path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| self.path.display().to_string())
    }

    fn nested_depth(&self) -> u8 {
        self.depth
    }

    fn is_cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(false)
    }
}

/// Small extension trait to map `tar::Archive::entries` errors with our limits.
trait EntriesResultExt<T> {
    fn map_err_invalid(self, limits: &ArchiveLimits) -> DiagResult<T>;
}

impl<T> EntriesResultExt<T> for Result<T, io::Error> {
    fn map_err_invalid(self, limits: &ArchiveLimits) -> DiagResult<T> {
        self.map_err(|e| map_read_error(e, limits))
    }
}
