//! In-memory readers for nested archives (archives stored inside a bundle).
//!
//! Nested archives are never extracted to disk. The entry bytes are read from
//! the parent reader under its entry-size limit and opened in memory with the
//! same path, duplicate-name, size and compression-ratio checks as top-level
//! archives. Nesting depth is bounded by `ArchiveLimits::max_nested_depth`.

use crate::path::{looks_like_archive, normalize_entry_path};
use crate::sevenz_reader::SevenZReader;
use crate::tar_reader::{self, Compression};
use crate::zip_reader::{check_zip_encryption, map_zip_error, verify_encrypted_passphrase};
use crate::{
    check_cancel, check_nested_depth, detect_format_from_bytes, validate_range_request,
    ArchiveEntry, ArchiveFormat, ArchiveLimits, ArchiveOptions, ArchiveReader, EntryKind,
};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{self, Cursor, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zip::ZipArchive;

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn check_depth(options: &ArchiveOptions, depth: u8) -> DiagResult<()> {
    if depth > options.limits.max_nested_depth {
        return Err(SecurityViolation::NestedDepth {
            depth,
            limit: options.limits.max_nested_depth,
        }
        .into());
    }
    Ok(())
}

/// Open archive bytes held in memory as a nested archive at `depth`.
///
/// The format is detected from content. Supported: ZIP, 7z, TAR, TAR.GZ, TAR.XZ.
/// AES-encrypted ZIP entries and AES-256 encrypted 7z archives require
/// `options.passphrase`; ZipCrypto-encrypted entries are rejected. `name` is
/// used for reporting only.
pub fn open_nested_bytes(
    bytes: Arc<[u8]>,
    name: &str,
    options: &ArchiveOptions,
    depth: u8,
) -> DiagResult<Box<dyn ArchiveReader>> {
    check_depth(options, depth)?;
    check_cancel(options.cancel.as_ref())?;
    let head = &bytes[..bytes.len().min(512)];
    let format = detect_format_from_bytes(head).ok_or_else(|| {
        DiagError::UnsupportedFormat(format!(
            "'{name}' is not a recognized nested archive (expected ZIP, 7z, TAR, TAR.GZ or TAR.XZ)"
        ))
    })?;
    let reader: Box<dyn ArchiveReader> = match format {
        ArchiveFormat::Zip => Box::new(NestedZipReader::open(bytes, name, options, depth)?),
        ArchiveFormat::SevenZ => Box::new(SevenZReader::open_bytes(bytes, name, options, depth)?),
        ArchiveFormat::Tar => Box::new(NestedTarReader::open(
            bytes,
            name,
            options,
            depth,
            Compression::None,
        )?),
        ArchiveFormat::TarGz => Box::new(NestedTarReader::open(
            bytes,
            name,
            options,
            depth,
            Compression::Gzip,
        )?),
        ArchiveFormat::TarXz => Box::new(NestedTarReader::open(
            bytes,
            name,
            options,
            depth,
            Compression::Xz,
        )?),
        ArchiveFormat::Directory => {
            return Err(DiagError::UnsupportedFormat(format!(
                "'{name}' is not a nested archive"
            )))
        }
    };
    Ok(reader)
}

/// Read a nested archive entry from `parent` (bounded by the parent's entry
/// size limit) and open it in memory at `parent.nested_depth() + 1`.
pub fn open_nested_entry(
    parent: &dyn ArchiveReader,
    entry_path: &str,
    options: &ArchiveOptions,
) -> DiagResult<Box<dyn ArchiveReader>> {
    let current_depth = parent.nested_depth();
    let child_depth = current_depth.saturating_add(1);
    check_nested_depth(options, current_depth, child_depth)?;
    let entry = parent
        .entry(entry_path)
        .ok_or_else(|| DiagError::EntryNotFound(entry_path.to_string()))?;
    if entry.kind != EntryKind::File {
        return Err(SecurityViolation::NotRegularFile(format!(
            "{entry_path} is a {}",
            entry.kind.as_str()
        ))
        .into());
    }
    if entry.size > options.limits.max_entry_size {
        return Err(SecurityViolation::EntryTooLarge {
            path: entry_path.to_string(),
            size: entry.size,
            limit: options.limits.max_entry_size,
        }
        .into());
    }
    let bytes: Arc<[u8]> = Arc::from(parent.read_entry(entry_path)?.into_boxed_slice());
    open_nested_bytes(bytes, entry_path, options, child_depth)
}

struct NestedZipReader {
    name: String,
    bytes: Arc<[u8]>,
    entries: Vec<ArchiveEntry>,
    index: HashMap<String, usize>,
    limits: ArchiveLimits,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
    passphrase: Option<String>,
    encrypted: HashSet<usize>,
}

impl NestedZipReader {
    fn open(bytes: Arc<[u8]>, name: &str, options: &ArchiveOptions, depth: u8) -> DiagResult<Self> {
        if options.passphrase.as_deref() == Some("") {
            return Err(DiagError::Parse(
                "archive passphrase must not be empty".into(),
            ));
        }
        let limits = options.limits.clone();
        let mut archive =
            ZipArchive::new(Cursor::new(Arc::clone(&bytes))).map_err(map_zip_error)?;
        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut encrypted: HashSet<usize> = HashSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;

        for i in 0..archive.len() {
            check_cancel(options.cancel.as_ref())?;
            let (raw_name, kind, is_encrypted, declared_size, compressed, modified_raw) = {
                let file = archive.by_index_raw(i).map_err(map_zip_error)?;
                let raw_name = file.name().to_string();
                let mode = file.unix_mode();
                let type_bits = mode.map(|m| m & 0o170000).unwrap_or(0);
                let kind = if file.is_symlink() || type_bits == 0o120000 {
                    EntryKind::Symlink
                } else if file.is_dir() || type_bits == 0o040000 {
                    EntryKind::Directory
                } else if type_bits == 0 || type_bits == 0o100000 {
                    EntryKind::File
                } else {
                    EntryKind::Special
                };
                let modified_raw = file.last_modified().map(|d| {
                    format!(
                        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} (local time, no timezone)",
                        d.year(),
                        d.month(),
                        d.day(),
                        d.hour(),
                        d.minute(),
                        d.second()
                    )
                });
                (
                    raw_name,
                    kind,
                    file.encrypted(),
                    file.size(),
                    file.compressed_size(),
                    modified_raw,
                )
            };
            if raw_name.contains('\u{FFFD}') {
                return Err(SecurityViolation::InvalidName(format!(
                    "ZIP entry name could not be decoded (index {i})"
                ))
                .into());
            }
            let normalized = normalize_entry_path(&raw_name, limits.max_path_len)?;
            if normalized.is_empty() {
                continue;
            }
            if is_encrypted {
                check_zip_encryption(&mut archive, i, &normalized, options.passphrase.as_deref())?;
                encrypted.insert(i);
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
            let size = if kind == EntryKind::File {
                declared_size
            } else {
                0
            };
            if kind == EntryKind::File {
                if declared_size > limits.max_entry_size {
                    return Err(SecurityViolation::EntryTooLarge {
                        path: normalized.clone(),
                        size: declared_size,
                        limit: limits.max_entry_size,
                    }
                    .into());
                }
                if declared_size >= limits.ratio_check_min_bytes {
                    let ratio = if compressed == 0 {
                        f64::INFINITY
                    } else {
                        declared_size as f64 / compressed as f64
                    };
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
                size,
                compressed_size: if kind == EntryKind::File {
                    Some(compressed)
                } else {
                    None
                },
                modified: None,
                modified_raw,
                is_nested_archive: kind == EntryKind::File && looks_like_archive(&normalized),
            });
            index.insert(normalized, i);
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        if let Some(passphrase) = options.passphrase.as_deref() {
            if !encrypted.is_empty() {
                verify_encrypted_passphrase(
                    &mut archive,
                    &index,
                    &encrypted,
                    &entries,
                    passphrase,
                )?;
            }
        }
        Ok(Self {
            name: name.to_string(),
            bytes,
            entries,
            index,
            limits,
            cancel: options.cancel.clone(),
            depth,
            passphrase: options.passphrase.clone(),
            encrypted,
        })
    }

    fn open_zip(&self) -> DiagResult<ZipArchive<Cursor<Arc<[u8]>>>> {
        ZipArchive::new(Cursor::new(Arc::clone(&self.bytes))).map_err(map_zip_error)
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
        let idx = *self
            .index
            .get(path)
            .ok_or_else(|| DiagError::EntryNotFound(path.to_string()))?;
        Ok((entry, idx))
    }
}

impl ArchiveReader for NestedZipReader {
    fn format(&self) -> ArchiveFormat {
        ArchiveFormat::Zip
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
        let (entry, idx) = self.lookup(path)?;
        let mut archive = self.open_zip()?;
        let file = match (self.encrypted.contains(&idx), self.passphrase.as_deref()) {
            (true, Some(passphrase)) => archive
                .by_index_decrypt(idx, passphrase.as_bytes())
                .map_err(map_zip_error)?,
            _ => archive.by_index(idx).map_err(map_zip_error)?,
        };
        let cap = self.limits.max_entry_size.min(entry.size);
        let mut data = Vec::with_capacity(cap.min(1024 * 1024) as usize);
        let mut limited = file.take(
            entry
                .size
                .saturating_add(1)
                .min(self.limits.max_entry_size + 1),
        );
        limited.read_to_end(&mut data)?;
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
        Ok(data)
    }

    fn read_range(&self, path: &str, offset: u64, length: usize) -> DiagResult<Vec<u8>> {
        check_cancel(self.cancel.as_ref())?;
        let (entry, idx) = self.lookup(path)?;
        let expected = validate_range_request(length, offset, entry.size)?;
        if expected == 0 {
            return Ok(Vec::new());
        }
        let mut archive = self.open_zip()?;
        let mut file = match (self.encrypted.contains(&idx), self.passphrase.as_deref()) {
            (true, Some(passphrase)) => archive
                .by_index_decrypt(idx, passphrase.as_bytes())
                .map_err(map_zip_error)?,
            _ => archive.by_index(idx).map_err(map_zip_error)?,
        };
        let skipped = io::copy(&mut file.by_ref().take(offset), &mut io::sink())?;
        if skipped != offset {
            return Err(SecurityViolation::SizeMismatch {
                path: entry.path.clone(),
                reason: format!("unable to skip {offset} bytes, skipped {skipped}"),
            }
            .into());
        }
        let mut data = vec![0u8; expected];
        file.read_exact(&mut data).map_err(|e| {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                DiagError::Security(SecurityViolation::SizeMismatch {
                    path: entry.path.clone(),
                    reason: "entry ended before its declared size".into(),
                })
            } else {
                map_zip_error(zip::result::ZipError::Io(e))
            }
        })?;
        Ok(data)
    }

    fn source_hash(&self) -> DiagResult<String> {
        Ok(sha256_hex(&self.bytes))
    }

    fn source_name(&self) -> String {
        self.name.clone()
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

struct NestedTarReader {
    name: String,
    bytes: Arc<[u8]>,
    entries: Vec<ArchiveEntry>,
    index: HashMap<String, usize>,
    limits: ArchiveLimits,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
    compression: Compression,
}

impl NestedTarReader {
    fn open(
        bytes: Arc<[u8]>,
        name: &str,
        options: &ArchiveOptions,
        depth: u8,
        compression: Compression,
    ) -> DiagResult<Self> {
        let limits = options.limits.clone();
        let compressed_len = bytes.len() as u64;
        let decoder = tar_reader::open_bytes_decoder(
            Arc::clone(&bytes),
            compression,
            limits.max_total_uncompressed,
        );
        let counter = decoder.counter();
        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;
        let mut tar_ordinal: usize = 0;

        {
            let mut archive = tar::Archive::new(decoder);
            let iter = archive
                .entries()
                .map_err(|e| tar_reader::map_read_error(e, &limits))?;
            for entry_result in iter {
                check_cancel(options.cancel.as_ref())?;
                let entry = entry_result.map_err(|e| tar_reader::map_read_error(e, &limits))?;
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
                let kind = tar_reader::classify_tar_entry(entry_type);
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
            let mut inner = archive.into_inner();
            io::copy(&mut inner, &mut io::sink())
                .map_err(|e| tar_reader::map_read_error(e, &limits))?;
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
                return Err(SecurityViolation::CompressionRatio {
                    path: name.to_string(),
                    ratio,
                    limit: limits.max_compression_ratio,
                }
                .into());
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Self {
            name: name.to_string(),
            bytes,
            entries,
            index,
            limits,
            cancel: options.cancel.clone(),
            depth,
            compression,
        })
    }

    fn decoder(&self) -> DiagResult<tar_reader::CountingReader<Box<dyn Read + Send>>> {
        Ok(tar_reader::open_bytes_decoder(
            Arc::clone(&self.bytes),
            self.compression,
            self.limits.max_total_uncompressed,
        ))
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
}

impl ArchiveReader for NestedTarReader {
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
        let iter = archive
            .entries()
            .map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
        for (current, next) in iter.enumerate() {
            let mut tar_entry = next.map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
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
                    .map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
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
        let iter = archive
            .entries()
            .map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
        for (current, next) in iter.enumerate() {
            let mut tar_entry = next.map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
            if current == ordinal {
                let skipped = io::copy(&mut tar_entry.by_ref().take(offset), &mut io::sink())
                    .map_err(|e| tar_reader::map_read_error(e, &self.limits))?;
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
                        tar_reader::map_read_error(e, &self.limits)
                    }
                })?;
                return Ok(data);
            }
        }
        Err(DiagError::EntryNotFound(path.to_string()))
    }

    fn source_hash(&self) -> DiagResult<String> {
        Ok(sha256_hex(&self.bytes))
    }

    fn source_name(&self) -> String {
        self.name.clone()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn zip_bytes(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in files {
                zip.start_file(*name, opts).unwrap();
                zip.write_all(data).unwrap();
            }
            zip.finish().unwrap();
        }
        cursor.into_inner()
    }

    fn tar_bytes(files: &[(&str, &[u8])], gzip: bool) -> Vec<u8> {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (name, data) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, name, *data).unwrap();
            }
            builder.finish().unwrap();
        }
        if gzip {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&tar_buf).unwrap();
            encoder.finish().unwrap()
        } else {
            tar_buf
        }
    }

    #[test]
    fn opens_nested_zip_tar_and_tar_gz_in_memory() {
        let bytes: Arc<[u8]> =
            Arc::from(zip_bytes(&[("a.txt", b"hello"), ("dir/b.log", b"world")]));
        let reader = open_nested_bytes(bytes, "inner.zip", &ArchiveOptions::default(), 1).unwrap();
        assert_eq!(reader.format(), ArchiveFormat::Zip);
        assert_eq!(reader.nested_depth(), 1);
        assert_eq!(reader.entries().len(), 2);
        assert_eq!(reader.read_entry("dir/b.log").unwrap(), b"world");
        assert_eq!(reader.read_range("a.txt", 1, 3).unwrap(), b"ell");
        assert_eq!(reader.source_name(), "inner.zip");
        assert_eq!(reader.source_hash().unwrap().len(), 64);

        for gzip in [false, true] {
            let bytes: Arc<[u8]> = Arc::from(tar_bytes(
                &[("x/one.txt", b"one"), ("two.txt", b"two")],
                gzip,
            ));
            let reader =
                open_nested_bytes(bytes, "inner.tar", &ArchiveOptions::default(), 1).unwrap();
            assert_eq!(
                reader.format(),
                if gzip {
                    ArchiveFormat::TarGz
                } else {
                    ArchiveFormat::Tar
                }
            );
            assert_eq!(reader.entries().len(), 2);
            assert_eq!(reader.read_entry("x/one.txt").unwrap(), b"one");
            assert_eq!(reader.read_range("two.txt", 0, 2).unwrap(), b"tw");
        }
    }

    #[test]
    fn aes_encrypted_nested_zip_uses_passphrase() {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .with_aes_encryption(zip::AesMode::Aes256, "nested-pw");
            zip.start_file("inner.txt", opts).unwrap();
            zip.write_all(b"nested secret").unwrap();
            zip.finish().unwrap();
        }
        let bytes: Arc<[u8]> = Arc::from(cursor.into_inner());
        let err = open_nested_bytes(
            Arc::clone(&bytes),
            "inner.zip",
            &ArchiveOptions::default(),
            1,
        )
        .err()
        .expect("missing passphrase must fail");
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");
        let wrong = ArchiveOptions::default().with_passphrase("wrong");
        let err = open_nested_bytes(Arc::clone(&bytes), "inner.zip", &wrong, 1)
            .err()
            .expect("wrong passphrase must fail");
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");
        let options = ArchiveOptions::default().with_passphrase("nested-pw");
        let reader = open_nested_bytes(bytes, "inner.zip", &options, 1).unwrap();
        assert_eq!(reader.read_entry("inner.txt").unwrap(), b"nested secret");
        assert_eq!(reader.read_range("inner.txt", 0, 6).unwrap(), b"nested");
    }

    fn sevenz_bytes(files: &[(&str, &[u8])], password: Option<&str>) -> Vec<u8> {
        let mut writer = sevenz_rust2::ArchiveWriter::new(Cursor::new(Vec::new())).unwrap();
        if let Some(password) = password {
            writer.set_content_methods(vec![
                sevenz_rust2::encoder_options::AesEncoderOptions::new(sevenz_rust2::Password::new(
                    password,
                ))
                .into(),
                sevenz_rust2::EncoderMethod::LZMA2.into(),
            ]);
        }
        for (name, data) in files {
            let entry = sevenz_rust2::ArchiveEntry::new_file(name);
            writer
                .push_archive_entry(entry, Some(Cursor::new(data.to_vec())))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    #[test]
    fn nested_7z_is_read_in_memory_and_supports_aes_passphrases() {
        let plain: Arc<[u8]> = Arc::from(sevenz_bytes(&[("inner/readme.txt", b"seven")], None));
        let reader = open_nested_bytes(
            Arc::clone(&plain),
            "inner.7z",
            &ArchiveOptions::default(),
            1,
        )
        .unwrap();
        assert_eq!(reader.format(), ArchiveFormat::SevenZ);
        assert_eq!(reader.read_entry("inner/readme.txt").unwrap(), b"seven");

        let secret: Arc<[u8]> =
            Arc::from(sevenz_bytes(&[("secret.txt", b"nested 7z")], Some("pw")));
        let err = open_nested_bytes(
            Arc::clone(&secret),
            "secret.7z",
            &ArchiveOptions::default(),
            1,
        )
        .err()
        .expect("missing passphrase must fail");
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");
        let options = ArchiveOptions::default().with_passphrase("pw");
        let reader = open_nested_bytes(secret, "secret.7z", &options, 1).unwrap();
        assert_eq!(reader.read_entry("secret.txt").unwrap(), b"nested 7z");
    }

    #[test]
    fn nested_depth_and_limits_are_enforced() {
        let bytes: Arc<[u8]> = Arc::from(zip_bytes(&[("a.txt", b"hello")]));
        let options = ArchiveOptions::default(); // max_nested_depth = 2
        assert!(open_nested_bytes(Arc::clone(&bytes), "x.zip", &options, 2).is_ok());
        let err = open_nested_bytes(Arc::clone(&bytes), "x.zip", &options, 3)
            .err()
            .expect("depth 3 must be rejected");
        assert!(matches!(
            err,
            DiagError::Security(SecurityViolation::NestedDepth { .. })
        ));

        let strict = ArchiveOptions::new(ArchiveLimits::strict()); // max_nested_depth = 1
        assert!(open_nested_bytes(Arc::clone(&bytes), "x.zip", &strict, 1).is_ok());
        assert!(open_nested_bytes(Arc::clone(&bytes), "x.zip", &strict, 2).is_err());

        // Not an archive.
        let not_archive: Arc<[u8]> = Arc::from(b"plain text".as_slice());
        assert!(open_nested_bytes(not_archive, "x.bin", &options, 1).is_err());

        // Path traversal inside a nested ZIP is rejected.
        let evil: Arc<[u8]> = Arc::from(zip_bytes(&[("../escape.txt", b"x")]));
        let err = open_nested_bytes(evil, "evil.zip", &options, 1)
            .err()
            .expect("path traversal must be rejected");
        assert!(matches!(err, DiagError::Security(_)));
    }

    #[test]
    fn open_nested_entry_reads_from_parent_reader() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("outer.zip");
        let inner = zip_bytes(&[("inside.txt", b"nested content")]);
        std::fs::write(
            &path,
            zip_bytes(&[("logs/inner.zip", &inner), ("plain.txt", b"x")]),
        )
        .unwrap();
        let parent = crate::open(&path).unwrap();
        let nested = open_nested_entry(
            parent.as_ref(),
            "logs/inner.zip",
            &ArchiveOptions::default(),
        )
        .unwrap();
        assert_eq!(nested.nested_depth(), 1);
        assert_eq!(nested.read_entry("inside.txt").unwrap(), b"nested content");

        // Depth limit: a parent already at max depth cannot be nested further.
        let options = ArchiveOptions::new(ArchiveLimits::strict());
        let current: Box<dyn ArchiveReader> =
            open_nested_entry(parent.as_ref(), "logs/inner.zip", &options).unwrap();
        assert_eq!(current.nested_depth(), 1);
        // Re-opening at depth 2 with strict limits (limit is 1) is rejected.
        let bytes: Arc<[u8]> = Arc::from(inner.clone());
        assert!(open_nested_bytes(bytes, "inner.zip", &options, 2).is_err());

        // Non-regular or missing entries are rejected.
        assert!(
            open_nested_entry(parent.as_ref(), "missing.zip", &ArchiveOptions::default()).is_err()
        );
        assert!(
            open_nested_entry(parent.as_ref(), "plain.txt", &ArchiveOptions::default()).is_err()
        );
    }
}
