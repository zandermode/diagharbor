use crate::path::{looks_like_archive, normalize_entry_path};
use crate::{
    check_cancel, stream_file_sha256, validate_range_request, ArchiveEntry, ArchiveFormat,
    ArchiveLimits, ArchiveOptions, ArchiveReader, EntryKind,
};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use zip::result::ZipError;
use zip::ZipArchive;

pub(crate) struct ZipReader {
    path: PathBuf,
    entries: Vec<ArchiveEntry>,
    /// normalized path -> index in the ZIP central directory
    index: HashMap<String, usize>,
    limits: ArchiveLimits,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
    /// Optional passphrase for AES-encrypted entries (memory only).
    passphrase: Option<String>,
    /// Central-directory indices of AES-encrypted entries.
    encrypted: HashSet<usize>,
}

impl ZipReader {
    pub(crate) fn open(path: &Path, options: &ArchiveOptions, depth: u8) -> DiagResult<Self> {
        if options.passphrase.as_deref() == Some("") {
            return Err(DiagError::Parse(
                "archive passphrase must not be empty".into(),
            ));
        }
        let file = File::open(path)?;
        let mut archive = ZipArchive::new(file).map_err(map_zip_error)?;
        let limits = options.limits.clone();
        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut encrypted: HashSet<usize> = HashSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;

        for i in 0..archive.len() {
            check_cancel(options.cancel.as_ref())?;
            // Inspect metadata without decrypting or decompressing.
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
                // Root directory entry such as "./" carries no readable content.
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
            path: path.to_path_buf(),
            entries,
            index,
            limits,
            cancel: options.cancel.clone(),
            depth,
            passphrase: options.passphrase.clone(),
            encrypted,
        })
    }

    fn open_zip(&self) -> DiagResult<ZipArchive<File>> {
        let file = File::open(&self.path)?;
        ZipArchive::new(file).map_err(map_zip_error)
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

impl ArchiveReader for ZipReader {
    fn format(&self) -> ArchiveFormat {
        ArchiveFormat::Zip
    }

    fn entries(&self) -> &[ArchiveEntry] {
        &self.entries
    }

    fn entry(&self, path: &str) -> Option<&ArchiveEntry> {
        // Entries are sorted by path; lookup is O(log n) and never touches disk.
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
        // Read one byte past the declared size so a lying header is detected.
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
        // ZipFile is not Seek; skip to the offset with bounded copies.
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
                map_zip_error(ZipError::Io(e))
            }
        })?;
        Ok(data)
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
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .unwrap_or(false)
    }
}

/// Classify an encrypted ZIP entry. Only WinZip AES (AE-1/AE-2) is accepted,
/// and only when a passphrase was supplied. Legacy ZipCrypto is rejected
/// because the `zip` crate documents its ZipCrypto implementation as
/// unreviewed and insecure.
pub(crate) fn check_zip_encryption<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    path: &str,
    passphrase: Option<&str>,
) -> DiagResult<()> {
    let aes = archive
        .get_aes_verification_key_and_salt(index)
        .map_err(map_zip_error)?;
    if aes.is_none() {
        return Err(DiagError::UnsupportedFormat(format!(
            "ZipCrypto-encrypted ZIP entries are rejected ({path}): legacy ZipCrypto is not supported; re-create the archive with AES-256 encryption"
        )));
    }
    if passphrase.is_none() {
        return Err(DiagError::Parse(format!(
            "ZIP archive contains AES-encrypted entries; a passphrase is required ({path})"
        )));
    }
    Ok(())
}

/// Fully authenticate an AES-encrypted entry with `passphrase` at open time.
/// The smallest encrypted regular file is decrypted and read to EOF so the
/// AES HMAC is verified; a wrong passphrase therefore fails the open instead
/// of surfacing later as a silently skipped entry. If the archive has no
/// encrypted regular file, the password verifier of any encrypted entry is
/// checked instead.
pub(crate) fn verify_encrypted_passphrase<R: Read + std::io::Seek>(
    archive: &mut ZipArchive<R>,
    index: &HashMap<String, usize>,
    encrypted: &HashSet<usize>,
    entries: &[ArchiveEntry],
    passphrase: &str,
) -> DiagResult<()> {
    let candidate = entries
        .iter()
        .filter(|e| e.kind == EntryKind::File)
        .filter_map(|e| {
            index
                .get(&e.path)
                .copied()
                .filter(|i| encrypted.contains(i))
                .map(|i| (e.size, i))
        })
        .min_by_key(|(size, i)| (*size, *i));
    let Some((expected_size, idx)) = candidate else {
        if let Some(idx) = encrypted.iter().min().copied() {
            archive
                .by_index_decrypt(idx, passphrase.as_bytes())
                .map_err(map_zip_error)?;
        }
        return Ok(());
    };
    let mut file = archive
        .by_index_decrypt(idx, passphrase.as_bytes())
        .map_err(map_zip_error)?;
    let mut sink = io::sink();
    let copied = io::copy(
        &mut file.by_ref().take(expected_size.saturating_add(1)),
        &mut sink,
    )
    .map_err(|e| map_zip_error(ZipError::Io(e)))?;
    if copied != expected_size {
        return Err(DiagError::Parse(format!(
            "encrypted ZIP entry size mismatch: header declared {expected_size} bytes, decrypted {copied} bytes"
        )));
    }
    Ok(())
}

pub(crate) fn map_zip_error(err: ZipError) -> DiagError {
    match err {
        ZipError::Io(e) if e.kind() == io::ErrorKind::InvalidData => DiagError::Parse(format!(
            "ZIP decryption or integrity check failed (wrong passphrase or corrupted encrypted entry): {e}"
        )),
        ZipError::Io(e) => DiagError::Io(e.to_string()),
        ZipError::InvalidArchive(msg) => DiagError::InvalidArchive(msg.to_string()),
        ZipError::UnsupportedArchive(msg) => DiagError::UnsupportedFormat(msg.to_string()),
        ZipError::FileNotFound => DiagError::EntryNotFound("ZIP member not found".into()),
        ZipError::InvalidPassword => DiagError::Parse(
            "ZIP decryption failed: wrong passphrase or corrupted encrypted entry".into(),
        ),
        other => DiagError::InvalidArchive(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_with_options;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{AesMode, CompressionMethod, ZipWriter};

    fn write_zip(path: &Path, files: &[(&str, &[u8])], aes: Option<(AesMode, &str)>) {
        let file = File::create(path).unwrap();
        let mut writer = ZipWriter::new(file);
        let mut opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        if let Some((mode, password)) = aes {
            opts = opts.with_aes_encryption(mode, password);
        }
        for (name, data) in files {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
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
    fn aes_encrypted_zip_requires_the_correct_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.zip");
        write_zip(
            &path,
            &[
                ("secret.txt", b"top secret payload"),
                ("plain.txt", b"hello"),
            ],
            Some((AesMode::Aes256, "open sesame")),
        );

        // No passphrase: indexing reports that a passphrase is required.
        let err = open_err(&path, &ArchiveOptions::default());
        assert!(
            matches!(err, DiagError::Parse(_)),
            "unexpected error: {err}"
        );
        assert!(err.to_string().contains("passphrase"), "error: {err}");

        // Wrong passphrase: opening fails closed (the AES HMAC is checked).
        let wrong = ArchiveOptions::default().with_passphrase("wrong passphrase");
        let err = open_err(&path, &wrong);
        assert!(
            matches!(err, DiagError::Parse(_)),
            "unexpected error: {err}"
        );
        assert!(
            err.to_string().contains("decrypt") || err.to_string().contains("passphrase"),
            "error: {err}"
        );

        // Correct passphrase decrypts full reads and range reads.
        let good = ArchiveOptions::default().with_passphrase("open sesame");
        let reader = open_with_options(&path, &good).unwrap();
        assert_eq!(
            reader.read_entry("secret.txt").unwrap(),
            b"top secret payload"
        );
        assert_eq!(reader.read_range("secret.txt", 4, 6).unwrap(), b"secret");
        assert_eq!(reader.read_entry("plain.txt").unwrap(), b"hello");
        assert_eq!(reader.source_hash().unwrap().len(), 64);
    }

    #[test]
    fn aes128_encrypted_zip_is_supported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret128.zip");
        write_zip(
            &path,
            &[("a.txt", b"aes128 content")],
            Some((AesMode::Aes128, "pw")),
        );
        let good = ArchiveOptions::default().with_passphrase("pw");
        let reader = open_with_options(&path, &good).unwrap();
        assert_eq!(reader.read_entry("a.txt").unwrap(), b"aes128 content");
    }

    #[test]
    fn zipcrypto_encrypted_zip_is_rejected_even_with_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.zip");
        write_zip(&plain, &[("a.txt", b"data")], None);
        // Mark the entry as encrypted by setting general-purpose bit 0 in both
        // the local file header and the central directory header.
        let mut bytes = std::fs::read(&plain).unwrap();
        let local = bytes
            .windows(4)
            .position(|w| w == b"PK\x03\x04")
            .expect("local header");
        bytes[local + 6] |= 1;
        let central = bytes
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("central header");
        bytes[central + 8] |= 1;
        let path = dir.path().join("zipcrypto.zip");
        std::fs::write(&path, bytes).unwrap();

        let err = open_err(&path, &ArchiveOptions::default());
        assert!(
            matches!(err, DiagError::UnsupportedFormat(_)),
            "unexpected: {err}"
        );
        assert!(err.to_string().contains("ZipCrypto"), "error: {err}");
        let with_pw = ArchiveOptions::default().with_passphrase("pw");
        let err = open_err(&path, &with_pw);
        assert!(
            matches!(err, DiagError::UnsupportedFormat(_)),
            "unexpected: {err}"
        );
    }

    #[test]
    fn empty_passphrase_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("plain.zip");
        write_zip(&path, &[("a.txt", b"data")], None);
        let err = open_err(&path, &ArchiveOptions::default().with_passphrase(""));
        assert!(matches!(err, DiagError::Parse(_)), "unexpected: {err}");
    }
}
