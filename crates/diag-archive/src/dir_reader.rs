use crate::path::{looks_like_archive, normalize_entry_path};
use crate::{
    check_cancel, validate_range_request, ArchiveEntry, ArchiveFormat, ArchiveOptions,
    ArchiveReader, EntryKind,
};
use chrono::{DateTime, Utc};
use diag_core::{DiagError, DiagResult, SecurityViolation};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub(crate) struct DirReader {
    canonical_root: PathBuf,
    display_name: String,
    entries: Vec<ArchiveEntry>,
    cancel: Option<Arc<AtomicBool>>,
    depth: u8,
}

impl DirReader {
    pub(crate) fn open(path: &Path, options: &ArchiveOptions, depth: u8) -> DiagResult<Self> {
        let canonical_root = fs::canonicalize(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                DiagError::NotFound(format!("bundle not found: {}", path.display()))
            } else {
                DiagError::Io(format!("{}: {e}", path.display()))
            }
        })?;
        let meta = fs::symlink_metadata(&canonical_root)?;
        if !meta.is_dir() {
            return Err(DiagError::UnsupportedFormat(format!(
                "{} is not a directory",
                path.display()
            )));
        }
        let limits = options.limits.clone();
        let mut entries: Vec<ArchiveEntry> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut total: u64 = 0;

        // Iterative walk: never follows symlinks and cannot overflow the stack on
        // deeply nested directory trees.
        let mut stack: Vec<PathBuf> = vec![canonical_root.clone()];
        while let Some(dir) = stack.pop() {
            check_cancel(options.cancel.as_ref())?;
            let mut children: Vec<PathBuf> = fs::read_dir(&dir)?
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .map(|e| e.path())
                .collect();
            children.sort();
            for child in children {
                check_cancel(options.cancel.as_ref())?;
                let rel_path = child.strip_prefix(&canonical_root).map_err(|_| {
                    DiagError::Security(SecurityViolation::PathTraversal(
                        child.display().to_string(),
                    ))
                })?;
                let rel_str = rel_path.to_str().ok_or_else(|| {
                    DiagError::Security(SecurityViolation::InvalidName(format!(
                        "directory entry is not valid UTF-8: {}",
                        child.display()
                    )))
                })?;
                let normalized =
                    normalize_entry_path(&rel_str.replace('\\', "/"), limits.max_path_len)?;
                if normalized.is_empty() {
                    continue;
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
                let meta = fs::symlink_metadata(&child)?;
                let ft = meta.file_type();
                let (kind, size) = if ft.is_symlink() {
                    (EntryKind::Symlink, 0)
                } else if ft.is_dir() {
                    stack.push(child.clone());
                    (EntryKind::Directory, 0)
                } else if ft.is_file() {
                    (EntryKind::File, meta.len())
                } else {
                    (EntryKind::Special, 0)
                };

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

                let modified: Option<DateTime<Utc>> = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .and_then(|d| DateTime::from_timestamp(d.as_secs() as i64, d.subsec_nanos()));

                entries.push(ArchiveEntry {
                    path: normalized.clone(),
                    kind,
                    size,
                    compressed_size: None,
                    modified,
                    modified_raw: None,
                    is_nested_archive: kind == EntryKind::File && looks_like_archive(&normalized),
                });
            }
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));

        let display_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());

        Ok(Self {
            canonical_root,
            display_name,
            entries,
            cancel: options.cancel.clone(),
            depth,
        })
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

    fn open_verified(&self, entry: &ArchiveEntry) -> DiagResult<File> {
        // Defense in depth: the lookup path was indexed from this root, but verify
        // again that joining cannot escape and that the target is still a regular
        // file (not a symlink swapped in after indexing).
        let full = self.canonical_root.join(&entry.path);
        if !full.starts_with(&self.canonical_root) {
            return Err(SecurityViolation::PathTraversal(entry.path.clone()).into());
        }
        let meta = fs::symlink_metadata(&full)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SecurityViolation::NotRegularFile(entry.path.clone()).into());
        }
        if meta.len() != entry.size {
            return Err(SecurityViolation::SizeMismatch {
                path: entry.path.clone(),
                reason: format!(
                    "file changed after indexing: expected {} bytes, now {} bytes",
                    entry.size,
                    meta.len()
                ),
            }
            .into());
        }
        Ok(File::open(&full)?)
    }
}

impl ArchiveReader for DirReader {
    fn format(&self) -> ArchiveFormat {
        ArchiveFormat::Directory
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
        let entry = self.lookup(path)?;
        let file = self.open_verified(entry)?;
        let mut data = Vec::with_capacity(entry.size.min(1024 * 1024) as usize);
        file.take(entry.size.saturating_add(1))
            .read_to_end(&mut data)?;
        if data.len() as u64 != entry.size {
            return Err(SecurityViolation::SizeMismatch {
                path: entry.path.clone(),
                reason: format!("expected {} bytes, read {} bytes", entry.size, data.len()),
            }
            .into());
        }
        Ok(data)
    }

    fn read_range(&self, path: &str, offset: u64, length: usize) -> DiagResult<Vec<u8>> {
        check_cancel(self.cancel.as_ref())?;
        let entry = self.lookup(path)?;
        let expected = validate_range_request(length, offset, entry.size)?;
        if expected == 0 {
            return Ok(Vec::new());
        }
        let mut file = self.open_verified(entry)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut data = vec![0u8; expected];
        file.read_exact(&mut data).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DiagError::Security(SecurityViolation::SizeMismatch {
                    path: entry.path.clone(),
                    reason: "file ended before its indexed size".into(),
                })
            } else {
                e.into()
            }
        })?;
        Ok(data)
    }

    fn source_hash(&self) -> DiagResult<String> {
        let mut hasher = Sha256::new();
        for entry in &self.entries {
            check_cancel(self.cancel.as_ref())?;
            match entry.kind {
                EntryKind::Directory => {
                    hasher.update(b"D\0");
                    hasher.update(entry.path.as_bytes());
                    hasher.update(b"\0");
                }
                EntryKind::File => {
                    hasher.update(b"F\0");
                    hasher.update(entry.path.as_bytes());
                    hasher.update(b"\0");
                    hasher.update(entry.size.to_le_bytes());
                    let mut file = self.open_verified(entry)?;
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        let n = file.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                }
                EntryKind::Symlink => {
                    hasher.update(b"L\0");
                    hasher.update(entry.path.as_bytes());
                    hasher.update(b"\0");
                }
                EntryKind::Special => {
                    hasher.update(b"S\0");
                    hasher.update(entry.path.as_bytes());
                    hasher.update(b"\0");
                }
            }
        }
        Ok(hex::encode(hasher.finalize()))
    }

    fn source_name(&self) -> String {
        self.display_name.clone()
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
