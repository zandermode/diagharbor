//! Archive entry path validation.
//!
//! DiagHarbor never extracts bundles to disk for browsing, but normalized paths
//! are still treated as hostile input: they are used as lookup keys, shown in
//! reports, and may later be materialized by another tool.

use diag_core::{DiagError, DiagResult, SecurityViolation};

/// Validate and normalize an archive entry name into a relative, `/`-separated path.
///
/// Rejects absolute paths, drive-qualified paths, UNC paths, parent traversal,
/// NUL/control characters, and overly long names. `.` segments and duplicate
/// separators are removed.
///
/// Characters and segments that are not portable to Windows filesystems are
/// percent-encoded instead of rejected, because real Linux support bundles
/// legitimately contain them (for example sysfs PCI addresses such as
/// `pci0000:00` or cgroup names such as `dbus-:1.3`). This keeps the normalized
/// path a safe opaque key that can never form an alternate data stream or hit a
/// reserved device name if a downstream tool materializes it:
///
/// - `< > : " | ? *` become `%3C %3E %3A %22 %7C %3F %2A`;
/// - trailing `.` and space become `%2E` and `%20`;
/// - Windows reserved device names (`CON`, `NUL`, `COM1`, ...) get their first
///   character encoded (`CON` → `%43ON`).
///
/// The encoding is idempotent. A literal name that already looks like an escape
/// (for example `a%3Ab` next to `a:b`) collides with the encoded form and is
/// rejected as a duplicate path rather than silently merged.
///
/// Returns an empty string for the archive root (for example `.` or `./`).
pub fn normalize_entry_path(raw: &str, max_len: usize) -> DiagResult<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.len() > max_len {
        return Err(SecurityViolation::InvalidName(format!(
            "name is {} bytes, limit is {max_len}",
            raw.len()
        ))
        .into());
    }
    if raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(SecurityViolation::InvalidName(
            "entry name contains NUL or control characters".into(),
        )
        .into());
    }

    // Treat both separators as path separators regardless of host OS. A backslash
    // is a valid filename character on Unix but a separator on Windows; rejecting
    // traversal across both is the only portable choice.
    let unified = raw.replace('\\', "/");

    if unified.starts_with('/') {
        return Err(SecurityViolation::AbsolutePath(display_escaped(raw)).into());
    }
    // UNC-style `//server/share` is already caught above; drive paths (`C:...`,
    // `C:/...`) are absolute on Windows and ambiguous elsewhere.
    let bytes = unified.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(SecurityViolation::AbsolutePath(display_escaped(raw)).into());
    }

    let mut segments: Vec<String> = Vec::new();
    for segment in unified.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                return Err(SecurityViolation::PathTraversal(display_escaped(raw)).into());
            }
            s => segments.push(encode_portable_segment(s)),
        }
    }

    let normalized = segments.join("/");
    if normalized.len() > max_len {
        return Err(SecurityViolation::InvalidName(format!(
            "normalized name is {} bytes, limit is {max_len}",
            normalized.len()
        ))
        .into());
    }
    Ok(normalized)
}

/// Characters Windows does not allow in file names (besides separators).
const NON_PORTABLE_CHARS: [char; 7] = ['<', '>', ':', '"', '|', '?', '*'];

/// Percent-encode the parts of a single path segment that are not portable to
/// Windows filesystems. See [`normalize_entry_path`] for the exact rules.
fn encode_portable_segment(segment: &str) -> String {
    let reserved = is_windows_reserved(segment);
    let trailing_start = segment.trim_end_matches(['.', ' ']).len();
    let needs_encoding = reserved
        || trailing_start < segment.len()
        || segment.chars().any(|c| NON_PORTABLE_CHARS.contains(&c));
    if !needs_encoding {
        return segment.to_string();
    }
    let mut out = String::with_capacity(segment.len() + 8);
    for (idx, ch) in segment.char_indices() {
        let encode = NON_PORTABLE_CHARS.contains(&ch)
            || (reserved && idx == 0)
            || (idx >= trailing_start && (ch == '.' || ch == ' '));
        if encode {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                out.push('%');
                out.push_str(&format!("{byte:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_windows_reserved(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn display_escaped(raw: &str) -> String {
    raw.chars()
        .flat_map(char::escape_default)
        .collect::<String>()
}

/// True when an entry name looks like a nested archive we should flag but never
/// auto-execute or auto-expand without an explicit, depth-limited call.
pub fn looks_like_archive(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [".zip", ".7z", ".tar", ".tar.gz", ".tgz", ".tar.xz", ".txz"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Validate a lookup path supplied by a caller. Callers may only read entries that
/// already passed indexing; this re-check keeps the API fail-closed.
pub fn validate_lookup(raw: &str, max_len: usize) -> DiagResult<()> {
    let normalized = normalize_entry_path(raw, max_len)?;
    if normalized.is_empty() {
        return Err(DiagError::EntryNotFound(raw.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(raw: &str) -> SecurityViolation {
        match normalize_entry_path(raw, 4096).unwrap_err() {
            DiagError::Security(v) => v,
            other => panic!("expected security error, got {other}"),
        }
    }

    #[test]
    fn normalizes_safe_paths() {
        assert_eq!(
            normalize_entry_path("a/b/c.txt", 4096).unwrap(),
            "a/b/c.txt"
        );
        assert_eq!(normalize_entry_path("./a//b/./c", 4096).unwrap(), "a/b/c");
        assert_eq!(normalize_entry_path("a\\b\\c", 4096).unwrap(), "a/b/c");
        assert_eq!(normalize_entry_path(".", 4096).unwrap(), "");
        assert_eq!(normalize_entry_path("./", 4096).unwrap(), "");
    }

    #[test]
    fn rejects_traversal_in_all_forms() {
        for raw in [
            "../etc/passwd",
            "a/../../b",
            "a/..",
            "..\\windows\\system32",
            "a\\..\\b",
            "..",
        ] {
            assert!(
                matches!(err(raw), SecurityViolation::PathTraversal(_)),
                "expected traversal for {raw:?}, got {:?}",
                err(raw)
            );
        }
    }

    #[test]
    fn rejects_absolute_and_drive_paths() {
        for raw in [
            "/etc/passwd",
            "\\windows\\win.ini",
            "C:/Windows/win.ini",
            "c:\\x",
            "//server/share/x",
        ] {
            assert!(
                matches!(err(raw), SecurityViolation::AbsolutePath(_)),
                "expected absolute for {raw:?}, got {:?}",
                err(raw)
            );
        }
    }

    #[test]
    fn rejects_control_chars_and_nul() {
        assert!(matches!(err("a\0b"), SecurityViolation::InvalidName(_)));
        assert!(matches!(err("a\nb"), SecurityViolation::InvalidName(_)));
    }

    #[test]
    fn encodes_non_portable_names_into_safe_portable_keys() {
        // Alternate-data-stream and reserved-device shapes never survive as-is.
        assert_eq!(
            normalize_entry_path("dir/file:stream", 4096).unwrap(),
            "dir/file%3Astream"
        );
        assert_eq!(
            normalize_entry_path("dir/CON.txt", 4096).unwrap(),
            "dir/%43ON.txt"
        );
        assert_eq!(normalize_entry_path("NUL", 4096).unwrap(), "%4EUL");
        // Real Linux support-bundle paths (sysfs PCI addresses, cgroup names).
        assert_eq!(
            normalize_entry_path("sys/devices/pci0000:00/0000:00:1f.2/resource", 4096).unwrap(),
            "sys/devices/pci0000%3A00/0000%3A00%3A1f.2/resource"
        );
        assert_eq!(
            normalize_entry_path("sys/fs/cgroup/dbus-:1.3-org.slice", 4096).unwrap(),
            "sys/fs/cgroup/dbus-%3A1.3-org.slice"
        );
        // Other Windows-invalid characters and trailing dots/spaces.
        assert_eq!(
            normalize_entry_path("a/b?c*d<e>f\"g|h", 4096).unwrap(),
            "a/b%3Fc%2Ad%3Ce%3Ef%22g%7Ch"
        );
        assert_eq!(
            normalize_entry_path("dir./file ", 4096).unwrap(),
            "dir%2E/file%20"
        );
        // The encoding is idempotent and never contains a colon or backslash.
        for raw in [
            "dir/file:stream",
            "dir/CON.txt",
            "a/b?c*d<e>f\"g|h",
            "dir./file ",
        ] {
            let once = normalize_entry_path(raw, 4096).unwrap();
            assert!(!once.contains(':'), "{once:?}");
            assert!(!once.contains('\\'), "{once:?}");
            assert_eq!(normalize_entry_path(&once, 4096).unwrap(), once);
        }
    }

    #[test]
    fn rejects_overlong_names() {
        let long = "a".repeat(50);
        let violation = match normalize_entry_path(&long, 16).unwrap_err() {
            DiagError::Security(v) => v,
            other => panic!("expected security error, got {other}"),
        };
        assert!(matches!(violation, SecurityViolation::InvalidName(_)));
        // The default limit still accepts a normal 50-byte name.
        assert_eq!(normalize_entry_path(&long, 4096).unwrap().len(), 50);
    }

    #[test]
    fn flags_nested_archives() {
        assert!(looks_like_archive("logs/inner.ZIP"));
        assert!(looks_like_archive("logs/inner.7z"));
        assert!(looks_like_archive("a/b.tar.gz"));
        assert!(!looks_like_archive("a/b.log"));
    }
}
