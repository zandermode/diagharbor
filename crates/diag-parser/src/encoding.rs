//! Bounded text decoding with explicit encoding-error reporting.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedText {
    pub text: String,
    pub encoding: String,
    /// True when invalid byte sequences were replaced with U+FFFD.
    pub had_errors: bool,
}

/// Decode bytes as UTF-8 (with optional BOM) or UTF-16 (BOM-marked), falling back
/// to lossy UTF-8. The returned flags let callers warn instead of silently
/// corrupting evidence.
pub fn decode_text(bytes: &[u8]) -> DecodedText {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return match std::str::from_utf8(&bytes[3..]) {
            Ok(s) => DecodedText {
                text: s.to_string(),
                encoding: "utf-8-bom".into(),
                had_errors: false,
            },
            Err(_) => DecodedText {
                text: String::from_utf8_lossy(&bytes[3..]).into_owned(),
                encoding: "utf-8-bom (lossy)".into(),
                had_errors: true,
            },
        };
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], false);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => DecodedText {
            text: s.to_string(),
            encoding: "utf-8".into(),
            had_errors: false,
        },
        Err(_) => DecodedText {
            text: String::from_utf8_lossy(bytes).into_owned(),
            encoding: "utf-8 (lossy)".into(),
            had_errors: true,
        },
    }
}

fn decode_utf16(bytes: &[u8], little_endian: bool) -> DecodedText {
    let (chunks, remainder) = bytes.as_chunks::<2>();
    let mut units = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        units.push(if little_endian {
            u16::from_le_bytes(*chunk)
        } else {
            u16::from_be_bytes(*chunk)
        });
    }
    let mut had_errors = !remainder.is_empty();
    let mut out = String::with_capacity(units.len());
    for item in char::decode_utf16(units) {
        match item {
            Ok(c) => out.push(c),
            Err(_) => {
                had_errors = true;
                out.push('\u{FFFD}');
            }
        }
    }
    DecodedText {
        text: out,
        encoding: if little_endian {
            "utf-16le"
        } else {
            "utf-16be"
        }
        .into(),
        had_errors,
    }
}

/// Heuristic binary sniff: NUL bytes outside BOM-marked UTF-16, or a high ratio
/// of non-text control bytes.
pub fn is_probably_binary(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.contains(&0) {
        return true;
    }
    let control = sample
        .iter()
        .filter(|b| {
            let b = **b;
            b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0c | 0x1b)
        })
        .count();
    !sample.is_empty() && control * 10 > sample.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_utf8_and_strips_bom() {
        let d = decode_text(b"\xEF\xBB\xBFhello");
        assert_eq!(d.text, "hello");
        assert_eq!(d.encoding, "utf-8-bom");
        assert!(!d.had_errors);
    }

    #[test]
    fn flags_invalid_utf8_instead_of_failing() {
        let d = decode_text(b"ok\xFFbad");
        assert!(d.had_errors);
        assert!(d.text.contains('\u{FFFD}'));
        assert!(d.encoding.contains("lossy"));
    }

    #[test]
    fn decodes_utf16le_with_bom() {
        let mut bytes = vec![0xFF, 0xFE];
        for u in "hi\u{4e16}".encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let d = decode_text(&bytes);
        assert_eq!(d.text, "hi\u{4e16}");
        assert_eq!(d.encoding, "utf-16le");
        assert!(!d.had_errors);
    }

    #[test]
    fn detects_binary() {
        assert!(is_probably_binary(b"abc\0def"));
        assert!(!is_probably_binary(b"plain text\nline two"));
        assert!(!is_probably_binary(b"\xFF\xFEh\0i\0"));
    }
}
