//! Streaming content search and path search.
//!
//! Files are scanned in bounded chunks; only a small carry buffer and the current
//! result set are kept in memory, so searching a large log never loads it whole.

use diag_archive::{ArchiveEntry, ArchiveReader, EntryKind, MAX_RANGE_LENGTH};
use diag_core::{DiagError, DiagResult};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

pub const MAX_HITS_LIMIT: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchOptions {
    pub case_sensitive: bool,
    pub regex: bool,
    pub max_hits: usize,
    pub context_lines: usize,
    /// Case-insensitive substring filter applied to the full archive path.
    pub path_filter: Option<String>,
    /// Lowercase extensions including the dot, e.g. `[".log", ".json"]`.
    pub extensions: Vec<String>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            regex: false,
            max_hits: 500,
            context_lines: 0,
            path_filter: None,
            extensions: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub path: String,
    /// 1-based line number.
    pub line: u64,
    /// 1-based column in characters.
    pub column: u64,
    /// Byte offset of the match from the start of the uncompressed entry.
    pub byte_offset: u64,
    pub line_text: String,
    /// Byte offsets of the match within `line_text`.
    pub match_start: usize,
    pub match_end: usize,
    pub context_before: Vec<String>,
    pub context_after: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResult {
    pub query: String,
    pub hits: Vec<SearchHit>,
    /// True when more matches existed than `max_hits`.
    pub truncated: bool,
    pub files_scanned: usize,
    pub files_skipped_binary: usize,
    pub files_skipped_filter: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMatch {
    pub path: String,
    pub kind: EntryKind,
    pub size: u64,
}

fn compile_matcher(query: &str, regex_mode: bool, case_sensitive: bool) -> DiagResult<Regex> {
    if query.is_empty() {
        return Err(DiagError::Parse("search query must not be empty".into()));
    }
    if query.len() > 4096 {
        return Err(DiagError::Parse(
            "search query is too long (max 4096 bytes)".into(),
        ));
    }
    let pattern = if regex_mode {
        query.to_string()
    } else {
        regex::escape(query)
    };
    RegexBuilder::new(&pattern)
        .case_insensitive(!case_sensitive)
        .multi_line(false)
        .size_limit(4 * 1024 * 1024)
        .dfa_size_limit(4 * 1024 * 1024)
        .build()
        .map_err(|e| DiagError::Parse(format!("invalid search pattern: {e}")))
}

fn path_allowed(path: &str, options: &SearchOptions) -> bool {
    if let Some(filter) = &options.path_filter {
        if !filter.is_empty()
            && !path
                .to_ascii_lowercase()
                .contains(&filter.to_ascii_lowercase())
        {
            return false;
        }
    }
    if !options.extensions.is_empty() {
        let lower = path.to_ascii_lowercase();
        if !options.extensions.iter().any(|ext| {
            let ext = ext.to_ascii_lowercase();
            lower.ends_with(&ext)
        }) {
            return false;
        }
    }
    true
}

fn is_utf16_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF])
}

/// Search all eligible files in an archive. Never follows symlinks and never
/// scans binary content beyond the first chunk.
pub fn search_reader(
    source: &dyn ArchiveReader,
    query: &str,
    options: &SearchOptions,
) -> DiagResult<SearchResult> {
    let matcher = compile_matcher(query, options.regex, options.case_sensitive)?;
    let max_hits = options.max_hits.clamp(1, MAX_HITS_LIMIT);
    let context = options.context_lines.min(50);
    let mut result = SearchResult {
        query: query.to_string(),
        hits: Vec::new(),
        truncated: false,
        files_scanned: 0,
        files_skipped_binary: 0,
        files_skipped_filter: 0,
    };
    let mut after_budget = 0usize;

    for entry in source.entries() {
        if entry.kind != EntryKind::File {
            continue;
        }
        if !path_allowed(&entry.path, options) {
            result.files_skipped_filter += 1;
            continue;
        }
        if source.is_cancelled() {
            return Err(DiagError::Cancelled);
        }
        if scan_entry(
            source,
            entry,
            &matcher,
            options,
            context,
            max_hits,
            &mut result,
            &mut after_budget,
        )? {
            result.truncated = true;
            break;
        }
    }
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn scan_entry(
    source: &dyn ArchiveReader,
    entry: &ArchiveEntry,
    matcher: &Regex,
    options: &SearchOptions,
    context: usize,
    max_hits: usize,
    result: &mut SearchResult,
    after_budget: &mut usize,
) -> DiagResult<bool> {
    if entry.size == 0 {
        result.files_scanned += 1;
        return Ok(false);
    }
    // Peek at the first chunk for binary sniffing before committing to a scan.
    let first_len = entry.size.min(64 * 1024) as usize;
    let first = source.read_range(&entry.path, 0, first_len)?;
    if diag_parser_binary(&first) {
        result.files_skipped_binary += 1;
        return Ok(false);
    }
    let utf16 = is_utf16_bom(&first);
    result.files_scanned += 1;
    if utf16 {
        // Rare and small in practice: decode whole entry through bounded read.
        let bytes = source.read_entry(&entry.path)?;
        let decoded = diag_parser_decode(&bytes);
        let mut local = SearchResult {
            query: result.query.clone(),
            hits: Vec::new(),
            truncated: false,
            files_scanned: 0,
            files_skipped_binary: 0,
            files_skipped_filter: 0,
        };
        scan_text(
            &decoded,
            &entry.path,
            matcher,
            context,
            max_hits.saturating_sub(result.hits.len()),
            &mut local,
            after_budget,
        );
        result.hits.extend(local.hits);
        return Ok(local.truncated);
    }

    let mut pending: Vec<u8> = Vec::new();
    let mut line_no: u64 = 0;
    let mut line_offset: u64 = 0;
    let mut offset: u64 = 0;
    let mut before: VecDeque<String> = VecDeque::with_capacity(context);
    // Tracks the tail of the most recent hit's context_after that is still filling.
    let mut active_after: Vec<usize> = Vec::new();
    let mut active_remaining: usize = 0;

    while offset < entry.size {
        let want = (entry.size - offset).min(MAX_RANGE_LENGTH as u64) as usize;
        let chunk = source.read_range(&entry.path, offset, want)?;
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len() as u64;
        pending.extend_from_slice(&chunk);

        let mut start = 0usize;
        while let Some(rel) = pending[start..].iter().position(|b| *b == b'\n') {
            let end = start + rel;
            let mut line_bytes = &pending[start..end];
            if line_bytes.last() == Some(&b'\r') {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            line_no += 1;
            let line = String::from_utf8_lossy(line_bytes).into_owned();
            let consumed = (end - start + 1) as u64;
            if process_line(
                &entry.path,
                line_no,
                line_offset,
                line,
                matcher,
                options,
                context,
                max_hits,
                result,
                &mut before,
                &mut active_after,
                &mut active_remaining,
                after_budget,
            )? {
                return Ok(true);
            }
            line_offset += consumed;
            start = end + 1;
        }
        if start > 0 {
            pending.drain(..start);
        }
        // A single line longer than the range cap is still processed safely: it
        // stays in `pending` and grows up to the entry size limit (128 MiB default).
    }
    if !pending.is_empty() {
        let mut line_bytes = pending.as_slice();
        if line_bytes.last() == Some(&b'\r') {
            line_bytes = &line_bytes[..line_bytes.len() - 1];
        }
        line_no += 1;
        let line = String::from_utf8_lossy(line_bytes).into_owned();
        if process_line(
            &entry.path,
            line_no,
            line_offset,
            line,
            matcher,
            options,
            context,
            max_hits,
            result,
            &mut before,
            &mut active_after,
            &mut active_remaining,
            after_budget,
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
fn process_line(
    path: &str,
    line_no: u64,
    line_offset: u64,
    line: String,
    matcher: &Regex,
    options: &SearchOptions,
    context: usize,
    max_hits: usize,
    result: &mut SearchResult,
    before: &mut VecDeque<String>,
    active_after: &mut Vec<usize>,
    active_remaining: &mut usize,
    after_budget: &mut usize,
) -> DiagResult<bool> {
    // Fill context_after for hits from previous lines.
    if *active_remaining > 0 && !active_after.is_empty() {
        for idx in active_after.iter() {
            if let Some(hit) = result.hits.get_mut(*idx) {
                if hit.context_after.len() < context {
                    hit.context_after.push(line.clone());
                }
            }
        }
        *active_remaining -= 1;
        if *active_remaining == 0 {
            active_after.clear();
            *after_budget = 0;
        }
    }

    for m in matcher.find_iter(&line) {
        if m.start() == m.end() {
            continue;
        }
        if result.hits.len() >= max_hits {
            // Another match exists beyond the configured cap.
            return Ok(true);
        }
        let column = line[..m.start()].chars().count() as u64 + 1;
        let hit = SearchHit {
            path: path.to_string(),
            line: line_no,
            column,
            byte_offset: line_offset + m.start() as u64,
            line_text: line.clone(),
            match_start: m.start(),
            match_end: m.end(),
            context_before: before.iter().cloned().collect(),
            context_after: Vec::new(),
        };
        result.hits.push(hit);
        if context > 0 {
            let idx = result.hits.len() - 1;
            active_after.push(idx);
            *active_remaining = context;
            *after_budget += 1;
        }
    }
    let _ = (options, after_budget);

    if context > 0 {
        if before.len() == context {
            before.pop_front();
        }
        before.push_back(line);
    }
    Ok(false)
}

fn scan_text(
    text: &str,
    path: &str,
    matcher: &Regex,
    context: usize,
    max_hits: usize,
    result: &mut SearchResult,
    after_budget: &mut usize,
) {
    let lines: Vec<&str> = text.lines().collect();
    let mut line_offset: u64 = 0;
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx as u64 + 1;
        let mut hit_on_line = false;
        for m in matcher.find_iter(line) {
            if m.start() == m.end() {
                continue;
            }
            if result.hits.len() >= max_hits {
                result.truncated = true;
                return;
            }
            hit_on_line = true;
            let before_start = idx.saturating_sub(context);
            let after_end = (idx + 1 + context).min(lines.len());
            result.hits.push(SearchHit {
                path: path.to_string(),
                line: line_no,
                column: line[..m.start()].chars().count() as u64 + 1,
                byte_offset: line_offset + m.start() as u64,
                line_text: (*line).to_string(),
                match_start: m.start(),
                match_end: m.end(),
                context_before: lines[before_start..idx]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
                context_after: lines[idx + 1..after_end]
                    .iter()
                    .map(|s| (*s).to_string())
                    .collect(),
            });
        }
        let _ = hit_on_line;
        line_offset += line.len() as u64 + 1;
        let _ = after_budget;
    }
}

/// Search decoded text directly (used for tests and previews of bounded text).
pub fn search_text(
    path: &str,
    text: &str,
    query: &str,
    options: &SearchOptions,
) -> DiagResult<SearchResult> {
    let matcher = compile_matcher(query, options.regex, options.case_sensitive)?;
    let max_hits = options.max_hits.clamp(1, MAX_HITS_LIMIT);
    let mut result = SearchResult {
        query: query.to_string(),
        hits: Vec::new(),
        truncated: false,
        files_scanned: 1,
        files_skipped_binary: 0,
        files_skipped_filter: 0,
    };
    let mut budget = 0;
    scan_text(
        text,
        path,
        &matcher,
        options.context_lines.min(50),
        max_hits,
        &mut result,
        &mut budget,
    );
    Ok(result)
}

/// Search archive entry paths (not content).
pub fn search_paths(
    entries: &[ArchiveEntry],
    query: &str,
    case_sensitive: bool,
    max_results: usize,
) -> Vec<PathMatch> {
    if query.is_empty() {
        return Vec::new();
    }
    let needle = if case_sensitive {
        query.to_string()
    } else {
        query.to_lowercase()
    };
    entries
        .iter()
        .filter(|e| {
            let hay = if case_sensitive {
                e.path.clone()
            } else {
                e.path.to_lowercase()
            };
            hay.contains(&needle)
        })
        .take(max_results.min(MAX_HITS_LIMIT))
        .map(|e| PathMatch {
            path: e.path.clone(),
            kind: e.kind,
            size: e.size,
        })
        .collect()
}

// Tiny wrappers keep diag-search independent of diag-parser's public API churn.
fn diag_parser_binary(bytes: &[u8]) -> bool {
    if is_utf16_bom(bytes) {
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

fn diag_parser_decode(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let (chunks, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = chunks.iter().map(|c| u16::from_le_bytes(*c)).collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let (chunks, _) = bytes[2..].as_chunks::<2>();
        let units: Vec<u16> = chunks.iter().map(|c| u16::from_be_bytes(*c)).collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use diag_archive::ArchiveOptions;
    use std::fs;
    use tempfile::tempdir;

    fn fixture() -> tempfile::TempDir {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("logs")).unwrap();
        fs::write(
            dir.path().join("logs/app.log"),
            "line1 ok\nline2 Connection refused to db\nline3 after\nline4 connection refused again\nline5 tail\n",
        )
        .unwrap();
        fs::write(dir.path().join("blob.bin"), b"connection refused\0\x01\x02").unwrap();
        fs::write(dir.path().join("notes.txt"), "nothing here\n").unwrap();
        dir
    }

    #[test]
    fn literal_search_is_case_insensitive_by_default() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let res = search_reader(&*reader, "connection refused", &SearchOptions::default()).unwrap();
        assert_eq!(res.hits.len(), 2);
        assert_eq!(res.hits[0].path, "logs/app.log");
        assert_eq!(res.hits[0].line, 2);
        assert_eq!(res.hits[0].column, 7);
        assert_eq!(res.files_skipped_binary, 1);
        assert_eq!(res.files_skipped_filter, 0);
    }

    #[test]
    fn context_lines_are_returned_around_hits() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let opts = SearchOptions {
            context_lines: 1,
            case_sensitive: true,
            ..SearchOptions::default()
        };
        let res = search_reader(&*reader, "Connection", &opts).unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].context_before, vec!["line1 ok"]);
        assert_eq!(res.hits[0].context_after, vec!["line3 after"]);
    }

    #[test]
    fn regex_and_case_sensitive_work() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let opts = SearchOptions {
            regex: true,
            case_sensitive: true,
            ..SearchOptions::default()
        };
        let res = search_reader(&*reader, r"Connection\s+refused", &opts).unwrap();
        assert_eq!(res.hits.len(), 1);
        assert_eq!(res.hits[0].line, 2);
        // "line1 ok\n" is 9 bytes and "line2 " is 6 bytes.
        assert_eq!(res.hits[0].byte_offset, 9 + 6);
    }

    #[test]
    fn max_hits_truncates_and_flags() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let opts = SearchOptions {
            max_hits: 1,
            ..SearchOptions::default()
        };
        let res = search_reader(&*reader, "connection", &opts).unwrap();
        assert_eq!(res.hits.len(), 1);
        assert!(res.truncated);
    }

    #[test]
    fn invalid_regex_is_an_error() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let opts = SearchOptions {
            regex: true,
            ..SearchOptions::default()
        };
        assert!(matches!(
            search_reader(&*reader, "(", &opts),
            Err(DiagError::Parse(_))
        ));
    }

    #[test]
    fn path_search_matches_case_insensitively() {
        let dir = fixture();
        let reader =
            diag_archive::open_with_options(dir.path(), &ArchiveOptions::default()).unwrap();
        let matches = search_paths(reader.entries(), "APP.LOG", false, 10);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path, "logs/app.log");
    }
}
