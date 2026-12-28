//! Timestamp extraction with strict timezone semantics.
//!
//! A UTC instant is produced **only** when the source line carries an explicit
//! zone (`Z`, `UTC`, `GMT`, or a numeric offset). Naive timestamps, syslog
//! timestamps without a year/zone, and `-00:00` (RFC 3339 "offset unknown") keep
//! `utc = None` so downstream timelines cannot silently invent a timezone.

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use diag_core::{TimestampPrecision, TimezoneStatus};
use regex::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTimestamp {
    /// UTC instant, only when an explicit zone was present.
    pub utc: Option<DateTime<Utc>>,
    /// Exact timestamp text matched in the source line.
    pub raw: String,
    pub timezone: TimezoneStatus,
    pub offset_minutes: Option<i32>,
    pub precision: TimestampPrecision,
}

fn iso() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?x)
            (?P<y>\d{4})-(?P<mo>\d{2})-(?P<d>\d{2})
            [Tt\ ]
            (?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})
            (?:[.,](?P<frac>\d+))?
            (?:\ ?(?P<tz>[Zz]|[+-]\d{2}:?\d{2}|UTC|GMT|utc|gmt))?
            ",
        )
        .expect("ISO timestamp regex is valid")
    })
}

fn clf() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\[(?P<d>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<y>\d{4}):(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,](?P<frac>\d+))?\s(?P<tz>[+-]\d{4})\]",
        )
        .expect("CLF timestamp regex is valid")
    })
}

fn syslog() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:<\d{1,3}>)?(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<d>\d{1,2})\s+(?P<h>\d{2}):(?P<mi>\d{2}):(?P<s>\d{2})(?:[.,](?P<frac>\d+))?",
        )
        .expect("syslog timestamp regex is valid")
    })
}

fn epoch() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*\[?(?P<num>\d{10}|\d{13})(?:\.(?P<frac>\d{1,9}))?\]?(?:\s|:|$)")
            .expect("epoch regex is valid")
    })
}

/// Extract the first recognizable timestamp from a log line.
pub fn extract_timestamp(line: &str) -> Option<ParsedTimestamp> {
    if let Some(m) = iso().captures(line) {
        if let Some(ts) = build_iso(&m) {
            return Some(ts);
        }
    }
    if let Some(m) = clf().captures(line) {
        if let Some(ts) = build_clf(&m) {
            return Some(ts);
        }
    }
    if let Some(m) = epoch().captures(line) {
        if let Some(ts) = build_epoch(&m) {
            return Some(ts);
        }
    }
    if let Some(m) = syslog().captures(line) {
        if let Some(ts) = build_syslog(&m) {
            return Some(ts);
        }
    }
    None
}

fn build_iso(c: &regex::Captures<'_>) -> Option<ParsedTimestamp> {
    let y: i32 = c.name("y")?.as_str().parse().ok()?;
    let mo: u32 = c.name("mo")?.as_str().parse().ok()?;
    let d: u32 = c.name("d")?.as_str().parse().ok()?;
    let h: u32 = c.name("h")?.as_str().parse().ok()?;
    let mi: u32 = c.name("mi")?.as_str().parse().ok()?;
    let s: u32 = c.name("s")?.as_str().parse().ok()?;
    let frac = c.name("frac").map(|m| m.as_str());
    let (nanos, precision) = parse_fraction(frac)?;
    let date = NaiveDate::from_ymd_opt(y, mo, d)?;
    let time = NaiveTime::from_hms_nano_opt(h, mi, s, nanos)?;
    let naive = NaiveDateTime::new(date, time);
    let raw = c.get(0)?.as_str().trim().to_string();

    let tz_text = c.name("tz").map(|m| m.as_str());
    match tz_text {
        None => Some(ParsedTimestamp {
            utc: None,
            raw,
            timezone: TimezoneStatus::Unspecified,
            offset_minutes: None,
            precision,
        }),
        Some(tz) => {
            let upper = tz.to_ascii_uppercase();
            if upper == "Z" || upper == "UTC" || upper == "GMT" {
                let utc = Utc.from_utc_datetime(&naive);
                return Some(ParsedTimestamp {
                    utc: Some(utc),
                    raw,
                    timezone: TimezoneStatus::Utc,
                    offset_minutes: Some(0),
                    precision,
                });
            }
            // Numeric offset, possibly RFC 3339 `-00:00` meaning "offset unknown".
            let sign = if tz.starts_with('-') { -1 } else { 1 };
            let digits: String = tz[1..].chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.len() != 4 {
                return None;
            }
            let oh: i32 = digits[..2].parse().ok()?;
            let om: i32 = digits[2..].parse().ok()?;
            if om >= 60 || oh > 14 || (oh == 14 && om != 0) {
                return None;
            }
            if sign == -1 && oh == 0 && om == 0 {
                return Some(ParsedTimestamp {
                    utc: None,
                    raw,
                    timezone: TimezoneStatus::Unspecified,
                    offset_minutes: None,
                    precision,
                });
            }
            let offset = sign * (oh * 60 + om);
            let fixed = FixedOffset::east_opt(offset * 60)?;
            let dt = fixed.from_local_datetime(&naive).single()?;
            Some(ParsedTimestamp {
                utc: Some(dt.with_timezone(&Utc)),
                raw,
                timezone: if offset == 0 {
                    TimezoneStatus::Utc
                } else {
                    TimezoneStatus::Offset
                },
                offset_minutes: Some(offset),
                precision,
            })
        }
    }
}

fn build_clf(c: &regex::Captures<'_>) -> Option<ParsedTimestamp> {
    let day: u32 = c.name("d")?.as_str().parse().ok()?;
    let mon = month_number(c.name("mon")?.as_str())?;
    let y: i32 = c.name("y")?.as_str().parse().ok()?;
    let h: u32 = c.name("h")?.as_str().parse().ok()?;
    let mi: u32 = c.name("mi")?.as_str().parse().ok()?;
    let s: u32 = c.name("s")?.as_str().parse().ok()?;
    let (nanos, precision) = parse_fraction(c.name("frac").map(|m| m.as_str()))?;
    let date = NaiveDate::from_ymd_opt(y, mon, day)?;
    let time = NaiveTime::from_hms_nano_opt(h, mi, s, nanos)?;
    let naive = NaiveDateTime::new(date, time);
    let tz = c.name("tz")?.as_str();
    let sign = if tz.starts_with('-') { -1 } else { 1 };
    let oh: i32 = tz[1..3].parse().ok()?;
    let om: i32 = tz[3..5].parse().ok()?;
    if om >= 60 || oh > 14 {
        return None;
    }
    let offset = sign * (oh * 60 + om);
    let fixed = FixedOffset::east_opt(offset * 60)?;
    let dt = fixed.from_local_datetime(&naive).single()?;
    Some(ParsedTimestamp {
        utc: Some(dt.with_timezone(&Utc)),
        raw: c.get(0)?.as_str().to_string(),
        timezone: if offset == 0 {
            TimezoneStatus::Utc
        } else {
            TimezoneStatus::Offset
        },
        offset_minutes: Some(offset),
        precision,
    })
}

fn build_syslog(c: &regex::Captures<'_>) -> Option<ParsedTimestamp> {
    // Validate the month/day/time so obviously malformed prefixes are ignored,
    // but never invent a year or timezone.
    let mon = month_number(c.name("mon")?.as_str())?;
    let day: u32 = c.name("d")?.as_str().parse().ok()?;
    let h: u32 = c.name("h")?.as_str().parse().ok()?;
    let mi: u32 = c.name("mi")?.as_str().parse().ok()?;
    let s: u32 = c.name("s")?.as_str().parse().ok()?;
    let (_, precision) = parse_fraction(c.name("frac").map(|m| m.as_str()))?;
    NaiveDate::from_ymd_opt(2024, mon, day)?; // leap year accepts Feb 29
    NaiveTime::from_hms_opt(h, mi, s)?;
    Some(ParsedTimestamp {
        utc: None,
        raw: c.get(0)?.as_str().trim().to_string(),
        timezone: TimezoneStatus::Unspecified,
        offset_minutes: None,
        precision,
    })
}

fn build_epoch(c: &regex::Captures<'_>) -> Option<ParsedTimestamp> {
    let digits = c.name("num")?.as_str();
    let frac = c.name("frac").map(|m| m.as_str());
    let (secs, mut nanos, mut precision) = if digits.len() == 10 {
        let secs: i64 = digits.parse().ok()?;
        let (nanos, p) = parse_fraction(frac)?;
        (secs, nanos, p)
    } else {
        let millis: i64 = digits.parse().ok()?;
        let (frac_nanos, _) = parse_fraction(frac)?;
        // For 13-digit epoch values, fractional digits are sub-millisecond.
        let sub_ms = if frac.is_some() {
            frac_nanos / 1_000_000
        } else {
            0
        };
        (
            millis / 1000,
            ((millis % 1000) as u32) * 1_000_000 + sub_ms,
            TimestampPrecision::Milliseconds,
        )
    };
    if nanos >= 1_000_000_000 {
        nanos = 999_999_999;
    }
    if precision == TimestampPrecision::Seconds && frac.is_some() {
        // precision already reflects the fractional digits
    } else if frac.is_none() && digits.len() == 13 {
        precision = TimestampPrecision::Milliseconds;
    }
    let utc = DateTime::from_timestamp(secs, nanos)?;
    Some(ParsedTimestamp {
        utc: Some(utc),
        raw: c.get(0)?.as_str().trim().to_string(),
        timezone: TimezoneStatus::Utc,
        offset_minutes: Some(0),
        precision,
    })
}

fn parse_fraction(frac: Option<&str>) -> Option<(u32, TimestampPrecision)> {
    match frac {
        None => Some((0, TimestampPrecision::Seconds)),
        Some(f) if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) => None,
        Some(f) => {
            let precision = match f.len() {
                1..=3 => TimestampPrecision::Milliseconds,
                4..=6 => TimestampPrecision::Microseconds,
                _ => TimestampPrecision::Nanoseconds,
            };
            let take = &f[..f.len().min(9)];
            let mut padded = take.to_string();
            while padded.len() < 9 {
                padded.push('0');
            }
            Some((padded.parse().ok()?, precision))
        }
    }
}

fn month_number(mon: &str) -> Option<u32> {
    match mon.to_ascii_lowercase().as_str() {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_designator_produces_utc() {
        let ts = extract_timestamp("2025-03-01T10:20:30Z error happened").unwrap();
        assert_eq!(ts.timezone, TimezoneStatus::Utc);
        assert_eq!(ts.utc.unwrap().to_rfc3339(), "2025-03-01T10:20:30+00:00");
        assert_eq!(ts.precision, TimestampPrecision::Seconds);
    }

    #[test]
    fn explicit_offset_is_normalized_to_utc() {
        let ts = extract_timestamp("2025-03-01 18:20:30.123+08:00 ok").unwrap();
        assert_eq!(ts.timezone, TimezoneStatus::Offset);
        assert_eq!(ts.offset_minutes, Some(480));
        assert_eq!(
            ts.utc.unwrap().to_rfc3339(),
            "2025-03-01T10:20:30.123+00:00"
        );
        assert_eq!(ts.precision, TimestampPrecision::Milliseconds);
        assert_eq!(ts.raw, "2025-03-01 18:20:30.123+08:00");
    }

    #[test]
    fn naive_timestamp_is_not_assumed_utc() {
        let ts = extract_timestamp("2025-03-01 10:20:30 INFO started").unwrap();
        assert!(ts.utc.is_none());
        assert_eq!(ts.timezone, TimezoneStatus::Unspecified);
        assert_eq!(ts.offset_minutes, None);
    }

    #[test]
    fn negative_zero_offset_is_unknown() {
        let ts = extract_timestamp("2025-03-01T10:20:30-00:00").unwrap();
        assert!(ts.utc.is_none());
        assert_eq!(ts.timezone, TimezoneStatus::Unspecified);
    }

    #[test]
    fn syslog_has_no_year_or_timezone() {
        let ts = extract_timestamp("Mar  1 10:20:30 host sshd[1]: hello").unwrap();
        assert!(ts.utc.is_none());
        assert_eq!(ts.timezone, TimezoneStatus::Unspecified);
        assert_eq!(ts.raw, "Mar  1 10:20:30");
    }

    #[test]
    fn apache_clf_offset_is_parsed() {
        let ts = extract_timestamp("127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] \"GET / HTTP/1.0\"")
            .unwrap();
        assert_eq!(ts.offset_minutes, Some(-420));
        assert_eq!(ts.utc.unwrap().to_rfc3339(), "2000-10-10T20:55:36+00:00");
        assert_eq!(ts.precision, TimestampPrecision::Seconds);
    }

    #[test]
    fn epoch_seconds_and_millis_are_utc() {
        let s = extract_timestamp("1735689600 INFO epoch").unwrap();
        assert_eq!(s.utc.unwrap().to_rfc3339(), "2025-01-01T00:00:00+00:00");
        assert_eq!(s.timezone, TimezoneStatus::Utc);
        let ms = extract_timestamp("1735689600123 WARN millis").unwrap();
        assert_eq!(
            ms.utc.unwrap().to_rfc3339(),
            "2025-01-01T00:00:00.123+00:00"
        );
        assert_eq!(ms.precision, TimestampPrecision::Milliseconds);
    }

    #[test]
    fn invalid_dates_are_not_returned() {
        assert!(extract_timestamp("2025-13-45T99:99:99Z").is_none());
        assert!(extract_timestamp("no timestamp here").is_none());
    }

    #[test]
    fn precision_tracks_fraction_length() {
        let us = extract_timestamp("2025-01-01T00:00:00.123456Z").unwrap();
        assert_eq!(us.precision, TimestampPrecision::Microseconds);
        let ns = extract_timestamp("2025-01-01T00:00:00.123456789Z").unwrap();
        assert_eq!(ns.precision, TimestampPrecision::Nanoseconds);
    }
}
