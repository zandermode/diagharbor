//! Shared synthetic fixture builders for DiagHarbor integration tests.
//!
//! Every byte produced here is synthetic. The raw ZIP/TAR builders exist so
//! tests can create hostile entry names, symlinks and special files that
//! well-behaved archive writers refuse to emit.

use flate2::write::GzEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xz2::write::XzEncoder;

/// Standard CRC-32 (IEEE 802.3) used by ZIP.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[derive(Debug, Clone)]
pub struct RawZipEntry {
    pub name: String,
    pub data: Vec<u8>,
    /// Unix mode including file type bits, e.g. `0o100644`, `0o120777`, `0o040755`.
    pub mode: u32,
}

impl RawZipEntry {
    pub fn file(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            mode: 0o100644,
        }
    }

    pub fn symlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data: target.into().into_bytes(),
            mode: 0o120777,
        }
    }

    pub fn dir(name: impl Into<String>) -> Self {
        let mut name = name.into();
        if !name.ends_with('/') {
            name.push('/');
        }
        Self {
            name,
            data: Vec::new(),
            mode: 0o040755,
        }
    }

    pub fn with_mode(mut self, mode: u32) -> Self {
        self.mode = mode;
        self
    }
}

/// Build a stored (uncompressed) ZIP archive byte-for-byte, without any path
/// validation, so hostile names reach the reader exactly as written.
pub fn raw_zip(entries: &[RawZipEntry]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for entry in entries {
        let name = entry.name.as_bytes();
        let crc = crc32(&entry.data);
        let size = entry.data.len() as u32;
        let offset = out.len() as u32;
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date 1980-01-01
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(name);
        out.extend_from_slice(&entry.data);

        // Central directory header.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&0x0314u16.to_le_bytes()); // made by: Unix, v2.0
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0x0021u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&(entry.mode << 16).to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = out.len() as u32;
    let central_size = central.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_size.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Build a stored ZIP from simple `(name, data)` pairs.
pub fn simple_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let raw: Vec<RawZipEntry> = entries
        .iter()
        .map(|(n, d)| RawZipEntry::file(*n, d.to_vec()))
        .collect();
    raw_zip(&raw)
}

#[derive(Debug, Clone)]
pub struct RawTarEntry {
    pub name: String,
    pub data: Vec<u8>,
    /// POSIX typeflag: `0`/`\0` file, `2` symlink, `1` hardlink, `5` directory, `6` fifo.
    pub typeflag: u8,
    pub linkname: String,
    pub mode: u32,
}

impl RawTarEntry {
    pub fn file(name: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            data: data.into(),
            typeflag: b'0',
            linkname: String::new(),
            mode: 0o644,
        }
    }

    pub fn symlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data: Vec::new(),
            typeflag: b'2',
            linkname: target.into(),
            mode: 0o777,
        }
    }

    pub fn hardlink(name: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data: Vec::new(),
            typeflag: b'1',
            linkname: target.into(),
            mode: 0o644,
        }
    }

    pub fn fifo(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            data: Vec::new(),
            typeflag: b'6',
            linkname: String::new(),
            mode: 0o644,
        }
    }

    pub fn dir(name: impl Into<String>) -> Self {
        let mut name = name.into();
        if !name.ends_with('/') {
            name.push('/');
        }
        Self {
            name,
            data: Vec::new(),
            typeflag: b'5',
            linkname: String::new(),
            mode: 0o755,
        }
    }
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let s = format!("{value:0width$o}");
    let bytes = s.as_bytes();
    let start = field.len() - 1 - bytes.len().min(width);
    for b in field.iter_mut() {
        *b = b'0';
    }
    field[width] = 0;
    field[start..width].copy_from_slice(&bytes[bytes.len().saturating_sub(width)..]);
}

fn tar_header(entry: &RawTarEntry) -> [u8; 512] {
    let mut h = [0u8; 512];
    let name = entry.name.as_bytes();
    let n = name.len().min(100);
    h[..n].copy_from_slice(&name[..n]);
    write_octal(&mut h[100..108], entry.mode as u64);
    write_octal(&mut h[108..116], 0);
    write_octal(&mut h[116..124], 0);
    write_octal(&mut h[124..136], entry.data.len() as u64);
    write_octal(&mut h[136..148], 1_700_000_000);
    h[148..156].fill(b' ');
    h[156] = entry.typeflag;
    let link = entry.linkname.as_bytes();
    let ln = link.len().min(100);
    h[157..157 + ln].copy_from_slice(&link[..ln]);
    h[257..263].copy_from_slice(b"ustar\0");
    h[263..265].copy_from_slice(b"00");
    let sum: u64 = h.iter().map(|b| *b as u64).sum();
    let cks = format!("{sum:06o}\0 ");
    h[148..156].copy_from_slice(cks.as_bytes());
    h
}

/// Build a raw USTAR archive without path validation.
pub fn raw_tar(entries: &[RawTarEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        out.extend_from_slice(&tar_header(entry));
        out.extend_from_slice(&entry.data);
        let pad = (512 - (entry.data.len() % 512)) % 512;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 1024));
    out
}

pub fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub fn xz_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = XzEncoder::new(Vec::new(), 6);
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

pub fn write_bytes(path: &Path, data: &[u8]) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, data).unwrap();
    path.to_path_buf()
}

/// Create a deflated ZIP with the `zip` crate (used for compression-bomb tests).
pub fn deflated_zip(path: &Path, entries: &[(&str, &[u8])]) -> PathBuf {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, data) in entries {
        writer.start_file(*name, opts).unwrap();
        writer.write_all(data).unwrap();
    }
    writer.finish().unwrap();
    path.to_path_buf()
}

/// Write a synthetic multi-format fixture set into `dir`.
pub fn sample_entries() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("etc/os-release", b"NAME=Demo Linux\nID=demo\nVERSION_ID=\"1.0\"\nPRETTY_NAME=\"Demo Linux 1.0\"\n"),
        ("proc/meminfo", b"MemTotal:       2048 kB\n"),
        ("var/log/app.log", b"2025-01-01T10:00:00Z INFO service started\n2025-01-01T10:00:05Z ERROR database connection refused\n2025-01-01T10:00:06Z WARN retrying\n2025-01-01T10:00:07Z ERROR retry failed\n2025-01-01T10:00:08Z ERROR giving up\n"),
    ]
}
