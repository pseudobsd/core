// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `file` applet (#191.4): say what kind of thing a path is, from the file's first bytes.
//! Written from the documented behaviour; it is a small fixed classifier, not libmagic.
//!
//! `file [-b] [-h] path ...` prints `path: description` (`-b`: the description only). Classes,
//! in order: missing path (`cannot open`), directory, symbolic link (`symbolic link to T`),
//! character/block special, FIFO, socket, empty file, ELF (class, byte order, type, machine,
//! version), `#!` script, a few magic numbers (gzip, zip, PNG, JPEG, GIF, PDF, tar), ASCII
//! text, UTF-8 text, and `data` for anything else. Text notes `with CRLF line terminators`
//! and `with very long lines`. Symbolic links are never followed (`-h` is accepted and is
//! the only mode).

use crate::iohelp::os_msg;
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::FileTypeExt;

const USAGE: &str = "usage: file [-bh] file ...";
const SAMPLE: usize = 8192;

fn elf(b: &[u8]) -> Option<String> {
    if b.len() < 20 || &b[..4] != b"\x7fELF" {
        return None;
    }
    let class = match b[4] {
        1 => "32-bit",
        2 => "64-bit",
        _ => return None,
    };
    let (order, le) = match b[5] {
        1 => ("LSB", true),
        2 => ("MSB", false),
        _ => return None,
    };
    let u16at = |o: usize| -> u16 {
        let v = [b[o], b[o + 1]];
        if le {
            u16::from_le_bytes(v)
        } else {
            u16::from_be_bytes(v)
        }
    };
    let kind = match u16at(16) {
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core file",
        _ => "unknown type",
    };
    let machine = match u16at(18) {
        0x03 => "Intel 80386",
        0x28 => "ARM",
        0x3e => "x86-64",
        0xb7 => "ARM aarch64",
        0xf3 => "UCB RISC-V",
        _ => "unknown machine",
    };
    Some(format!("ELF {class} {order} {kind}, {machine}, version {}", b[6]))
}

fn magic(b: &[u8]) -> Option<&'static str> {
    if b.starts_with(&[0x1f, 0x8b]) {
        Some("gzip compressed data")
    } else if b.starts_with(b"PK\x03\x04") {
        Some("Zip archive data")
    } else if b.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("PNG image data")
    } else if b.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("JPEG image data")
    } else if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        Some("GIF image data")
    } else if b.starts_with(b"%PDF-") {
        Some("PDF document")
    } else if b.len() >= 262 && &b[257..262] == b"ustar" {
        Some("POSIX tar archive")
    } else {
        None
    }
}

/// "ASCII text" / "UTF-8 Unicode text" plus line-terminator notes, or None when the bytes are
/// not text.
fn text(b: &[u8], cut: bool) -> Option<String> {
    let ascii = b.iter().all(|&c| matches!(c, 7..=13 | 27 | 0x20..=0x7e));
    let mut s = if ascii {
        "ASCII text".to_string()
    } else if std::str::from_utf8(b).is_ok() || (cut && utf8_cut_ok(b)) {
        if b.iter().any(|&c| c < 0x20 && !matches!(c, 7..=13 | 27)) || b.contains(&0x7f) {
            return None;
        }
        "UTF-8 Unicode text".to_string()
    } else {
        return None;
    };
    if b.windows(2).any(|w| w == b"\r\n") {
        s.push_str(", with CRLF line terminators");
    }
    if b.split(|&c| c == b'\n').any(|l| l.len() > 300) {
        s.push_str(", with very long lines");
    }
    Some(s)
}

/// A sample cut in the middle of a UTF-8 sequence is still text.
fn utf8_cut_ok(b: &[u8]) -> bool {
    (1..4).any(|n| b.len() > n && std::str::from_utf8(&b[..b.len() - n]).is_ok())
}

/// The description of `path` (without the `path: ` prefix), or the open error text.
pub fn describe(path: &str) -> Result<String, String> {
    let md = fs::symlink_metadata(path).map_err(|e| format!("cannot open `{path}' ({})", os_msg(&e)))?;
    let ft = md.file_type();
    if ft.is_symlink() {
        return Ok(match fs::read_link(path) {
            Ok(t) => format!("symbolic link to {}", t.display()),
            Err(e) => format!("symbolic link (unreadable: {})", os_msg(&e)),
        });
    }
    if ft.is_dir() {
        return Ok("directory".into());
    }
    if ft.is_char_device() {
        return Ok("character special".into());
    }
    if ft.is_block_device() {
        return Ok("block special".into());
    }
    if ft.is_fifo() {
        return Ok("fifo (named pipe)".into());
    }
    if ft.is_socket() {
        return Ok("socket".into());
    }
    if md.len() == 0 {
        return Ok("empty".into());
    }
    let mut buf = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(SAMPLE as u64).read_to_end(&mut buf))
        .map_err(|e| format!("cannot open `{path}' ({})", os_msg(&e)))?;
    Ok(classify(&buf, buf.len() == SAMPLE && md.len() > SAMPLE as u64))
}

/// Classify a byte sample (the first bytes of a non-empty regular file); `cut` is true when the
/// sample ends before the file does, so a half UTF-8 sequence at its end is not an error.
pub fn classify(b: &[u8], cut: bool) -> String {
    if let Some(e) = elf(b) {
        return e;
    }
    if b.starts_with(b"#!") {
        let line = b[2..].split(|&c| c == b'\n').next().unwrap_or(&[]);
        let interp = String::from_utf8_lossy(line).trim().to_string();
        let t = text(b, cut).unwrap_or_else(|| "data".to_string());
        return format!("a {interp} script, {t} executable");
    }
    if let Some(m) = magic(b) {
        return m.to_string();
    }
    text(b, cut).unwrap_or_else(|| "data".to_string())
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let mut brief = false;
    let mut paths: Vec<&str> = Vec::new();
    let mut flags_done = false;
    for a in &args {
        if flags_done || !a.starts_with('-') || a == "-" {
            paths.push(a);
        } else if a == "--" {
            flags_done = true;
        } else {
            for c in a[1..].chars() {
                match c {
                    'b' => brief = true,
                    'h' => {}
                    _ => {
                        eprintln!("file: illegal option -- {c}\n{USAGE}");
                        return 1;
                    }
                }
            }
        }
    }
    if paths.is_empty() {
        eprintln!("{USAGE}");
        return 1;
    }
    let mut status = 0;
    for p in paths {
        let (line, failed) = match describe(p) {
            Ok(d) => (d, false),
            Err(d) => (d, true),
        };
        if failed {
            status = 1;
        }
        let _ = if brief {
            writeln!(std::io::stdout(), "{line}")
        } else {
            writeln!(std::io::stdout(), "{p}: {line}")
        };
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_of_byte_samples() {
        assert_eq!(classify(b"hello\n", false), "ASCII text");
        assert_eq!(classify("h\u{e9}llo\n".as_bytes(), false), "UTF-8 Unicode text");
        assert_eq!(classify(b"a\r\nb\r\n", false), "ASCII text, with CRLF line terminators");
        assert_eq!(classify(b"\x00\x01\x02", false), "data");
        assert_eq!(classify(b"#!/bin/sh\necho hi\n", false), "a /bin/sh script, ASCII text executable");
        assert_eq!(classify(b"\x1f\x8b\x08\x00", false), "gzip compressed data");
        assert_eq!(classify(b"%PDF-1.7\n", false), "PDF document");
        assert_eq!(classify(b"abc\xff\xff", false), "data");
        assert_eq!(classify(b"abc\xc3", true), "UTF-8 Unicode text");
        assert_eq!(classify(b"abc\xc3", false), "data");
        assert_eq!(classify(b"\x7fELF\x02", false), "data");
        let long = vec![b'x'; 400];
        assert_eq!(classify(&long, false), "ASCII text, with very long lines");
    }

    #[test]
    fn elf_header_fields() {
        let mut h = vec![0u8; 20];
        h[..4].copy_from_slice(b"\x7fELF");
        h[4] = 2;
        h[5] = 1;
        h[6] = 1;
        h[16] = 2;
        h[18] = 0x3e;
        assert_eq!(classify(&h, false), "ELF 64-bit LSB executable, x86-64, version 1");
        h[18] = 0xb7;
        h[16] = 3;
        assert_eq!(classify(&h, false), "ELF 64-bit LSB shared object, ARM aarch64, version 1");
    }
}
