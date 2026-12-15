// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `strings` applet (#187): print the runs of printable characters in a file, written from
//! the documented behaviour (a run of at least N printable bytes, default 4), not from any
//! other implementation's source.
//!
//! `strings [-a] [-n N] [-t o|d|x] [file ...]`. A printable byte is 0x20..=0x7e or a tab.
//! The whole file is scanned (`-a` is accepted and is the only mode). `-t` puts the byte
//! offset of each string before it, right-aligned in 7 columns, in octal, decimal or hex.
//! No file operand (or `-`) reads stdin.

use crate::iohelp::{os_msg, parse_count};
use std::ffi::OsString;
use std::io::{self, Read, Write};

const USAGE: &str = "usage: strings [-a] [-n number] [-t o|d|x] [file ...]";

#[derive(Debug, PartialEq, Eq)]
pub struct Opts {
    pub min: usize,
    pub radix: Option<char>,
    pub files: Vec<String>,
}

pub fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts { min: 4, radix: None, files: Vec::new() };
    let mut i = 1;
    let mut flags_done = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if flags_done || a == "-" || !a.starts_with('-') {
            o.files.push(a.clone());
            continue;
        }
        if a == "--" {
            flags_done = true;
            continue;
        }
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            j += 1;
            match c {
                'a' => {}
                'n' | 't' => {
                    let rest: String = chars[j..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else if i < args.len() {
                        i += 1;
                        args[i - 1].clone()
                    } else {
                        return Err(format!("option requires an argument -- {c}\n{USAGE}"));
                    };
                    if c == 'n' {
                        match parse_count(&val) {
                            Some(n) if n >= 1 => o.min = n as usize,
                            _ => return Err(format!("bad minimum length: {val}")),
                        }
                    } else {
                        match val.as_str() {
                            "o" | "d" | "x" => o.radix = val.chars().next(),
                            _ => return Err(format!("bad -t format: {val} (o, d or x)")),
                        }
                    }
                    j = chars.len();
                }
                d if d.is_ascii_digit() && j == 1 => {
                    // `-4` is `-n 4`.
                    let digits: String = chars.iter().collect();
                    match parse_count(&digits) {
                        Some(n) if n >= 1 => o.min = n as usize,
                        _ => return Err(format!("bad minimum length: {digits}")),
                    }
                    j = chars.len();
                }
                other => return Err(format!("unknown option -- {other}\n{USAGE}")),
            }
        }
    }
    Ok(o)
}

fn printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b) || b == b'\t'
}

/// The offset prefix of a string starting at `start`.
fn prefix(out: &mut dyn Write, o: &Opts, start: u64) -> io::Result<()> {
    match o.radix {
        Some('o') => write!(out, "{start:7o} "),
        Some('d') => write!(out, "{start:7} "),
        Some('x') => write!(out, "{start:7x} "),
        _ => Ok(()),
    }
}

/// Scan `r`, writing each qualifying run to `out`. A run is held back only until it reaches
/// the minimum length and is written through from then on, so memory stays bounded however
/// long a run is.
pub fn scan(r: &mut dyn Read, out: &mut dyn Write, o: &Opts) -> io::Result<()> {
    let mut buf = [0u8; 65536];
    let mut pending: Vec<u8> = Vec::new();
    let mut streaming = false;
    let mut start = 0u64;
    let mut pos = 0u64;
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let mut from = 0; // start of the part of buf[..n] not yet written through
        for (i, &b) in buf[..n].iter().enumerate() {
            if printable(b) {
                if streaming {
                    pos += 1;
                    continue;
                }
                if pending.is_empty() {
                    start = pos;
                }
                pending.push(b);
                if pending.len() >= o.min {
                    prefix(out, o, start)?;
                    out.write_all(&pending)?;
                    pending.clear();
                    streaming = true;
                    from = i + 1;
                }
            } else {
                if streaming {
                    out.write_all(&buf[from..i])?;
                    out.write_all(b"\n")?;
                    streaming = false;
                }
                pending.clear();
            }
            pos += 1;
        }
        if streaming {
            out.write_all(&buf[from..n])?;
        }
    }
    if streaming {
        out.write_all(b"\n")?;
    }
    Ok(())
}

pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let o = match parse(&args) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("strings: {m}");
            return 1;
        }
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut status = 0;
    let names: Vec<&str> = if o.files.is_empty() {
        vec!["-"]
    } else {
        o.files.iter().map(String::as_str).collect()
    };
    for f in names {
        let res = if f == "-" {
            scan(&mut io::stdin().lock(), &mut out, &o)
        } else {
            match std::fs::File::open(f) {
                Ok(mut h) => scan(&mut h, &mut out, &o),
                Err(e) => {
                    eprintln!("strings: {f}: {}", os_msg(&e));
                    status = 1;
                    continue;
                }
            }
        };
        if let Err(e) = res {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return 1;
            }
            eprintln!("strings: {f}: {}", os_msg(&e));
            status = 1;
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(data: &[u8], o: &Opts) -> String {
        let mut out = Vec::new();
        scan(&mut &data[..], &mut out, o).unwrap();
        String::from_utf8(out).unwrap()
    }

    fn dflt() -> Opts {
        Opts { min: 4, radix: None, files: vec![] }
    }

    #[test]
    fn finds_runs_of_four_or_more() {
        let s = run(b"ab\0hello\x01\x02world!\0xyz\0abcd", &dflt());
        assert_eq!(s, "hello\nworld!\nabcd\n");
    }

    #[test]
    fn a_long_run_streams_across_reads_and_keeps_its_offsets() {
        let mut d = vec![0u8; 3];
        d.extend(std::iter::repeat(b'a').take(200_000));
        d.push(0);
        d.extend_from_slice(b"next");
        let o = Opts { radix: Some('d'), ..dflt() };
        let s = run(&d, &o);
        let want = format!("      3 {}\n{:7} next\n", "a".repeat(200_000), 200_004);
        assert_eq!(s, want);
    }

    #[test]
    fn min_length_and_tab() {
        let o = Opts { min: 2, ..dflt() };
        assert_eq!(run(b"a\0bc\0d\te\0", &o), "bc\nd\te\n");
    }

    #[test]
    fn offsets_in_each_radix() {
        let d = b"\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0hello";
        for (r, want) in [('o', "     20 hello\n"), ('d', "     16 hello\n"), ('x', "     10 hello\n")] {
            let o = Opts { radix: Some(r), ..dflt() };
            assert_eq!(run(d, &o), want);
        }
    }

    #[test]
    fn parse_options() {
        let a: Vec<String> = ["strings", "-a", "-n", "6", "-tx", "f"].map(String::from).to_vec();
        assert_eq!(
            parse(&a).unwrap(),
            Opts { min: 6, radix: Some('x'), files: vec!["f".into()] }
        );
        assert_eq!(parse(&["strings".into(), "-8".into()]).unwrap().min, 8);
        assert!(parse(&["strings".into(), "-n".into(), "0".into()]).is_err());
        assert!(parse(&["strings".into(), "-t".into(), "q".into()]).is_err());
        assert!(parse(&["strings".into(), "-z".into()]).is_err());
    }
}
