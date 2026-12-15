// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `hexdump` applet (#187): the canonical hex+ASCII dump, written from the documented
//! `hexdump -C` layout (offset, two groups of eight bytes, `|ascii|`), not from any
//! other implementation's source.
//!
//! `hexdump [-C] [-v] [-n length] [-s skip] [file ...]`. Only the canonical format is
//! implemented, so `-C` is accepted and also the default. Without `-v` a run of identical
//! 16-byte lines is shown as one line and a `*`. Several files are dumped as one
//! concatenated stream; no file operand (or `-`) reads stdin. Empty input prints nothing.

use crate::iohelp::{os_msg, parse_count};
use std::ffi::OsString;
use std::io::{self, Read, Write};

/// The name the command was typed as (`hexdump` or `hd`, #239): the basename of args[0].
fn prog(args: &[String]) -> &str {
    args.first().and_then(|a| a.rsplit('/').next()).unwrap_or("hexdump")
}

fn usage(prog: &str) -> String {
    format!("usage: {prog} [-C] [-v] [-n length] [-s skip] [file ...]")
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Opts {
    pub verbose: bool,
    pub length: Option<u64>,
    pub skip: u64,
    pub files: Vec<String>,
}

/// Parse `args` (args[0] is the program name). `Err` is the message for stderr.
pub fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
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
        // Short flags combine (`-Cv`); `-n` and `-s` take a value, attached or next.
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0;
        while j < chars.len() {
            let c = chars[j];
            j += 1;
            match c {
                'C' => {}
                'v' => o.verbose = true,
                'n' | 's' => {
                    let rest: String = chars[j..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else if i < args.len() {
                        i += 1;
                        args[i - 1].clone()
                    } else {
                        return Err(format!("option requires an argument -- {c}\n{}", usage(prog(args))));
                    };
                    let n = parse_count(&val).ok_or_else(|| format!("bad number: {val}"))?;
                    if c == 'n' {
                        o.length = Some(n);
                    } else {
                        o.skip = n;
                    }
                    j = chars.len();
                }
                other => return Err(format!("unknown option -- {other}\n{}", usage(prog(args)))),
            }
        }
    }
    Ok(o)
}

/// One canonical line for `chunk` (1..=16 bytes) at `offset`, with its newline.
pub fn line(offset: u64, chunk: &[u8]) -> String {
    let mut s = format!("{offset:08x}  ");
    for i in 0..16 {
        if let Some(b) = chunk.get(i) {
            s.push_str(&format!("{b:02x} "));
        } else {
            s.push_str("   ");
        }
        if i == 7 {
            s.push(' ');
        }
    }
    s.push_str(" |");
    for &b in chunk {
        s.push(if (0x20..=0x7e).contains(&b) { b as char } else { '.' });
    }
    s.push_str("|\n");
    s
}

/// Fill `buf` from `r` until it is full or the stream ends; the count read.
fn fill(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Dump the whole of `r` per `o` (skip, length, `-v`) to `out`.
pub fn dump(r: &mut dyn Read, out: &mut dyn Write, o: &Opts) -> io::Result<()> {
    // Skip by reading and discarding: stdin and pipes cannot seek.
    let mut skipped = 0u64;
    let mut sink = [0u8; 4096];
    while skipped < o.skip {
        let want = (o.skip - skipped).min(sink.len() as u64) as usize;
        let n = fill(r, &mut sink[..want])?;
        if n == 0 {
            return Ok(());
        }
        skipped += n as u64;
    }
    let mut offset = o.skip;
    let mut left = o.length;
    let mut prev: Option<[u8; 16]> = None;
    let mut star = false;
    let mut any = false;
    loop {
        let want = match left {
            Some(l) => l.min(16) as usize,
            None => 16,
        };
        if want == 0 {
            break;
        }
        let mut buf = [0u8; 16];
        let n = fill(r, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        any = true;
        if let Some(l) = left.as_mut() {
            *l -= n as u64;
        }
        if !o.verbose && n == 16 && prev == Some(buf) {
            if !star {
                out.write_all(b"*\n")?;
                star = true;
            }
        } else {
            out.write_all(line(offset, &buf[..n]).as_bytes())?;
            star = false;
        }
        prev = if n == 16 { Some(buf) } else { None };
        offset += n as u64;
        if n < want {
            break;
        }
    }
    if any {
        writeln!(out, "{offset:08x}")?;
    }
    Ok(())
}

pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let name = prog(&args);
    let o = match parse(&args) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("{name}: {m}");
            return 1;
        }
    };
    let mut status = 0;
    let mut readers: Vec<Box<dyn Read>> = Vec::new();
    if o.files.is_empty() {
        readers.push(Box::new(io::stdin()));
    }
    for f in &o.files {
        if f == "-" {
            readers.push(Box::new(io::stdin()));
        } else {
            match std::fs::File::open(f) {
                Ok(h) => readers.push(Box::new(h)),
                Err(e) => {
                    eprintln!("{name}: {f}: {}", os_msg(&e));
                    status = 1;
                }
            }
        }
    }
    let mut stream: Box<dyn Read> = Box::new(io::empty());
    for r in readers {
        stream = Box::new(stream.chain(r));
    }
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    if let Err(e) = dump(&mut stream, &mut out, &o).and_then(|_| out.flush()) {
        // A closed pipe (`hexdump | head`) is not an error worth a message.
        if e.kind() != io::ErrorKind::BrokenPipe {
            eprintln!("{name}: {}", os_msg(&e));
        }
        return 1;
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(data: &[u8], o: &Opts) -> String {
        let mut out = Vec::new();
        dump(&mut &data[..], &mut out, o).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn a_full_line_and_a_partial_one() {
        let d: Vec<u8> = (0x41..0x41 + 20).collect();
        let s = run(&d, &Opts::default());
        assert_eq!(
            s,
            "00000000  41 42 43 44 45 46 47 48  49 4a 4b 4c 4d 4e 4f 50  |ABCDEFGHIJKLMNOP|\n\
             00000010  51 52 53 54                                       |QRST|\n\
             00000014\n"
        );
    }

    #[test]
    fn non_printables_are_dots() {
        let s = run(&[0x7f, b'E', 0, 0x0a], &Opts::default());
        assert!(s.contains("|.E..|"), "{s}");
    }

    #[test]
    fn identical_lines_collapse_to_a_star_unless_verbose() {
        let d = [7u8; 64];
        let s = run(&d, &Opts::default());
        assert_eq!(s.lines().count(), 3, "{s}"); // the first line, `*`, the end offset
        assert!(s.contains("\n*\n"), "{s}");
        assert!(s.ends_with("00000040\n"), "{s}");
        let v = run(&d, &Opts { verbose: true, ..Opts::default() });
        assert_eq!(v.lines().count(), 5, "{v}");
        assert!(!v.contains('*'));
    }

    #[test]
    fn empty_input_prints_nothing() {
        assert_eq!(run(&[], &Opts::default()), "");
    }

    #[test]
    fn skip_and_length() {
        let d: Vec<u8> = (0..32).collect();
        let s = run(&d, &Opts { skip: 4, length: Some(3), ..Opts::default() });
        assert!(s.starts_with("00000004  04 05 06 "), "{s}");
        assert!(s.ends_with("|...|\n00000007\n"), "{s}");
    }

    #[test]
    fn parse_flags_and_files() {
        let a: Vec<String> = ["hexdump", "-Cv", "-n", "8", "-s4", "f", "-"].map(String::from).to_vec();
        let o = parse(&a).unwrap();
        assert_eq!(
            o,
            Opts { verbose: true, length: Some(8), skip: 4, files: vec!["f".into(), "-".into()] }
        );
        assert!(parse(&["hexdump".into(), "-x".into()]).is_err());
        assert!(parse(&["hexdump".into(), "-n".into()]).is_err());
    }
}
