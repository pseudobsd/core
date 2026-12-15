// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `md5` applet (#191.1): FreeBSD's MD5 digest tool. `md5sum` (uu_md5sum) stays the GNU-style
//! one. Written from the documented output shapes, not from any other implementation.
//!
//! `md5 [-pqr] [-s string] [file ...]`:
//! - a file prints `MD5 (file) = <hash>`; `-r` prints `<hash> file` instead;
//! - `-s string` hashes the string and prints `MD5 ("string") = <hash>` (`-r`: `<hash> "string"`);
//! - `-q` prints the bare hash only (it wins over `-r`);
//! - no file operand (or `-`) hashes stdin and prints the bare hash; `-p` also echoes stdin to
//!   stdout first.
//!
//! Options may follow operands. `-t` and `-x` (self-test, timing) are not implemented.
//!
//! The hash is computed by the `md-5` crate (MIT OR Apache-2.0, already in the tree via uucore).

use crate::iohelp::os_msg;
use md5::{Digest, Md5};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};

const USAGE: &str = "usage: md5 [-pqr] [-s string] [file ...]";

fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Hash a reader; `echo` copies every chunk to stdout too (`-p`).
fn hash_reader(r: &mut dyn Read, echo: bool) -> io::Result<String> {
    let mut h = Md5::new();
    let mut buf = [0u8; 8192];
    let out = io::stdout();
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        h.update(&buf[..n]);
        if echo {
            out.lock().write_all(&buf[..n])?;
        }
    }
    Ok(hex(&h.finalize()))
}

/// One result line. `label` is `file` or `"string"` (quotes included for `-s`).
pub fn format_line(hash: &str, label: &str, reverse: bool, quiet: bool) -> String {
    if quiet {
        hash.to_string()
    } else if reverse {
        format!("{hash} {label}")
    } else {
        format!("MD5 ({label}) = {hash}")
    }
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let (mut quiet, mut reverse, mut pass) = (false, false, false);
    let mut strings: Vec<String> = Vec::new();
    let mut files: Vec<String> = Vec::new();
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        if flags_done || a == "-" || !a.starts_with('-') {
            files.push(a.clone());
            continue;
        }
        if a == "--" {
            flags_done = true;
            continue;
        }
        let mut cs = a[1..].chars();
        while let Some(c) = cs.next() {
            match c {
                'q' => quiet = true,
                'r' => reverse = true,
                'p' => pass = true,
                's' => {
                    // The string is the rest of this word, else the next word.
                    let rest: String = cs.by_ref().collect();
                    if !rest.is_empty() {
                        strings.push(rest);
                    } else if i < args.len() {
                        strings.push(args[i].clone());
                        i += 1;
                    } else {
                        eprintln!("md5: option requires an argument -- s\n{USAGE}");
                        return 1;
                    }
                }
                _ => {
                    eprintln!("md5: illegal option -- {c}\n{USAGE}");
                    return 1;
                }
            }
        }
    }
    let mut status = 0;
    let mut out = io::stdout().lock();
    for s in &strings {
        let h = hex(&Md5::digest(s.as_bytes()));
        let _ = writeln!(out, "{}", format_line(&h, &format!("\"{s}\""), reverse, quiet));
    }
    if files.is_empty() && strings.is_empty() {
        files.push("-".to_string());
    }
    drop(out);
    for f in &files {
        if f == "-" {
            match hash_reader(&mut io::stdin().lock(), pass) {
                Ok(h) => {
                    let _ = writeln!(io::stdout(), "{h}");
                }
                Err(e) => {
                    eprintln!("md5: stdin: {}", os_msg(&e));
                    status = 1;
                }
            }
            continue;
        }
        match File::open(f).and_then(|mut fh| hash_reader(&mut fh, false)) {
            Ok(h) => {
                let _ = writeln!(io::stdout(), "{}", format_line(&h, f, reverse, quiet));
            }
            Err(e) => {
                eprintln!("md5: {f}: {}", os_msg(&e));
                status = 1;
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_string_hash_is_the_rfc_1321_vector() {
        assert_eq!(hex(&Md5::digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&Md5::digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn line_shapes() {
        let h = "900150983cd24fb0d6963f7d28e17f72";
        assert_eq!(format_line(h, "f", false, false), format!("MD5 (f) = {h}"));
        assert_eq!(format_line(h, "f", true, false), format!("{h} f"));
        assert_eq!(format_line(h, "f", true, true), h);
    }
}
