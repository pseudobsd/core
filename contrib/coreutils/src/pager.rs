// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `more` / `less` without a terminal: copy the files (or stdin) to stdout, as `cat`.
//!
//! uu_more 0.13.0 calls crossterm's `terminal::size()` unconditionally (more.rs:419) and
//! needs a terminal for its key reader. On the console there is no `/dev/tty`, stdout is
//! not a tty and there is no `tput`, so `less file` failed with a bare
//! `less: No such file or directory` after opening the file. When stdout is not a
//! character device (`stdout_is_chr` in lib.rs, the test `ls` uses, #207) `dispatch` runs
//! this instead, which is also what a pager does when its output is not a terminal.
//! Paging on the console needs psshd's terminal shim in this ELF (backlog item).
//!
//! Options uu_more knows are accepted and ignored (`-n N`, `--lines N`, `-F N`,
//! `--from-line N`, `-P PAT`, `--pattern PAT`, `--number N` take a value). `--help`,
//! `--version` and any option uu_more does not know go to uu_more itself, whose argument
//! parsing exits before it touches the terminal.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

use crate::iohelp::os_msg;

/// Short options that take a value (rest of the cluster or the next argument).
const SHORT_VAL: &[u8] = b"nFP";
/// Short options that take none.
const SHORT_FLAG: &[u8] = b"dfelpcsu";
const LONG_VAL: &[&str] = &["lines", "number", "from-line", "pattern"];
const LONG_FLAG: &[&str] = &[
    "silent",
    "logical",
    "exit-on-eof",
    "no-pause",
    "print-over",
    "clean-print",
    "squeeze",
    "plain",
];

/// Split argv (without argv[0]) into file operands; `None` when uu_more must handle it
/// (help, version, an unknown option, a missing option value).
fn operands(args: &[OsString]) -> Option<Vec<OsString>> {
    let mut files = Vec::new();
    let mut i = 0;
    let mut only_files = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        let s = match a.to_str() {
            Some(s) if !only_files && s.starts_with('-') && s != "-" => s,
            _ => {
                files.push(a.clone());
                continue;
            }
        };
        if s == "--" {
            only_files = true;
        } else if let Some(long) = s.strip_prefix("--") {
            let (name, has_eq) = match long.split_once('=') {
                Some((n, _)) => (n, true),
                None => (long, false),
            };
            if LONG_VAL.contains(&name) {
                if !has_eq {
                    args.get(i)?;
                    i += 1;
                }
            } else if !LONG_FLAG.contains(&name) || has_eq {
                return None;
            }
        } else {
            let b = s.as_bytes();
            for (k, c) in b.iter().enumerate().skip(1) {
                if SHORT_VAL.contains(c) {
                    if k + 1 == b.len() {
                        args.get(i)?;
                        i += 1;
                    }
                    break;
                } else if !SHORT_FLAG.contains(c) {
                    return None;
                }
            }
        }
    }
    Some(files)
}

/// Run `more`/`less` as `cat`. `None` means: let uu_more handle these arguments.
pub fn run_as_cat(name: &str, args: &[OsString]) -> Option<i32> {
    let files = operands(args.get(1..).unwrap_or(&[]))?;
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut rc = 0;
    if files.is_empty() && io::copy(&mut io::stdin().lock(), &mut out).is_err() {
        return Some(1);
    }
    for f in &files {
        let r = if f == "-" {
            io::copy(&mut io::stdin().lock(), &mut out)
        } else {
            let p = Path::new(f);
            if p.is_dir() {
                eprintln!("{name}: {}: Is a directory", p.display());
                rc = 1;
                continue;
            }
            match File::open(p) {
                Ok(mut fh) => io::copy(&mut fh, &mut out),
                Err(e) => {
                    eprintln!("{name}: cannot open {}: {}", p.display(), os_msg(&e));
                    rc = 1;
                    continue;
                }
            }
        };
        if let Err(e) = r {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Some(1);
            }
            eprintln!("{name}: {}: {}", Path::new(f).display(), os_msg(&e));
            rc = 1;
        }
    }
    if out.flush().is_err() {
        return Some(1);
    }
    Some(rc)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ops(v: &[&str]) -> Option<Vec<String>> {
        let a: Vec<OsString> = v.iter().map(OsString::from).collect();
        operands(&a).map(|f| f.into_iter().map(|s| s.into_string().unwrap()).collect())
    }

    #[test]
    fn options_are_skipped_with_their_values() {
        assert_eq!(ops(&["-n", "5", "a"]), Some(vec!["a".into()]));
        assert_eq!(ops(&["-n5", "-s", "a", "b"]), Some(vec!["a".into(), "b".into()]));
        assert_eq!(ops(&["--lines", "5", "--squeeze", "a"]), Some(vec!["a".into()]));
        assert_eq!(ops(&["--pattern=x", "a"]), Some(vec!["a".into()]));
        assert_eq!(ops(&["-sP", "pat", "a"]), Some(vec!["a".into()]));
        assert_eq!(ops(&["--", "-n", "-"]), Some(vec!["-n".into(), "-".into()]));
        assert_eq!(ops(&[]), Some(vec![]));
    }

    #[test]
    fn help_version_unknown_and_missing_values_go_to_uu_more() {
        assert_eq!(ops(&["--help"]), None);
        assert_eq!(ops(&["-V"]), None);
        assert_eq!(ops(&["-z", "a"]), None);
        assert_eq!(ops(&["-n"]), None);
        assert_eq!(ops(&["--lines"]), None);
        assert_eq!(ops(&["--squeeze=1"]), None);
    }
}
