// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `gzip`, `gunzip` and `zcat` applets (#188.1) over the `flate2` crate (MIT OR Apache-2.0).
//! Written from the documented behaviour of the BSD/GNU tools, not from any other implementation.
//!
//! `gzip [-cdfk1-9] [file ...]`: a file becomes `file.gz` (the original is removed unless `-k`);
//! `-c` writes to stdout and keeps the original; `-d` decompresses (so does the name `gunzip`;
//! `zcat` is `gunzip -c`); no file operand (or `-`) filters stdin to stdout. `-f` overwrites an
//! existing output. Decompression reads every member of a multi-member file, and names `.gz`,
//! `-gz`, `.z`, `_z` (removed) and `.tgz`, `.taz` (become `.tar`) are known.
//! `-t` tests an archive; `-n -N -q -v` are accepted and ignored. A symlink, directory or special file
//! is refused. `.Z` (compress(1) LZW) is not supported. `-l`, `-r` and `-S` are not implemented.

use crate::iohelp::os_msg;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::time::UNIX_EPOCH;

/// What the applet was asked to do after the name and the options are applied.
#[derive(Debug, PartialEq)]
struct Opts {
    decompress: bool,
    stdout: bool,
    force: bool,
    keep: bool,
    test: bool,
    level: u32,
    files: Vec<String>,
}

fn usage(name: &str) -> String {
    format!("usage: {name} [-cdfkt123456789] [file ...]")
}

/// Parse the argument words (after the applet name). `Err` is the message to print.
fn parse(name: &str, args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        decompress: name == "gunzip" || name == "zcat",
        stdout: name == "zcat",
        force: false,
        keep: false,
        test: false,
        level: 6,
        files: Vec::new(),
    };
    let mut flags_done = false;
    for a in args {
        if flags_done || a == "-" || !a.starts_with('-') {
            o.files.push(a.clone());
            continue;
        }
        match a.as_str() {
            "--" => flags_done = true,
            "--stdout" | "--to-stdout" => o.stdout = true,
            "--decompress" | "--uncompress" => o.decompress = true,
            "--force" => o.force = true,
            "--keep" => o.keep = true,
            "--fast" => o.level = 1,
            "--best" => o.level = 9,
            s if s.starts_with("--") => return Err(format!("{name}: unrecognized option `{s}'\n{}", usage(name))),
            s => {
                for c in s[1..].chars() {
                    match c {
                        'c' => o.stdout = true,
                        'd' => o.decompress = true,
                        'f' => o.force = true,
                        'k' => o.keep = true,
                        't' => {
                            o.test = true;
                            o.decompress = true;
                        }
                        'q' | 'n' | 'N' | 'v' => {}
                        '1'..='9' => o.level = c as u32 - '0' as u32,
                        _ => return Err(format!("{name}: illegal option -- {c}\n{}", usage(name))),
                    }
                }
            }
        }
    }
    Ok(o)
}

/// The output name for decompressing `file`, or None for an unknown suffix.
fn decompressed_name(file: &str) -> Option<String> {
    for suf in [".gz", "-gz", ".z", "_z"] {
        if let Some(stem) = file.strip_suffix(suf) {
            if !stem.is_empty() {
                return Some(stem.to_string());
            }
        }
    }
    for suf in [".tgz", ".taz"] {
        if let Some(stem) = file.strip_suffix(suf) {
            if !stem.is_empty() {
                return Some(format!("{stem}.tar"));
            }
        }
    }
    None
}

/// Compress `r` into `w` with the given header mtime (seconds, 0 = unknown).
pub fn compress(r: &mut dyn Read, w: &mut dyn Write, level: u32, mtime: u32) -> io::Result<()> {
    let mut enc: GzEncoder<&mut dyn Write> =
        GzBuilder::new().mtime(mtime).write(w, Compression::new(level));
    io::copy(r, &mut enc)?;
    enc.finish()?;
    Ok(())
}

/// Decompress every gzip member of `r` into `w`.
pub fn decompress(r: &mut dyn Read, w: &mut dyn Write) -> io::Result<()> {
    let mut dec = MultiGzDecoder::new(r);
    io::copy(&mut dec, w)?;
    Ok(())
}

fn mtime_secs(md: &fs::Metadata) -> u32 {
    md.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0)
}

/// Run one file operand; Ok(code) where 0 = done, 2 = a warning (gzip's own code for it).
fn one_file(name: &str, o: &Opts, file: &str) -> Result<i32, String> {
    // Not `metadata`: a symlink is refused (never compressed and then unlinked), as are
    // directories and special files.
    let md = fs::symlink_metadata(file).map_err(|e| format!("{name}: {file}: {}", os_msg(&e)))?;
    if md.is_dir() {
        eprintln!("{name}: {file} is a directory -- ignored");
        return Ok(2);
    }
    if !md.is_file() {
        eprintln!("{name}: {file} is not a regular file -- ignored");
        return Ok(2);
    }
    let mut input = File::open(file).map_err(|e| format!("{name}: {file}: {}", os_msg(&e)))?;
    if o.test {
        decompress(&mut input, &mut io::sink()).map_err(|e| format!("{name}: {file}: {}", os_msg(&e)))?;
        return Ok(0);
    }
    if o.stdout {
        let out = io::stdout();
        let mut out = out.lock();
        let r = if o.decompress {
            decompress(&mut input, &mut out)
        } else {
            compress(&mut input, &mut out, o.level, mtime_secs(&md))
        };
        r.and_then(|_| out.flush()).map_err(|e| format!("{name}: {file}: {}", os_msg(&e)))?;
        return Ok(0);
    }
    let target = if o.decompress {
        match decompressed_name(file) {
            Some(t) => t,
            None => {
                eprintln!("{name}: {file}: unknown suffix -- ignored");
                return Ok(2);
            }
        }
    } else {
        if file.ends_with(".gz") {
            eprintln!("{name}: {file} already has .gz suffix -- unchanged");
            return Ok(2);
        }
        format!("{file}.gz")
    };
    let mut oo = OpenOptions::new();
    oo.write(true);
    if o.force {
        oo.create(true).truncate(true);
    } else {
        oo.create_new(true);
    }
    let mut out = oo.open(&target).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{name}: {target} already exists; not overwritten")
        } else {
            format!("{name}: {target}: {}", os_msg(&e))
        }
    })?;
    let r = if o.decompress {
        decompress(&mut input, &mut out)
    } else {
        compress(&mut input, &mut out, o.level, mtime_secs(&md))
    };
    if let Err(e) = r.and_then(|_| out.flush()) {
        drop(out);
        let _ = fs::remove_file(&target);
        return Err(format!("{name}: {file}: {}", os_msg(&e)));
    }
    drop(out);
    let _ = fs::set_permissions(&target, md.permissions());
    if !o.keep {
        fs::remove_file(file).map_err(|e| format!("{name}: {file}: {}", os_msg(&e)))?;
    }
    Ok(0)
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let mut args = args.map(|a| a.to_string_lossy().into_owned());
    let name = args.next().unwrap_or_else(|| "gzip".to_string());
    let name = name.rsplit('/').next().unwrap_or("gzip").to_string();
    let rest: Vec<String> = args.collect();
    let mut o = match parse(&name, &rest) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("{m}");
            return 1;
        }
    };
    if o.files.is_empty() {
        o.files.push("-".to_string());
    }
    let mut status = 0;
    for f in &o.files.clone() {
        if f == "-" {
            let out = io::stdout();
            let mut out = out.lock();
            let r = if o.test {
                decompress(&mut io::stdin().lock(), &mut io::sink())
            } else if o.decompress {
                decompress(&mut io::stdin().lock(), &mut out)
            } else {
                compress(&mut io::stdin().lock(), &mut out, o.level, 0)
            };
            if let Err(e) = r.and_then(|_| out.flush()) {
                eprintln!("{name}: stdin: {}", os_msg(&e));
                status = 1;
            }
            continue;
        }
        match one_file(&name, &o, f) {
            Ok(0) => {}
            Ok(c) => status = status.max(c),
            Err(m) => {
                eprintln!("{m}");
                status = 1;
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn round_trip_in_memory_and_multi_member() {
        let mut gz = Vec::new();
        compress(&mut &b"hello "[..], &mut gz, 6, 0).unwrap();
        compress(&mut &b"world"[..], &mut gz, 1, 0).unwrap();
        let mut out = Vec::new();
        decompress(&mut &gz[..], &mut out).unwrap();
        assert_eq!(out, b"hello world");
        assert_eq!(&gz[..2], &[0x1f, 0x8b]);
    }

    #[test]
    fn parse_names_and_flags() {
        let o = parse("zcat", &w(&["a.gz"])).unwrap();
        assert!(o.decompress && o.stdout && o.files == ["a.gz"]);
        let o = parse("gzip", &w(&["-dk9", "-c", "f"])).unwrap();
        assert!(o.decompress && o.keep && o.stdout && o.level == 9);
        assert!(parse("gzip", &w(&["-z"])).is_err());
        let o = parse("gzip", &w(&["--", "-x"])).unwrap();
        assert_eq!(o.files, ["-x"]);
    }

    #[test]
    fn suffixes() {
        assert_eq!(decompressed_name("a.txt.gz").as_deref(), Some("a.txt"));
        assert_eq!(decompressed_name("a.tgz").as_deref(), Some("a.tar"));
        assert_eq!(decompressed_name("a.txt"), None);
        assert_eq!(decompressed_name(".gz"), None);
    }
}
