// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `unzip` applet (#235) over the `zip` crate (MIT), stored and deflate only. Written from the
//! documented behaviour of Info-ZIP's `unzip`, not from any other implementation.
//!
//! `unzip [-loq] [-d dir] archive [file ...]` (`name.zip` is tried when `name` does not exist):
//! - extracts every entry, or those named by the operands or below them (no wildcards), into the
//!   current directory or `-d dir`; `-l` lists them instead; `-q` prints no progress;
//! - an existing file is left alone and reported, unless `-o` (there is no prompt);
//! - refused, with the entry named: a path that is absolute or has a `..`; a path that goes
//!   through a symlink below the target directory (from this archive or already there); an
//!   encrypted entry; a compression method other than stored or deflate;
//! - a symlink entry is made as a symlink; permission bits and the modification time are restored
//!   where the system allows it (directories keep the defaults);
//! - exit status: 0, 1 (an entry failed), 9 (the archive cannot be read), 11 (an operand matched
//!   nothing), 10 (usage).

use crate::iohelp::os_msg;
use crate::zip::{parse_args, Args};
use ::zip::{CompressionMethod, DateTime, ZipArchive};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: unzip [-loq] [-d dir] archive [file ...]";

/// What the central directory says about one entry.
struct Entry {
    name: String,
    size: u64,
    time: Option<DateTime>,
    mode: Option<u32>,
    method: CompressionMethod,
    encrypted: bool,
    dir: bool,
    symlink: bool,
}

fn entry<R: Read + Seek>(a: &mut ZipArchive<R>, i: usize) -> Result<Entry, String> {
    let f = a.by_index_raw(i).map_err(|e| format!("entry {i}: {e}"))?;
    Ok(Entry {
        name: f.name().map_err(|e| format!("entry {i}: {e}"))?.into_owned(),
        size: f.size(),
        time: f.last_modified(),
        mode: f.unix_mode(),
        method: f.compression(),
        encrypted: f.encrypted(),
        dir: f.is_dir(),
        symlink: f.is_symlink(),
    })
}

/// The entry name as a path below the target; `None` when it is absolute, has a `..` or a NUL,
/// or names nothing.
fn safe_rel(name: &str) -> Option<PathBuf> {
    if name.starts_with('/') || name.contains('\0') {
        return None;
    }
    let mut out = PathBuf::new();
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            p => out.push(p),
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// The first symlink among `rel`'s components below `dest`; the last one counts when `last`.
fn symlink_on_the_way(dest: &Path, rel: &Path, last: bool) -> Option<PathBuf> {
    let n = rel.components().count();
    let mut p = dest.to_path_buf();
    for (i, c) in rel.components().enumerate() {
        if i + 1 == n && !last {
            break;
        }
        p.push(c);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Some(p);
        }
    }
    None
}

/// The zip format's local date and time as a file time.
fn file_time(t: DateTime) -> Option<SystemTime> {
    // SAFETY: `tm` is plain data; mktime reads the fields set here and normalises the rest.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = i32::from(t.year()) - 1900;
    tm.tm_mon = i32::from(t.month()) - 1;
    tm.tm_mday = i32::from(t.day());
    tm.tm_hour = i32::from(t.hour());
    tm.tm_min = i32::from(t.minute());
    tm.tm_sec = i32::from(t.second());
    tm.tm_isdst = -1;
    let secs = unsafe { libc::mktime(&mut tm) };
    u64::try_from(secs).ok().map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

/// Extract entry `i` below `dest`. `Ok` is the progress line.
fn extract<R: Read + Seek>(
    a: &mut ZipArchive<R>,
    i: usize,
    e: &Entry,
    dest: &Path,
    shown: &str,
    overwrite: bool,
) -> Result<String, String> {
    let rel = safe_rel(&e.name).ok_or("refused: the path leaves the target directory")?;
    if let Some(link) = symlink_on_the_way(dest, &rel, e.dir) {
        return Err(format!("refused: the path goes through the symlink {}", link.display()));
    }
    if e.encrypted {
        return Err("encrypted entry, not supported".to_string());
    }
    let path = dest.join(&rel);
    let io_err = |err: io::Error| os_msg(&err);
    if e.dir {
        fs::create_dir_all(&path).map_err(io_err)?;
        return Ok(format!("   creating: {shown}"));
    }
    if !matches!(e.method, CompressionMethod::Stored | CompressionMethod::Deflated) {
        return Err(format!("unsupported compression method {}", e.method));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(io_err)?;
    }
    match fs::symlink_metadata(&path) {
        Ok(m) if m.is_dir() => return Err("a directory is in the way".to_string()),
        Ok(_) if !overwrite => return Err("already exists, not overwritten (use -o)".to_string()),
        _ => {}
    }
    // Written beside the target and renamed over it: a bad entry keeps the old file, and a
    // symlink in the way is replaced, never written through.
    let mut tmp = path.clone();
    tmp.as_mut_os_string().push(format!(".unzip{}", std::process::id()));
    let mut src = a.by_index(i).map_err(|e| e.to_string())?;
    if e.symlink {
        let mut target = String::new();
        src.by_ref().take(4096).read_to_string(&mut target).map_err(io_err)?;
        if e.size > 4096 {
            return Err("symlink target is longer than 4096 bytes".to_string());
        }
        std::os::unix::fs::symlink(&target, &tmp).map_err(io_err)?;
        rename_into_place(&tmp, &path)?;
        return Ok(format!("    linking: {shown} -> {target}"));
    }
    let mut out = OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(io_err)?;
    // The read to the end checks the CRC; a bad or short entry leaves no file.
    if let Err(err) = io::copy(&mut src, &mut out) {
        drop(out);
        let _ = fs::remove_file(&tmp);
        return Err(os_msg(&err));
    }
    set_metadata_best_effort(&out, e);
    drop(out);
    rename_into_place(&tmp, &path)?;
    let verb = if e.method == CompressionMethod::Stored { " extracting" } else { "  inflating" };
    Ok(format!("{verb}: {shown}"))
}

fn rename_into_place(tmp: &Path, path: &Path) -> Result<(), String> {
    fs::rename(tmp, path).map_err(|err| {
        let _ = fs::remove_file(tmp);
        os_msg(&err)
    })
}

/// Modification time, then permission bits; a refusal leaves the data in place (as `tar` does).
fn set_metadata_best_effort(f: &File, e: &Entry) {
    if let Some(t) = e.time.and_then(file_time) {
        let _ = f.set_modified(t);
    }
    let bits = e.mode.unwrap_or(0) & 0o777;
    if bits != 0 {
        let _ = f.set_permissions(fs::Permissions::from_mode(bits));
    }
}

/// True when `name` is one of the operands or below one (none = everything). Marks what matched.
fn selected(name: &str, wanted: &[String], matched: &mut [bool]) -> bool {
    let mut hit = wanted.is_empty();
    for (w, m) in wanted.iter().zip(matched.iter_mut()) {
        let w = w.trim_end_matches('/');
        if name.strip_prefix(w).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) {
            *m = true;
            hit = true;
        }
    }
    hit
}

fn run(o: &Args) -> i32 {
    let mut archive = o.operands[0].clone();
    if !Path::new(&archive).exists() && Path::new(&format!("{archive}.zip")).exists() {
        archive.push_str(".zip");
    }
    let mut a = match File::open(&archive)
        .map_err(|e| os_msg(&e))
        .and_then(|f| ZipArchive::new(f).map_err(|e| e.to_string()))
    {
        Ok(a) => a,
        Err(m) => {
            eprintln!("unzip: {archive}: {m}");
            return 9;
        }
    };
    let (list, quiet) = (o.flags.contains('l'), o.flags.contains('q'));
    let overwrite = o.flags.contains('o');
    let dest = PathBuf::from(o.dir.as_deref().unwrap_or("."));
    if !list {
        if let Err(e) = fs::create_dir_all(&dest) {
            eprintln!("unzip: {}: {}", dest.display(), os_msg(&e));
            return 1;
        }
    }
    let out = io::stdout();
    let mut out = out.lock();
    if !quiet {
        let _ = writeln!(out, "Archive:  {archive}");
    }
    if list {
        let _ = writeln!(out, "  Length      Date    Time    Name\n---------  ---------- -----   ----");
    }
    let wanted = &o.operands[1..];
    let mut matched = vec![false; wanted.len()];
    let (mut status, mut count, mut total) = (0, 0u64, 0u64);
    for i in 0..a.len() {
        let e = match entry(&mut a, i) {
            Ok(e) => e,
            Err(m) => {
                eprintln!("unzip: {m}");
                status = 1;
                continue;
            }
        };
        if !selected(&e.name, wanted, &mut matched) {
            continue;
        }
        if list {
            let t = e.time.unwrap_or_default();
            let _ = writeln!(
                out,
                "{:>9}  {:02}-{:02}-{:04} {:02}:{:02}   {}",
                e.size,
                t.month(),
                t.day(),
                t.year(),
                t.hour(),
                t.minute(),
                e.name
            );
            count += 1;
            total += e.size;
            continue;
        }
        let shown = match &o.dir {
            Some(d) => format!("{}/{}", d.trim_end_matches('/'), e.name),
            None => e.name.clone(),
        };
        match extract(&mut a, i, &e, &dest, &shown, overwrite) {
            Ok(line) => {
                if !quiet {
                    let _ = writeln!(out, "{line}");
                }
            }
            Err(m) => {
                eprintln!("unzip: {}: {m}", e.name);
                status = 1;
            }
        }
    }
    if list {
        let files = if count == 1 { "file" } else { "files" };
        let _ = writeln!(out, "---------                     -------\n{total:>9}                     {count} {files}");
    }
    for (w, m) in wanted.iter().zip(matched) {
        if !m {
            eprintln!("unzip: caution: filename not matched:  {w}");
            if status == 0 {
                status = 11;
            }
        }
    }
    status
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match parse_args(&args, "loq", true) {
        Ok(o) if !o.operands.is_empty() => run(&o),
        Ok(_) => {
            eprintln!("{USAGE}");
            10
        }
        Err(m) => {
            eprintln!("unzip: {m}\n{USAGE}");
            10
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_paths_only() {
        assert_eq!(safe_rel("a/./b//c"), Some(PathBuf::from("a/b/c")));
        assert_eq!(safe_rel("d/"), Some(PathBuf::from("d")));
        for bad in ["/etc/x", "../x", "a/../../x", "a/..", "a\0b", "", "./"] {
            assert_eq!(safe_rel(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn selection_is_by_name_or_directory() {
        let wanted = ["d".to_string(), "nope".to_string()];
        let mut matched = [false, false];
        assert!(selected("d/x", &wanted, &mut matched));
        assert!(selected("d", &wanted, &mut matched));
        assert!(!selected("dd/x", &wanted, &mut matched));
        assert_eq!(matched, [true, false]);
        assert!(selected("anything", &[], &mut []));
    }
}
