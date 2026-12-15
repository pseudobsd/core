// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `zip` applet (#235) over the `zip` crate (MIT), stored and deflate only. Written from the
//! documented behaviour of Info-ZIP's `zip`, not from any other implementation. `unzip` is in
//! `unzip.rs`; the helpers both use are here.
//!
//! `zip [-rq] archive path ...` (an archive name with no `.` gets `.zip`):
//! - a directory is stored with everything below it under `-r`, else as its own entry only;
//!   symlinks are followed (their target's contents are stored); FIFOs, sockets and devices are
//!   skipped with a warning; the archive being written is never stored in itself;
//! - member names lose a leading `/`, `.` and `..`, so `unzip` here accepts what `zip` wrote;
//! - an existing archive is updated: entries with the same name are replaced, the rest are kept
//!   (copied as they are). The new archive is written beside the old one and renamed over it;
//! - exit status: 0, 12 (nothing to do, archive untouched), 18 (some paths were skipped), 3 (the
//!   existing file is not a zip archive), 1 (the archive could not be written), 10 (usage).
//!
//! Not implemented: every other option (`-y -d -u -m -j -x -i -e -0..-9`, ...), writing to
//! stdout, and encryption.

use crate::iohelp::os_msg;
use ::zip::write::SimpleFileOptions;
use ::zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: zip [-rq] archive path ...";

/// The options and operands of a `zip` or `unzip` command line.
#[derive(Debug, PartialEq, Default)]
pub(crate) struct Args {
    /// The option letters seen, `-d`'s excluded.
    pub flags: String,
    /// `-d dir` (only when `-d` is in `takes_value`).
    pub dir: Option<String>,
    pub operands: Vec<String>,
}

/// Split argument words: option letters may be grouped and may follow operands (`unzip a.zip -d
/// x`); `--` ends the options. A letter outside `known` (and not `-d` when `dir_option`) is an error.
pub(crate) fn parse_args(args: &[String], known: &str, dir_option: bool) -> Result<Args, String> {
    let mut o = Args::default();
    let mut it = args.iter();
    let mut flags_done = false;
    while let Some(a) = it.next() {
        if flags_done || a.len() < 2 || !a.starts_with('-') {
            o.operands.push(a.clone());
        } else if a == "--" {
            flags_done = true;
        } else {
            let mut cs = a[1..].chars();
            while let Some(c) = cs.next() {
                if c == 'd' && dir_option {
                    let rest: String = cs.by_ref().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        it.next().cloned().ok_or("option requires an argument -- d")?
                    };
                    o.dir = Some(val);
                } else if known.contains(c) {
                    o.flags.push(c);
                } else {
                    return Err(format!("illegal option -- {c}"));
                }
            }
        }
    }
    Ok(o)
}

/// A file time as the zip format's local date and time; `None` outside 1980..=2107.
fn dos_time(t: SystemTime) -> Option<DateTime> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs() as libc::time_t;
    // SAFETY: `tm` is plain data that localtime_r fills; a null return is checked.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
        return None;
    }
    DateTime::from_date_and_time(
        u16::try_from(tm.tm_year + 1900).ok()?,
        (tm.tm_mon + 1) as u8,
        tm.tm_mday as u8,
        tm.tm_hour as u8,
        tm.tm_min as u8,
        tm.tm_sec as u8,
    )
    .ok()
}

/// The member name for a path operand: no leading `/`, no `.`, and `..` resolved by name.
fn member_name(p: &Path) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for c in p.components() {
        match c {
            Component::Normal(s) => parts.push(s.to_str()?),
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    Some(parts.join("/"))
}

/// One entry to add. A directory's `name` ends in `/`.
struct Source {
    path: PathBuf,
    name: String,
    meta: fs::Metadata,
}

struct Walk {
    recurse: bool,
    /// (device, inode) of the archive and the temporary file: never stored.
    skip: Vec<(u64, u64)>,
    /// The directories above the current one, so a symlink loop ends.
    above: Vec<(u64, u64)>,
    /// Member name -> (device, inode) of what it came from.
    seen: HashMap<String, (u64, u64)>,
    found: Vec<Source>,
    skipped: bool,
}

impl Walk {
    fn warn(&mut self, what: &str, path: &Path) {
        eprintln!("zip warning: {what}: {}", path.display());
        self.skipped = true;
    }

    /// True the first time `name` is taken; a second, different file of that name is reported.
    fn claim(&mut self, name: &str, id: (u64, u64), path: &Path) -> bool {
        match self.seen.get(name) {
            None => {
                self.seen.insert(name.to_string(), id);
                true
            }
            Some(&first) => {
                // A directory named twice adds nothing new; a lost file is worth a warning.
                if first != id && !name.ends_with('/') {
                    self.warn("name already taken, skipped", path);
                }
                false
            }
        }
    }

    fn add(&mut self, path: &Path) {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return self.warn("name not matched", path),
            Err(e) => return self.warn(&os_msg(&e), path),
        };
        let id = (meta.dev(), meta.ino());
        if self.skip.contains(&id) {
            return;
        }
        let Some(mut name) = member_name(path) else {
            return self.warn("name is not UTF-8, skipped", path);
        };
        if meta.is_dir() {
            // `.` has no entry of its own.
            if !name.is_empty() {
                name.push('/');
                if self.claim(&name, id, path) {
                    self.found.push(Source { path: path.to_path_buf(), name, meta });
                }
            }
            if !self.recurse {
                return;
            }
            if self.above.contains(&id) {
                return self.warn("symlink loop, skipped", path);
            }
            let kids: io::Result<Vec<_>> = fs::read_dir(path).and_then(|d| d.collect());
            let mut kids = match kids {
                Ok(k) => k,
                Err(e) => return self.warn(&os_msg(&e), path),
            };
            kids.sort_by_key(|k| k.file_name());
            self.above.push(id);
            for k in kids {
                self.add(&k.path());
            }
            self.above.pop();
        } else if meta.is_file() {
            if self.claim(&name, id, path) {
                self.found.push(Source { path: path.to_path_buf(), name, meta });
            }
        } else {
            self.warn("not a regular file, skipped", path);
        }
    }
}

fn options_for(meta: &fs::Metadata) -> SimpleFileOptions {
    let mut o = SimpleFileOptions::default()
        .unix_permissions(meta.permissions().mode() & 0o7777)
        .compression_method(if meta.len() == 0 { CompressionMethod::Stored } else { CompressionMethod::Deflated })
        // Deflate can grow incompressible data a little, so switch before 4 GiB.
        .large_file(meta.len() >= 0xf000_0000);
    if let Some(t) = meta.modified().ok().and_then(dos_time) {
        o = o.last_modified_time(t);
    }
    o
}

fn zip_msg(e: ::zip::result::ZipError) -> String {
    match e {
        ::zip::result::ZipError::Io(e) => os_msg(&e),
        other => other.to_string(),
    }
}

/// Write the new archive into `out`: the found entries, then the old archive's other entries.
/// Returns how many found entries went in.
fn write_archive(
    out: File,
    old: &mut Option<ZipArchive<File>>,
    walk: &mut Walk,
    quiet: bool,
) -> Result<usize, String> {
    let mut old_names = HashSet::new();
    if let Some(a) = old {
        for i in 0..a.len() {
            let f = a.by_index_raw(i).map_err(zip_msg)?;
            old_names.insert(f.name_raw().to_vec());
        }
    }
    let mut w = ZipWriter::new(out);
    let mut written: HashSet<Vec<u8>> = HashSet::new();
    let found = std::mem::take(&mut walk.found);
    for s in found {
        // Open before the entry is started: an unreadable file leaves no entry behind.
        let file = if s.meta.is_dir() {
            None
        } else {
            match File::open(&s.path) {
                Ok(f) => Some(f),
                Err(e) => {
                    walk.warn(&os_msg(&e), &s.path);
                    continue;
                }
            }
        };
        if !quiet {
            let verb = if old_names.contains(s.name.as_bytes()) { "updating" } else { "  adding" };
            println!("{verb}: {}", s.name);
        }
        match file {
            None => w.add_directory(s.name.as_str(), options_for(&s.meta)).map_err(zip_msg)?,
            Some(mut f) => {
                w.start_file(s.name.as_str(), options_for(&s.meta)).map_err(zip_msg)?;
                io::copy(&mut f, &mut w).map_err(|e| format!("{}: {}", s.path.display(), os_msg(&e)))?;
            }
        }
        written.insert(s.name.into_bytes());
    }
    let added = written.len();
    if let Some(a) = old {
        for i in 0..a.len() {
            let f = a.by_index_raw(i).map_err(zip_msg)?;
            if !written.contains(f.name_raw()) {
                w.raw_copy_file(f).map_err(zip_msg)?;
            }
        }
    }
    w.finish().map_err(zip_msg)?;
    Ok(added)
}

fn run(o: &Args) -> i32 {
    let mut archive = PathBuf::from(&o.operands[0]);
    if archive.extension().is_none() {
        archive.as_mut_os_string().push(".zip");
    }
    let shown = archive.display().to_string();
    let (mut old, mut old_meta) = (None, None);
    match File::open(&archive) {
        Ok(f) => {
            old_meta = f.metadata().ok();
            match ZipArchive::new(f) {
                Ok(a) => old = Some(a),
                Err(e) => {
                    eprintln!("zip error: {shown}: {}", zip_msg(e));
                    return 3;
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            eprintln!("zip error: {shown}: {}", os_msg(&e));
            return 1;
        }
    }
    let mut tmp = archive.clone();
    tmp.as_mut_os_string().push(format!(".tmp{}", std::process::id()));
    let out = match OpenOptions::new().read(true).write(true).create_new(true).open(&tmp) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("zip error: {}: {}", tmp.display(), os_msg(&e));
            return 1;
        }
    };
    let skip = old_meta.iter().cloned().chain(out.metadata().ok()).map(|m| (m.dev(), m.ino())).collect();
    let mut walk = Walk {
        recurse: o.flags.contains('r'),
        skip,
        above: Vec::new(),
        seen: HashMap::new(),
        found: Vec::new(),
        skipped: false,
    };
    for p in &o.operands[1..] {
        walk.add(Path::new(p));
    }
    let r = if walk.found.is_empty() { Ok(0) } else { write_archive(out, &mut old, &mut walk, o.flags.contains('q')) };
    let status = match r {
        Ok(0) => {
            eprintln!("zip error: Nothing to do! ({shown})");
            12
        }
        Ok(_) => {
            if let Some(m) = &old_meta {
                let _ = fs::set_permissions(&tmp, m.permissions());
            }
            match fs::rename(&tmp, &archive) {
                Ok(()) => return if walk.skipped { 18 } else { 0 },
                Err(e) => {
                    eprintln!("zip error: {shown}: {}", os_msg(&e));
                    1
                }
            }
        }
        Err(m) => {
            eprintln!("zip error: {m}");
            1
        }
    };
    let _ = fs::remove_file(&tmp);
    status
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match parse_args(&args, "rq", false) {
        Ok(o) if o.operands.len() >= 2 && o.operands[0] != "-" => run(&o),
        Ok(_) => {
            eprintln!("{USAGE}");
            10
        }
        Err(m) => {
            eprintln!("zip: {m}\n{USAGE}");
            10
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn options_group_follow_operands_and_end_at_dashes() {
        let o = parse_args(&w(&["a.zip", "-rq", "d", "--", "-x"]), "rq", false).unwrap();
        assert_eq!((o.flags.as_str(), o.operands), ("rq", w(&["a.zip", "d", "-x"])));
        let o = parse_args(&w(&["a.zip", "-od", "out"]), "o", true).unwrap();
        assert_eq!((o.flags.as_str(), o.dir.as_deref()), ("o", Some("out")));
        assert_eq!(parse_args(&w(&["-dout"]), "", true).unwrap().dir.as_deref(), Some("out"));
        assert!(parse_args(&w(&["-d"]), "", true).is_err());
        assert!(parse_args(&w(&["-d"]), "rq", false).is_err());
        assert!(parse_args(&w(&["-y"]), "rq", false).is_err());
    }

    #[test]
    fn names_drop_root_dot_and_dotdot() {
        assert_eq!(member_name(Path::new("/a/b/")).as_deref(), Some("a/b"));
        assert_eq!(member_name(Path::new("./a")).as_deref(), Some("a"));
        assert_eq!(member_name(Path::new("../../a/../b")).as_deref(), Some("b"));
        assert_eq!(member_name(Path::new(".")).as_deref(), Some(""));
    }
}
