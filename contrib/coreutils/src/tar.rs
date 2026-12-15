// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `tar` applet (#188.2) over the `tar` crate (MIT OR Apache-2.0) and `flate2`. Written from the
//! documented behaviour of BSD tar, not from any other implementation.
//!
//! `tar [-]{c|x|t}[zvf] [-f archive] [-C dir] [path ...]` (the first word may omit its dash, as
//! `tar czf a.tgz dir`):
//! - `-c` creates an archive of the paths (directories recursively; symlinks are stored, not
//!   followed; a leading `/` is stripped from member names); `-z` gzips it;
//! - `-x` extracts (all members, or those named by the paths or below them); a member that would
//!   land outside the target directory (`..`) is skipped with an error;
//! - `-t` lists member names (`-tv`: mode, uid/gid, size, name);
//! - `-f archive` names the archive, `-` or no `-f` is stdin (x, t) or stdout (c). Reading finds a
//!   gzip stream by its magic bytes, so `-xf a.tgz` works without `-z`;
//! - `-C dir` changes directory before the paths that follow it (extract: the target directory);
//! - `-v` lists each member on stderr while creating or extracting.
//!
//! Not implemented: `-r -u` (append, update), `-j -J` (other compressors), `-p -k -O -T -X`, and
//! hard links, sparse files and extended attributes are not stored specially.

use crate::iohelp::os_msg;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};

const USAGE: &str = "usage: tar {-c|-x|-t} [-vz] [-f archive] [-C dir] [path ...]";

#[derive(Debug, PartialEq, Clone, Copy)]
enum Mode {
    Create,
    Extract,
    List,
}

/// One operand of the command line, in order: a path or a `-C` directory change.
#[derive(Debug, PartialEq, Clone)]
enum Item {
    Path(String),
    Chdir(String),
}

#[derive(Debug, PartialEq)]
struct Opts {
    mode: Mode,
    gzip: bool,
    verbose: bool,
    archive: Option<String>,
    items: Vec<Item>,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut mode: Option<Mode> = None;
    let (mut gzip, mut verbose) = (false, false);
    let mut archive: Option<String> = None;
    let mut items = Vec::new();
    let mut i = 0;
    let mut first = true;
    let mut flags_done = false;
    while i < args.len() {
        let a = &args[i];
        i += 1;
        // The first word is a bundle even without a dash (`tar czf x.tgz d`).
        let bundle = if flags_done {
            None
        } else if a == "--" {
            flags_done = true;
            first = false;
            continue;
        } else if a.starts_with('-') && a.len() > 1 {
            Some(&a[1..])
        } else if first && a != "-" && a.chars().all(|c| "cxtzvfC".contains(c)) {
            Some(&a[..])
        } else {
            None
        };
        first = false;
        let Some(b) = bundle else {
            items.push(Item::Path(a.clone()));
            continue;
        };
        let mut cs = b.chars();
        while let Some(c) = cs.next() {
            match c {
                'c' | 'x' | 't' => {
                    let m = match c {
                        'c' => Mode::Create,
                        'x' => Mode::Extract,
                        _ => Mode::List,
                    };
                    if mode.is_some_and(|o| o != m) {
                        return Err("tar: Can't specify both -c, -t and -x".to_string());
                    }
                    mode = Some(m);
                }
                'z' => gzip = true,
                'v' => verbose = true,
                'f' | 'C' => {
                    let rest: String = cs.by_ref().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else if i < args.len() {
                        i += 1;
                        args[i - 1].clone()
                    } else {
                        return Err(format!("tar: option requires an argument -- {c}\n{USAGE}"));
                    };
                    if c == 'f' {
                        archive = Some(val);
                    } else {
                        items.push(Item::Chdir(val));
                    }
                }
                _ => return Err(format!("tar: illegal option -- {c}\n{USAGE}")),
            }
        }
    }
    let Some(mode) = mode else {
        return Err(format!("tar: Must specify one of -c, -t, -x\n{USAGE}"));
    };
    Ok(Opts { mode, gzip, verbose, archive, items })
}

fn mode_string(kind: tar::EntryType, mode: u32) -> String {
    let t = match kind {
        tar::EntryType::Directory => 'd',
        tar::EntryType::Symlink => 'l',
        tar::EntryType::Link => 'h',
        tar::EntryType::Char => 'c',
        tar::EntryType::Block => 'b',
        tar::EntryType::Fifo => 'p',
        _ => '-',
    };
    let mut s = String::from(t);
    for (bit, ch) in [(0o400, 'r'), (0o200, 'w'), (0o100, 'x'), (0o040, 'r'), (0o020, 'w'), (0o010, 'x'), (0o004, 'r'), (0o002, 'w'), (0o001, 'x')] {
        s.push(if mode & bit != 0 { ch } else { '-' });
    }
    s
}

/// The reader for an archive, gunzipped when it starts with the gzip magic.
fn open_reader(archive: &Option<String>) -> io::Result<Box<dyn Read>> {
    let inner: Box<dyn Read> = match archive.as_deref() {
        None | Some("-") => Box::new(io::stdin()),
        Some(p) => Box::new(File::open(p)?),
    };
    let mut br = BufReader::new(inner);
    let gz = br.fill_buf()?.starts_with(&[0x1f, 0x8b]);
    Ok(if gz { Box::new(MultiGzDecoder::new(br)) } else { Box::new(br) })
}

/// True when the member `name` is selected by the operand paths (none = everything).
fn selected(name: &Path, paths: &[&String]) -> bool {
    paths.is_empty()
        || paths.iter().any(|p| {
            let p = Path::new(p.trim_end_matches('/'));
            name.starts_with(p)
        })
}

fn list_or_extract(o: &Opts) -> i32 {
    let mut dest = PathBuf::from(".");
    let mut paths: Vec<&String> = Vec::new();
    for it in &o.items {
        match it {
            Item::Chdir(d) => dest = dest.join(d),
            Item::Path(p) => paths.push(p),
        }
    }
    let rd = match open_reader(&o.archive) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("tar: {}: {}", o.archive.as_deref().unwrap_or("stdin"), os_msg(&e));
            return 1;
        }
    };
    let mut ar = tar::Archive::new(rd);
    ar.set_unpack_xattrs(false);
    // The crate's own mtime step runs between the data write and the permission step and aborts
    // the member when the console refuses it (live 2026-12-09: `tar -xf` printed "failed to
    // unpack" with the file written). The mtime is applied below, best effort instead.
    ar.set_preserve_mtime(false);
    let entries = match ar.entries() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("tar: {}", os_msg(&e));
            return 1;
        }
    };
    let mut status = 0;
    let out = io::stdout();
    for ent in entries {
        let mut ent = match ent {
            Ok(e) => e,
            Err(e) => {
                eprintln!("tar: Damaged tar archive: {}", os_msg(&e));
                return 1;
            }
        };
        let name = ent.path().map(|p| p.into_owned()).unwrap_or_default();
        if !selected(&name, &paths) {
            continue;
        }
        let shown = name.to_string_lossy().into_owned();
        if o.mode == Mode::List {
            let h = ent.header();
            let line = if o.verbose {
                format!(
                    "{} {}/{} {} {}",
                    mode_string(h.entry_type(), h.mode().unwrap_or(0)),
                    h.uid().unwrap_or(0),
                    h.gid().unwrap_or(0),
                    h.size().unwrap_or(0),
                    shown
                )
            } else {
                shown
            };
            let _ = writeln!(out.lock(), "{line}");
            continue;
        }
        let mtime = ent.header().mtime().ok();
        let is_file = ent.header().entry_type().is_file();
        match ent.unpack_in(&dest) {
            Ok(true) => {
                if is_file {
                    set_mtime_best_effort(&dest.join(&name), mtime);
                }
                if o.verbose {
                    eprintln!("x {shown}");
                }
            }
            Ok(false) => {
                eprintln!("tar: {shown}: path is outside the target directory -- skipped");
                status = 1;
            }
            Err(e) => {
                let chain = error_chain(&e);
                if metadata_only_failure(&chain) {
                    // The member's data is on disk; only a post-write attribute call failed.
                    eprintln!("tar: {shown}: warning: {chain}");
                } else {
                    eprintln!("tar: {shown}: {chain}");
                    status = 1;
                }
            }
        }
    }
    status
}

/// The error and every cause below it, joined with ": " (the tar crate wraps the OS error in
/// layers whose own text names only the step, e.g. "failed to unpack `./o/a`").
fn error_chain(e: &io::Error) -> String {
    let mut out = os_msg(e);
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(c) = cur {
        let t = c.to_string();
        let t = match t.rfind(" (os error ") {
            Some(i) => t[..i].to_string(),
            None => t,
        };
        if !t.is_empty() && !out.ends_with(&t) {
            out.push_str(": ");
            out.push_str(&t);
        }
        cur = c.source();
    }
    out
}

/// True when the failure is one of the crate's steps after the member's data was written
/// (mtime, permissions, ownership): the file exists, so it is a warning, not an extract failure.
fn metadata_only_failure(chain: &str) -> bool {
    chain.contains("failed to set permissions")
        || chain.contains("failed to set mtime")
        || chain.contains("failed to set ownerships")
}

/// Set a regular file's modification time from its member header; any failure is ignored (the
/// console may refuse the call, and the data is already in place).
fn set_mtime_best_effort(path: &Path, mtime: Option<u64>) {
    let Some(secs) = mtime else { return };
    // 0 becomes 1, as the crate does: some tools mishandle a 0 mtime.
    let secs = if secs == 0 { 1 } else { secs };
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
    // Read-only open first: the crate has already applied the member's mode, which may be 0444.
    let f = File::open(path).or_else(|_| fs::OpenOptions::new().write(true).open(path));
    if let Ok(f) = f {
        let _ = f.set_modified(t);
    }
}

/// Add `path` (and below it, for a directory) to the builder under the name `name`.
fn add_tree<W: Write>(
    b: &mut tar::Builder<W>,
    path: &Path,
    name: &Path,
    verbose: bool,
    skip: Option<(u64, u64)>,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let md = fs::symlink_metadata(path)?;
    // The archive being written is never stored in itself (`tar -cf a.tar .`).
    if skip == Some((md.dev(), md.ino())) {
        return Ok(());
    }
    if verbose {
        eprintln!("a {}", name.display());
    }
    if md.is_dir() {
        b.append_dir(name, path)?;
        add_children(b, path, name, verbose, skip)
    } else {
        b.append_path_with_name(path, name)
    }
}

/// Add every entry of the directory `path` under `name`, sorted by file name.
fn add_children<W: Write>(
    b: &mut tar::Builder<W>,
    path: &Path,
    name: &Path,
    verbose: bool,
    skip: Option<(u64, u64)>,
) -> io::Result<()> {
    let mut kids: Vec<_> = fs::read_dir(path)?.collect::<Result<_, _>>()?;
    kids.sort_by_key(|k| k.file_name());
    for k in kids {
        add_tree(b, &k.path(), &name.join(k.file_name()), verbose, skip)?;
    }
    Ok(())
}

/// The member name for an operand: no leading `/`, no `.` components.
fn member_name(p: &str) -> (PathBuf, bool) {
    let mut out = PathBuf::new();
    let mut stripped = false;
    for c in Path::new(p).components() {
        match c {
            Component::RootDir | Component::Prefix(_) => stripped = true,
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    (out, stripped)
}

fn create<W: Write>(o: &Opts, w: W, skip: Option<(u64, u64)>) -> io::Result<(W, i32)> {
    let mut b = tar::Builder::new(w);
    b.follow_symlinks(false);
    let mut status = 0;
    let mut warned = false;
    for it in &o.items {
        match it {
            Item::Chdir(d) => {
                if let Err(e) = std::env::set_current_dir(d) {
                    eprintln!("tar: could not chdir to '{d}': {}", os_msg(&e));
                    return Ok((b.into_inner()?, 1));
                }
            }
            Item::Path(p) => {
                let (name, stripped) = member_name(p);
                if stripped && !warned {
                    eprintln!("tar: Removing leading '/' from member names");
                    warned = true;
                }
                // `.` (or `/`) has no member name of its own: its children go in by name.
                let r = if name.as_os_str().is_empty() {
                    add_children(&mut b, Path::new(p), &PathBuf::new(), o.verbose, skip)
                } else {
                    add_tree(&mut b, Path::new(p), &name, o.verbose, skip)
                };
                if let Err(e) = r {
                    eprintln!("tar: {p}: {}", os_msg(&e));
                    status = 1;
                }
            }
        }
    }
    Ok((b.into_inner()?, status))
}

fn create_archive(o: &Opts) -> i32 {
    let mut skip = None;
    let sink: Box<dyn Write> = match o.archive.as_deref() {
        None | Some("-") => Box::new(io::stdout()),
        Some(p) => match File::create(p) {
            Ok(f) => {
                use std::os::unix::fs::MetadataExt;
                skip = f.metadata().ok().map(|m| (m.dev(), m.ino()));
                Box::new(f)
            }
            Err(e) => {
                eprintln!("tar: {p}: {}", os_msg(&e));
                return 1;
            }
        },
    };
    if !o.items.iter().any(|i| matches!(i, Item::Path(_))) {
        eprintln!("tar: no files or directories specified");
        return 1;
    }
    let r = if o.gzip {
        create(o, GzEncoder::new(sink, Compression::new(6)), skip)
            .and_then(|(enc, st)| enc.finish().and_then(|mut w| w.flush()).map(|_| st))
    } else {
        create(o, sink, skip).and_then(|(mut w, st)| w.flush().map(|_| st))
    };
    match r {
        Ok(st) => st,
        Err(e) => {
            eprintln!("tar: {}", os_msg(&e));
            1
        }
    }
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let o = match parse(&args) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("{m}");
            return 1;
        }
    };
    match o.mode {
        Mode::Create => create_archive(&o),
        Mode::Extract | Mode::List => list_or_extract(&o),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_bundles_and_operands() {
        let o = parse(&w(&["czf", "a.tgz", "d", "-C", "/x", "e"])).unwrap();
        assert_eq!(o.mode, Mode::Create);
        assert!(o.gzip && !o.verbose);
        assert_eq!(o.archive.as_deref(), Some("a.tgz"));
        assert_eq!(
            o.items,
            [Item::Path("d".into()), Item::Chdir("/x".into()), Item::Path("e".into())]
        );
        let o = parse(&w(&["-xvfa.tar"])).unwrap();
        assert_eq!((o.mode, o.verbose, o.archive.as_deref()), (Mode::Extract, true, Some("a.tar")));
        assert!(parse(&w(&["-cx"])).is_err());
        assert!(parse(&w(&["-f", "a"])).is_err());
        assert!(parse(&w(&["-q"])).is_err());
        assert!(parse(&w(&["-f"])).is_err());
    }

    #[test]
    fn names_drop_root_and_dot() {
        assert_eq!(member_name("/a/b"), (PathBuf::from("a/b"), true));
        assert_eq!(member_name("./a"), (PathBuf::from("a"), false));
        assert_eq!(member_name("a/../b").0, PathBuf::from("a/../b"));
    }

    #[test]
    fn error_chain_names_the_cause_and_classifies_metadata_failures() {
        let inner = io::Error::from_raw_os_error(1);
        let mid = io::Error::new(io::ErrorKind::Other, format!("failed to set mtime for `o/a`: {inner}"));
        // A layered error like the crate's: top -> mid -> inner.
        #[derive(Debug)]
        struct L(String, io::Error);
        impl std::fmt::Display for L {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::error::Error for L {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.1)
            }
        }
        let layered = io::Error::new(io::ErrorKind::Other, L("failed to unpack `./o/a`".into(), mid));
        let chain = error_chain(&layered);
        assert!(chain.starts_with("failed to unpack `./o/a`"), "{chain}");
        assert!(chain.contains("failed to set mtime"), "{chain}");
        assert!(metadata_only_failure(&chain));
        assert!(!metadata_only_failure("failed to unpack `x`: No space left on device"));
        assert!(!metadata_only_failure("failed to create `x`"));
    }

    #[test]
    fn mtime_best_effort_sets_and_ignores_errors() {
        let d = std::env::temp_dir().join(format!("tar188-mtime-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let f = d.join("a");
        fs::write(&f, b"x").unwrap();
        set_mtime_best_effort(&f, Some(86_400 * 365));
        let m = fs::metadata(&f).unwrap().modified().unwrap();
        assert_eq!(m, std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400 * 365));
        set_mtime_best_effort(&d.join("missing"), Some(5)); // no panic
        set_mtime_best_effort(&f, None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn mode_strings() {
        assert_eq!(mode_string(tar::EntryType::Regular, 0o644), "-rw-r--r--");
        assert_eq!(mode_string(tar::EntryType::Directory, 0o755), "drwxr-xr-x");
    }

    #[test]
    fn selection_by_prefix() {
        let a = "d".to_string();
        assert!(selected(Path::new("d/x"), &[&a]));
        assert!(selected(Path::new("d"), &[&a]));
        assert!(!selected(Path::new("dd/x"), &[&a]));
        assert!(selected(Path::new("anything"), &[]));
    }
}
