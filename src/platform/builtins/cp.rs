//! `cp` rescue builtin, ported from zsshd `cmd_cp`, `copy_file` and
//! `copy_recursive` (`src/app/shell.c`, MIT). Child-safe: see `super`
//! (mod.rs) for the rules. No heap: stack `CPath`s and one `CP_BUF`
//! buffer.
//!
//! Same as zsshd: `cp [-rR] SRC... DST`; with more than one source `DST`
//! must be a directory; a source copied into a directory keeps its base
//! name; a file's permission bits (`& 0777`) carry over; a directory needs
//! `-r` ("is a directory (use -r)"); sources and the tree walk follow
//! symlinks (`stat`, as zsshd did).
//!
//! Differences from zsshd:
//! - Copying a file onto itself (same device and inode) is refused instead
//!   of truncating it to zero bytes.
//! - `-r` walks the tree with O(1) stack, since builtins run on the
//!   child's 64 KiB stack (`child::CHILD_STACK_SIZE`): one shared `CPath`
//!   each for source and destination, pushed and popped, plus a fixed
//!   per-depth entry counter; each step re-opens the directory and takes
//!   entry number `n` (`sys::nth_entry`) instead of keeping one open
//!   directory per level. Depth is capped at `MAX_DEPTH`, which also ends
//!   a copy of a directory into itself or a symlink loop with `ELOOP`.
//! - A directory is created with its source mode plus owner `rwx`, so a
//!   read-only source directory can still be filled.
//! - An error names the errno reason, not zsshd's fixed "copy failed";
//!   within a tree the walk carries on past a failed entry and reports the
//!   first errno once.
//! - Paths are used as given (relative to the process cwd: psshd has no
//!   `cd`).

use std::io::Write;

use super::sys::{mkdir, nth_entry, report, stat, CPath, Fd, Meta, NAME_CAP};

/// `cp`'s read buffer size (on the child's stack).
pub const CP_BUF: usize = 4096;

/// Deepest directory nesting `cp -r` copies.
pub const MAX_DEPTH: usize = 64;

/// `cp [-rR] SRC... DST`. Status 0; 1 if any source could not be copied
/// (its message goes to `out` and the rest are still tried), on an unknown
/// option or too few operands, or if a write fails.
pub fn do_cp(out: &mut dyn Write, args: &[&str]) -> i32 {
    let mut recursive = false;
    let mut start = 0;
    for a in args {
        let b = a.as_bytes();
        if b.len() < 2 || b.first() != Some(&b'-') {
            break;
        }
        for &o in b.get(1..).unwrap_or(&[]) {
            if o == b'r' || o == b'R' {
                recursive = true;
            } else {
                let _ = out.write_all(b"cp: unknown option\n");
                return 1;
            }
        }
        start += 1;
    }
    let ops = args.get(start..).unwrap_or(&[]);
    let (Some((dst, srcs)), true) = (ops.split_last(), ops.len() >= 2) else {
        let _ = out.write_all(b"cp: need source and destination\n");
        return 1;
    };
    let dst = dst.as_bytes();
    let dst_is_dir = match CPath::new(dst) {
        Ok(p) => stat(&p).map(|m| m.is_dir()).unwrap_or(false),
        Err(_) => false,
    };
    if srcs.len() > 1 && !dst_is_dir {
        let _ = out.write_all(b"cp: destination must be a directory\n");
        return 1;
    }
    let mut rc = 0;
    for s in srcs {
        let name = s.as_bytes();
        let msg: Result<(), &[u8]> = match cp_one(name, dst, dst_is_dir, recursive) {
            Ok(()) => Ok(()),
            Err(Fail::Errno(e)) => {
                if report(out, b"cp", name, e).is_err() {
                    return 1;
                }
                Err(b"")
            }
            Err(Fail::NeedR) => Err(b": is a directory (use -r)\n"),
            Err(Fail::Same) => Err(b": source and destination are the same file\n"),
        };
        if let Err(tail) = msg {
            if !tail.is_empty() {
                let w = out
                    .write_all(b"cp: ")
                    .and_then(|_| out.write_all(name))
                    .and_then(|_| out.write_all(tail));
                if w.is_err() {
                    return 1;
                }
            }
            rc = 1;
        }
    }
    rc
}

enum Fail {
    Errno(i32),
    /// A directory source without `-r`.
    NeedR,
    /// Source and target are one file.
    Same,
}

impl From<i32> for Fail {
    fn from(e: i32) -> Fail {
        Fail::Errno(e)
    }
}

/// `name` without trailing slashes, then everything after its last `/`.
pub(super) fn base_name(name: &[u8]) -> &[u8] {
    let end = name.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
    let trimmed = name.get(..end).unwrap_or(&[]);
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(i) => trimmed.get(i + 1..).unwrap_or(&[]),
        None => trimmed,
    }
}

fn cp_one(name: &[u8], dst: &[u8], dst_is_dir: bool, recursive: bool) -> Result<(), Fail> {
    let src = CPath::new(name)?;
    let sm = stat(&src)?;
    let target = if dst_is_dir {
        CPath::join(dst, base_name(name))?
    } else {
        CPath::new(dst)?
    };
    if let Ok(tm) = stat(&target) {
        if same_file(&sm, &tm) {
            return Err(Fail::Same);
        }
    }
    if sm.is_dir() {
        if !recursive {
            return Err(Fail::NeedR);
        }
        return copy_tree(src, target, &sm).map_err(Fail::Errno);
    }
    copy_file(&src, &target).map_err(Fail::Errno)
}

fn same_file(a: &Meta, b: &Meta) -> bool {
    a.dev == b.dev && a.ino == b.ino
}

/// Copy file `src` to `dst` (created or truncated), with `src`'s
/// permission bits. `Err(errno)` from the first failing call.
pub(super) fn copy_file(src: &CPath, dst: &CPath) -> Result<(), i32> {
    let input = Fd::open_read(src)?;
    let m = input.meta()?;
    // FreeBSD 11 lets read(2) return a directory's raw records.
    if m.is_dir() {
        return Err(libc::EISDIR);
    }
    let output = Fd::create(dst, m.mode & 0o777)?;
    let mut buf = [0u8; CP_BUF];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        output.write_all(buf.get(..n).unwrap_or(&[]))?;
    }
}

/// Make directory `dst` for source mode `mode`; an existing directory is
/// fine (as zsshd's `copy_recursive`).
fn make_dir(dst: &CPath, mode: u32) -> Result<(), i32> {
    match mkdir(dst, (mode & 0o777) | 0o700) {
        Err(libc::EEXIST) if stat(dst).map(|m| m.is_dir()).unwrap_or(false) => Ok(()),
        r => r,
    }
}

/// Copy directory `src` (described by `sm`) to `dst` and everything under
/// it. Walks with a per-depth counter `idx[d]` = entries of the current
/// directory at depth `d` already handled. Carries on past a failed
/// entry; returns the first errno.
pub(super) fn copy_tree(mut src: CPath, mut dst: CPath, sm: &Meta) -> Result<(), i32> {
    make_dir(&dst, sm.mode)?;
    let (sfloor, dfloor) = (src.len(), dst.len());
    let mut idx = [0u32; MAX_DEPTH];
    let mut depth = 0usize;
    let mut first_err: Option<i32> = None;
    let mut name = [0u8; NAME_CAP];
    loop {
        let n = idx.get(depth).copied().unwrap_or(0);
        let entry = match nth_entry(&src, n, &mut name) {
            Ok(e) => e,
            Err(e) => {
                first_err.get_or_insert(e);
                None
            }
        };
        let Some(len) = entry else {
            // This directory is done: back to the parent's next entry.
            if depth == 0 {
                break;
            }
            src.pop(sfloor);
            dst.pop(dfloor);
            depth -= 1;
            if let Some(c) = idx.get_mut(depth) {
                *c += 1;
            }
            continue;
        };
        let child = name.get(..len).unwrap_or(&[]);
        if let Err(e) = src.push(child) {
            first_err.get_or_insert(e);
            bump(&mut idx, depth);
            continue;
        }
        if let Err(e) = dst.push(child) {
            first_err.get_or_insert(e);
            src.pop(sfloor);
            bump(&mut idx, depth);
            continue;
        }
        let entered = match stat(&src) {
            Ok(m) if m.is_dir() => {
                if depth + 1 >= MAX_DEPTH {
                    Err(libc::ELOOP)
                } else {
                    make_dir(&dst, m.mode).map(|_| true)
                }
            }
            Ok(_) => copy_file(&src, &dst).map(|_| false),
            Err(e) => Err(e),
        };
        match entered {
            Ok(true) => {
                depth += 1;
                if let Some(c) = idx.get_mut(depth) {
                    *c = 0;
                }
            }
            other => {
                if let Err(e) = other {
                    first_err.get_or_insert(e);
                }
                src.pop(sfloor);
                dst.pop(dfloor);
                bump(&mut idx, depth);
            }
        }
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

fn bump(idx: &mut [u32; MAX_DEPTH], depth: usize) {
    if let Some(c) = idx.get_mut(depth) {
        *c += 1;
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-cp-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn s(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    #[test]
    fn cp_round_trip_is_byte_identical() {
        let d = tmp("roundtrip");
        let a = d.join("a");
        let b = d.join("b");
        // 3.5 buffers, every byte value, not repeating at the buffer size.
        let data: Vec<u8> = (0..CP_BUF * 3 + CP_BUF / 2).map(|i| (i % 251) as u8).collect();
        std::fs::write(&a, &data).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &[s(&a), s(&b)]), 0, "{}", String::from_utf8_lossy(&out));
        assert!(out.is_empty());
        assert!(std::fs::read(&b).unwrap() == data);
        let mode = std::fs::metadata(&b).unwrap().permissions().mode() & 0o777;
        // cp creates the copy with the source mode less the umask (POSIX cp without -p). Read
        // the umask from a probe file, not umask(2): it is process-wide and tests run in
        // threads. Under umask 077 (the macos-host CI runner) the copy is 0600.
        let probe = d.join("umask-probe");
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o777).open(&probe).unwrap();
        }
        let allowed = std::fs::metadata(&probe).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640 & allowed);
        // Copy back over a longer file: truncated, still identical.
        let c = d.join("c");
        std::fs::write(&c, vec![7u8; CP_BUF * 5]).unwrap();
        assert_eq!(do_cp(&mut Vec::new(), &[s(&b), s(&c)]), 0);
        assert!(std::fs::read(&c).unwrap() == data);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cp_into_a_directory_keeps_base_names() {
        let d = tmp("intodir");
        let a = d.join("a.txt");
        let b = d.join("b.txt");
        std::fs::write(&a, b"aa").unwrap();
        std::fs::write(&b, b"bb").unwrap();
        let dest = d.join("dest");
        std::fs::create_dir(&dest).unwrap();
        assert_eq!(do_cp(&mut Vec::new(), &[s(&a), s(&b), s(&dest)]), 0);
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"aa");
        assert_eq!(std::fs::read(dest.join("b.txt")).unwrap(), b"bb");
        // Two sources onto a file: refused.
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &[s(&a), s(&b), s(&d.join("f"))]), 1);
        assert_eq!(out, b"cp: destination must be a directory\n");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cp_errors() {
        let d = tmp("errors");
        let m = d.join("missing");
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &[s(&m), s(&d.join("x"))]), 1);
        let want = format!("cp: {}: no such file or directory\n", s(&m));
        assert_eq!(String::from_utf8(out).unwrap(), want);
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &["only"]), 1);
        assert_eq!(out, b"cp: need source and destination\n");
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &["-r"]), 1);
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &["-x", "a", "b"]), 1);
        assert_eq!(out, b"cp: unknown option\n");
        // A directory without -r.
        let sub = d.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &[s(&sub), s(&d.join("sub2"))]), 1);
        let want = format!("cp: {}: is a directory (use -r)\n", s(&sub));
        assert_eq!(String::from_utf8(out).unwrap(), want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cp_onto_itself_is_refused_and_leaves_the_file() {
        let d = tmp("same");
        let a = d.join("a");
        std::fs::write(&a, b"keep me").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &[s(&a), s(&a)]), 1);
        let want = format!("cp: {}: source and destination are the same file\n", s(&a));
        assert_eq!(String::from_utf8(out).unwrap(), want);
        // Same file through the directory form.
        assert_eq!(do_cp(&mut Vec::new(), &[s(&a), s(&d)]), 1);
        assert_eq!(std::fs::read(&a).unwrap(), b"keep me");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cp_r_copies_a_tree() {
        let d = tmp("tree");
        let src = d.join("src");
        std::fs::create_dir_all(src.join("x/y/z")).unwrap();
        std::fs::create_dir_all(src.join("empty")).unwrap();
        for f in ["f1", "x/f2", "x/y/f3", "x/y/z/f4"] {
            std::fs::write(src.join(f), f.repeat(1000).as_bytes()).unwrap();
        }
        for i in 0..300 {
            std::fs::write(src.join(format!("x/many-{i:04}-a-long-ish-name")), i.to_string()).unwrap();
        }
        // New destination name.
        let dst = d.join("dst");
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &["-r", s(&src), s(&dst)]), 0, "{}", String::from_utf8_lossy(&out));
        assert_same_tree(&src, &dst);
        // Into an existing directory: lands under its base name.
        let into = d.join("into");
        std::fs::create_dir(&into).unwrap();
        let src_slash = format!("{}/", s(&src));
        assert_eq!(do_cp(&mut Vec::new(), &["-R", &src_slash, s(&into)]), 0);
        assert_same_tree(&src, &into.join("src"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cp_r_into_itself_stops_at_max_depth() {
        let d = tmp("self");
        let src = d.join("s");
        std::fs::create_dir(&src).unwrap();
        std::fs::write(src.join("f"), b"f").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cp(&mut out, &["-r", s(&src), s(&src.join("in"))]), 1);
        assert!(String::from_utf8(out).unwrap().contains("too many levels of symbolic links"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Every file under `a` exists under `b` with the same bytes, and the
    /// two trees list the same names.
    fn assert_same_tree(a: &Path, b: &Path) {
        let mut an: Vec<_> = std::fs::read_dir(a).unwrap().map(|e| e.unwrap().file_name()).collect();
        let mut bn: Vec<_> = std::fs::read_dir(b).unwrap().map(|e| e.unwrap().file_name()).collect();
        an.sort();
        bn.sort();
        assert_eq!(an, bn, "{a:?} vs {b:?}");
        for n in an {
            let (pa, pb) = (a.join(&n), b.join(&n));
            if pa.is_dir() {
                assert!(pb.is_dir());
                assert_same_tree(&pa, &pb);
            } else {
                assert!(std::fs::read(&pa).unwrap() == std::fs::read(&pb).unwrap(), "{pa:?}");
            }
        }
    }
}
