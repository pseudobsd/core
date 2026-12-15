//! `rm` rescue builtin, ported from zsshd `cmd_rm` and `remove_recursive`
//! (`src/app/shell.c`, MIT). Child-safe: see `super` (mod.rs) for the
//! rules. No heap.
//!
//! **Recursion matches zsshd: recursive only with `-r`/`-R`.** Plain `rm`
//! removes files and refuses a directory ("is a directory"); `-r` removes
//! a whole tree; `-f` silences errors and a missing operand list. Flags
//! may be combined (`-rf`).
//!
//! Differences from zsshd:
//! - An operand is `lstat`ed, not `stat`ed, so `rm link` removes a symlink
//!   (a dangling one too) and never follows it into a directory. zsshd's
//!   `remove_recursive` already used `lstat`; its top-level check did not.
//! - The tree walk keeps O(1) stack, since builtins run on the child's
//!   64 KiB stack (`child::CHILD_STACK_SIZE`): one shared `CPath` that it
//!   pushes and pops, and `sys::nth_entry(dir, 0)` re-read after each
//!   removal instead of one open directory per level. The first entry it
//!   cannot remove ends the walk with that errno (zsshd carried on and
//!   said "failed to remove"); the message names the errno reason.
//! - Refuses `/` and an operand whose last component is `.` or `..`, as
//!   POSIX `rm` does.
//! - Paths are used as given (relative to the process cwd: psshd has no
//!   `cd`).

use std::io::Write;

use super::sys::{lstat, nth_entry, report, rmdir, unlink, CPath, NAME_CAP};

/// `rm [-rRf] FILE...`. Status 0; 1 if any operand could not be removed
/// (unless `-f`), on an unknown option, with no operand (unless `-f`),
/// or if a write fails.
pub fn do_rm(out: &mut dyn Write, args: &[&str]) -> i32 {
    let mut recursive = false;
    let mut force = false;
    let mut start = 0;
    for a in args {
        let b = a.as_bytes();
        if b.len() < 2 || b.first() != Some(&b'-') {
            break;
        }
        for &o in b.get(1..).unwrap_or(&[]) {
            match o {
                b'r' | b'R' => recursive = true,
                b'f' => force = true,
                _ => {
                    let _ = out.write_all(b"rm: unknown option\n");
                    return 1;
                }
            }
        }
        start += 1;
    }
    let ops = args.get(start..).unwrap_or(&[]);
    if ops.is_empty() {
        if force {
            return 0;
        }
        let _ = out.write_all(b"rm: missing operand\n");
        return 1;
    }
    let mut rc = 0;
    for a in ops {
        let name = a.as_bytes();
        match rm_one(name, recursive) {
            Ok(()) => {}
            Err(libc::ENOENT) if force => {}
            Err(e) => {
                if force {
                    continue;
                }
                if report(out, b"rm", name, e).is_err() {
                    return 1;
                }
                rc = 1;
            }
        }
    }
    rc
}

/// `name`'s last component is `.` or `..`, or `name` is all slashes.
fn refused(name: &[u8]) -> bool {
    let trimmed = match name.iter().rposition(|&b| b != b'/') {
        Some(i) => name.get(..=i).unwrap_or(&[]),
        None => return true,
    };
    let last = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(i) => trimmed.get(i + 1..).unwrap_or(&[]),
        None => trimmed,
    };
    last == b"." || last == b".."
}

fn rm_one(name: &[u8], recursive: bool) -> Result<(), i32> {
    if refused(name) {
        return Err(libc::EINVAL);
    }
    let path = CPath::new(name)?;
    let m = lstat(&path)?;
    if !m.is_dir() {
        return unlink(&path);
    }
    if !recursive {
        return Err(libc::EISDIR);
    }
    remove_tree(path)
}

/// Remove directory `path` and everything under it, depth first, with one
/// path buffer and no per-level state: take the directory's first entry;
/// a directory is entered, anything else unlinked; an empty directory is
/// removed and the walk steps back to its parent. Stops at the first
/// failure. Every iteration removes one entry or enters a directory, and
/// the depth is bounded by `PATH_CAP`, so the walk ends.
pub(super) fn remove_tree(mut path: CPath) -> Result<(), i32> {
    let floor = path.len();
    let mut name = [0u8; NAME_CAP];
    loop {
        match nth_entry(&path, 0, &mut name)? {
            None => {
                rmdir(&path)?;
                if path.len() <= floor {
                    return Ok(());
                }
                path.pop(floor);
            }
            Some(n) => {
                path.push(name.get(..n).unwrap_or(&[]))?;
                if lstat(&path)?.is_dir() {
                    continue;
                }
                unlink(&path)?;
                path.pop(floor);
            }
        }
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-rm-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rm_of_a_missing_file_is_status_1() {
        let d = tmp("missing");
        let f = d.join("nope");
        let fs = f.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &[fs]), 1);
        let want = format!("rm: {fs}: no such file or directory\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        // -f: silent, status 0.
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &["-f", fs]), 0);
        assert!(out.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rm_removes_files_and_keeps_going() {
        let d = tmp("files");
        let a = d.join("a");
        let b = d.join("b");
        std::fs::write(&a, b"1").unwrap();
        std::fs::write(&b, b"2").unwrap();
        let m = d.join("zz");
        let (a_s, b_s, m_s) = (a.to_str().unwrap(), b.to_str().unwrap(), m.to_str().unwrap());
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &[a_s, m_s, b_s]), 1);
        assert!(!a.exists() && !b.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rm_refuses_a_directory_without_r() {
        let d = tmp("dir");
        let s = d.join("sub");
        std::fs::create_dir(&s).unwrap();
        let ss = s.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &[ss]), 1);
        assert_eq!(String::from_utf8(out).unwrap(), format!("rm: {ss}: is a directory\n"));
        assert!(s.is_dir());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rm_r_removes_a_tree() {
        let d = tmp("tree");
        let t = d.join("t");
        std::fs::create_dir_all(t.join("x/y/z")).unwrap();
        std::fs::create_dir_all(t.join("empty")).unwrap();
        for f in ["f1", "x/f2", "x/y/f3", "x/y/z/f4"] {
            std::fs::write(t.join(f), f.as_bytes()).unwrap();
        }
        // Enough entries in one directory to need several getdents reads.
        for i in 0..300 {
            std::fs::write(t.join(format!("x/many-{i:04}-a-long-ish-name")), b"").unwrap();
        }
        // A trailing slash on the operand is fine.
        let ts = format!("{}/", t.to_str().unwrap());
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &["-rf", &ts]), 0, "{}", String::from_utf8_lossy(&out));
        assert!(!t.exists());
        assert!(d.is_dir());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rm_r_removes_a_symlink_not_its_target() {
        let d = tmp("link");
        let target = d.join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), b"k").unwrap();
        let link = d.join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &["-r", link.to_str().unwrap()]), 0);
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert!(target.join("keep").is_file());
        // A dangling link is removable too.
        std::os::unix::fs::symlink(d.join("gone"), &link).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &[link.to_str().unwrap()]), 0);
        assert!(std::fs::symlink_metadata(&link).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rm_refuses_dot_dotdot_and_root() {
        for bad in ["/", "//", ".", "..", "a/.", "a/..", "a/../", "./."] {
            let mut out = Vec::new();
            assert_eq!(do_rm(&mut out, &["-r", bad]), 1, "{bad}");
            assert_eq!(String::from_utf8(out).unwrap(), format!("rm: {bad}: invalid argument\n"));
        }
        assert!(!refused(b"a"));
        assert!(!refused(b".a"));
        assert!(!refused(b"a/..b/"));
    }

    #[test]
    fn rm_options_and_operands() {
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &[]), 1);
        assert_eq!(out, b"rm: missing operand\n");
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &["-f"]), 0);
        let mut out = Vec::new();
        assert_eq!(do_rm(&mut out, &["-x", "a"]), 1);
        assert_eq!(out, b"rm: unknown option\n");
    }
}
