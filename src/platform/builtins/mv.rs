//! `mv` rescue builtin (#159), written from zsshd's `mv` behaviour
//! (`src/app/shell.c` `cmd_mv`), not its code. Child-safe: see `super`
//! (mod.rs) for the rules. No heap: stack `CPath`s, and `cp`'s and `rm`'s
//! walkers for a move across file systems.
//!
//! Same as zsshd: `mv SRC... DST`; with more than one source `DST` must be
//! a directory; a source moved into a directory keeps its base name; a
//! failure is reported and the other sources are still tried. Within one
//! file system it is `rename(2)`. Across file systems (`EXDEV`, e.g.
//! `/devlog` to `/data`) it copies, then removes the source; the source is
//! kept when the copy fails.
//!
//! Differences from zsshd:
//! - A symlink moved across file systems is re-created as a symlink with the
//!   same target (zsshd copied the file it pointed at, and could not move a
//!   dangling one).
//! - An error names the errno reason, not zsshd's fixed "move failed".
//! - A directory moved across file systems is copied by `cp -r`'s walker,
//!   which follows symlinks inside it (as zsshd's `copy_recursive`): a
//!   symlink inside becomes a copy of what it points at, a dangling one
//!   fails the move (the source stays, the partial copy too), and the walk
//!   stops at `cp::MAX_DEPTH`. Onto an existing directory it merges, where
//!   `rename` would refuse.
//! - A FIFO or device moved across file systems is opened and read like a
//!   file, so it can block until the time limit below.
//!
//! **Time limit:** a builtin child gets `child::OUTPUT_TIMEOUT_MS` (10 s)
//! plus `child::REAP_DEADLINE_MS` (5 s), then `SIGKILL` (status 124), and
//! `mv` prints nothing while it copies. A cross-file-system move that
//! takes longer (a large core dump from `/devlog` to `/data`) is killed:
//! killed during the copy, the source stays and a partial target is left;
//! killed during the removal, the target is whole and the source partly
//! removed. `cp` has the same limit.
//! - Paths are used as given (relative to the process cwd: psshd has no
//!   `cd`).

use std::io::Write;

use super::cp::{base_name, copy_file, copy_tree};
use super::rm::remove_tree;
use super::sys::{errno, lstat, rename, report, stat, unlink, CPath, PATH_CAP};

/// `mv SRC... DST`. Status 0; 1 if any source could not be moved, with too
/// few operands, or if a write fails.
pub fn do_mv(out: &mut dyn Write, args: &[&str]) -> i32 {
    let (Some((dst, srcs)), true) = (args.split_last(), args.len() >= 2) else {
        let _ = out.write_all(b"mv: need source and destination\n");
        return 1;
    };
    let dst = dst.as_bytes();
    let dst_is_dir = match CPath::new(dst) {
        Ok(p) => stat(&p).map(|m| m.is_dir()).unwrap_or(false),
        Err(_) => false,
    };
    if srcs.len() > 1 && !dst_is_dir {
        let _ = out.write_all(b"mv: destination must be a directory\n");
        return 1;
    }
    let mut rc = 0;
    for s in srcs {
        let name = s.as_bytes();
        if let Err(e) = mv_one(name, dst, dst_is_dir) {
            if report(out, b"mv", name, e).is_err() {
                return 1;
            }
            rc = 1;
        }
    }
    rc
}

fn mv_one(name: &[u8], dst: &[u8], dst_is_dir: bool) -> Result<(), i32> {
    let src = CPath::new(name)?;
    let target = if dst_is_dir {
        CPath::join(dst, base_name(name))?
    } else {
        CPath::new(dst)?
    };
    match rename(&src, &target) {
        Err(libc::EXDEV) => move_across(src, target),
        r => r,
    }
}

/// Move `src` to `target` on another file system: copy, then remove the
/// source. A symlink is re-created, a directory copied whole (`cp -r`'s
/// walker), anything else copied as a file. The source stays when the copy
/// fails; the first errno is returned either way.
fn move_across(src: CPath, target: CPath) -> Result<(), i32> {
    let m = lstat(&src)?;
    if m.is_link() {
        copy_link(&src, &target)?;
        return unlink(&src);
    }
    if m.is_dir() {
        // The walker takes its paths by value; keep a copy of the source
        // path for the removal.
        let keep = CPath::new(src.as_bytes())?;
        copy_tree(src, target, &m)?;
        return remove_tree(keep);
    }
    copy_file(&src, &target)?;
    unlink(&src)
}

/// Make `target` a symlink with `src`'s link text, replacing an existing
/// non-directory at `target` as `rename` would.
fn copy_link(src: &CPath, target: &CPath) -> Result<(), i32> {
    let mut buf = [0u8; PATH_CAP];
    // SAFETY: NUL-terminated path; `buf` is writable for its length.
    let n = unsafe { libc::readlink(src.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        return Err(errno());
    }
    let link = CPath::new(buf.get(..n as usize).ok_or(libc::ENAMETOOLONG)?)?;
    match lstat(target) {
        Ok(m) if m.is_dir() => return Err(libc::EISDIR),
        Ok(_) => unlink(target)?,
        Err(_) => {}
    }
    // SAFETY: NUL-terminated paths.
    if unsafe { libc::symlink(link.as_ptr(), target.as_ptr()) } != 0 {
        return Err(errno());
    }
    Ok(())
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-mv-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn s(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    fn cp(p: &Path) -> CPath {
        CPath::new(s(p).as_bytes()).unwrap()
    }

    #[test]
    fn mv_renames_a_file_and_a_dir() {
        let d = tmp("rename");
        let (a, b) = (d.join("a"), d.join("b"));
        std::fs::write(&a, b"data").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mv(&mut out, &[s(&a), s(&b)]), 0);
        assert!(out.is_empty());
        assert!(!a.exists());
        assert_eq!(std::fs::read(&b).unwrap(), b"data");
        let (t, u) = (d.join("t"), d.join("u"));
        std::fs::create_dir_all(t.join("x")).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mv(&mut out, &[s(&t), s(&u)]), 0);
        assert!(!t.exists() && u.join("x").is_dir());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mv_into_a_directory_keeps_base_names() {
        let d = tmp("into");
        let hold = d.join("hold");
        std::fs::create_dir(&hold).unwrap();
        let (a, b) = (d.join("a.core"), d.join("b.core"));
        std::fs::write(&a, b"1").unwrap();
        std::fs::write(&b, b"2").unwrap();
        let missing = d.join("gone");
        let mut out = Vec::new();
        assert_eq!(do_mv(&mut out, &[s(&a), s(&missing), s(&b), s(&hold)]), 1);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("mv: {}: no such file or directory\n", s(&missing))
        );
        assert_eq!(std::fs::read(hold.join("a.core")).unwrap(), b"1");
        assert_eq!(std::fs::read(hold.join("b.core")).unwrap(), b"2");
        assert!(!a.exists() && !b.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mv_operand_errors() {
        let mut out = Vec::new();
        assert_eq!(do_mv(&mut out, &["a"]), 1);
        assert_eq!(out, b"mv: need source and destination\n");
        let d = tmp("ops");
        let f = d.join("f");
        std::fs::write(&f, b"x").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mv(&mut out, &["a", "b", s(&f)]), 1);
        assert_eq!(out, b"mv: destination must be a directory\n");
        assert!(f.is_file());
        std::fs::remove_dir_all(&d).unwrap();
    }

    // The EXDEV path, driven directly: the Mac test host has no second
    // file system to rename across.
    #[test]
    fn move_across_moves_a_file_a_tree_and_a_symlink() {
        let d = tmp("across");
        let f = d.join("f");
        std::fs::write(&f, b"core").unwrap();
        let g = d.join("g");
        move_across(cp(&f), cp(&g)).unwrap();
        assert!(!f.exists());
        assert_eq!(std::fs::read(&g).unwrap(), b"core");

        let t = d.join("t");
        std::fs::create_dir_all(t.join("x/y")).unwrap();
        std::fs::write(t.join("x/y/z"), b"z").unwrap();
        std::fs::write(t.join("top"), b"top").unwrap();
        let u = d.join("u");
        move_across(cp(&t), cp(&u)).unwrap();
        assert!(!t.exists());
        assert_eq!(std::fs::read(u.join("x/y/z")).unwrap(), b"z");
        assert_eq!(std::fs::read(u.join("top")).unwrap(), b"top");

        // A dangling symlink moves as a symlink with the same text.
        let l = d.join("l");
        std::os::unix::fs::symlink("no/such/target", &l).unwrap();
        let m = d.join("m");
        move_across(cp(&l), cp(&m)).unwrap();
        assert!(std::fs::symlink_metadata(&l).is_err());
        assert_eq!(std::fs::read_link(&m).unwrap(), Path::new("no/such/target"));
        // Onto an existing file it replaces it, as rename does.
        std::os::unix::fs::symlink("other", &l).unwrap();
        move_across(cp(&l), cp(&g)).unwrap();
        assert_eq!(std::fs::read_link(&g).unwrap(), Path::new("other"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn move_across_keeps_the_source_when_the_copy_fails() {
        let d = tmp("keep");
        let f = d.join("f");
        std::fs::write(&f, b"keep").unwrap();
        let bad = d.join("no/such/dir/g");
        assert_eq!(move_across(cp(&f), cp(&bad)), Err(libc::ENOENT));
        assert_eq!(std::fs::read(&f).unwrap(), b"keep");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
