//! `rmdir` rescue builtin (#159), written from zsshd's `rmdir` behaviour
//! (`src/app/shell.c` `cmd_rmdir`), not its code. Child-safe: see `super`
//! (mod.rs) for the rules. One stack `CPath` per operand, no heap.
//!
//! `rmdir DIR...`: removes each empty directory; a failure is reported and
//! the rest are still tried. No options (zsshd had none). Paths are used as
//! given (relative to the process cwd: psshd has no `cd`).

use std::io::Write;

use super::sys::{report, rmdir, CPath};

/// `rmdir DIR...`. Status 0; 1 if any directory could not be removed, with
/// no operand, or if a write fails.
pub fn do_rmdir(out: &mut dyn Write, args: &[&str]) -> i32 {
    if args.is_empty() {
        let _ = out.write_all(b"rmdir: missing operand\n");
        return 1;
    }
    let mut rc = 0;
    for a in args {
        let name = a.as_bytes();
        if let Err(e) = CPath::new(name).and_then(|p| rmdir(&p)) {
            if report(out, b"rmdir", name, e).is_err() {
                return 1;
            }
            rc = 1;
        }
    }
    rc
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-rmdir-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn rmdir_removes_empty_dirs_and_reports_the_rest() {
        let d = tmp("main");
        let (a, b, full, file) = (d.join("a"), d.join("b"), d.join("full"), d.join("f"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        std::fs::create_dir(&full).unwrap();
        std::fs::write(full.join("x"), b"x").unwrap();
        std::fs::write(&file, b"x").unwrap();
        let s = |p: &PathBuf| p.to_str().unwrap().to_string();
        let (as_, bs, fulls, files) = (s(&a), s(&b), s(&full), s(&file));
        let mut out = Vec::new();
        assert_eq!(do_rmdir(&mut out, &[&as_, &fulls, &files, &bs]), 1);
        assert!(!a.exists() && !b.exists());
        assert!(full.join("x").is_file() && file.is_file());
        let want = format!("rmdir: {fulls}: directory not empty\nrmdir: {files}: not a directory\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        let mut out = Vec::new();
        assert_eq!(do_rmdir(&mut out, &[&as_]), 1);
        assert_eq!(String::from_utf8(out).unwrap(), format!("rmdir: {as_}: no such file or directory\n"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn rmdir_no_operand_is_status_1() {
        let mut out = Vec::new();
        assert_eq!(do_rmdir(&mut out, &[]), 1);
        assert_eq!(out, b"rmdir: missing operand\n");
    }
}
