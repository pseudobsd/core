//! `cat` rescue builtin, ported from zsshd `cmd_cat` (`src/app/shell.c`,
//! MIT). Child-safe: see `super` (mod.rs) for the rules. One stack buffer
//! of `CAT_BUF` bytes, an `open`/`read`/`write` loop, no heap.
//!
//! Differences from zsshd: no pipeline input (psshd's dispatch has no
//! pipes, ITEM-038 non-scope), so `cat` with no operand is an error, as in
//! zsshd when there is no pipe; paths are used as given (relative to the
//! process cwd: psshd has no `cd`); an error names the errno reason, not
//! zsshd's fixed "cannot open".

use std::io::Write;

use super::sys::{report, CPath, Fd};

/// `cat`'s read buffer size (on the child's stack).
pub const CAT_BUF: usize = 4096;

/// `cat FILE...`: each file's bytes in order. Status 0; 1 if any file
/// could not be opened or read (its message goes to `out` and the rest
/// still print), or with no operand, or if a write fails (stops at once).
pub fn do_cat(out: &mut dyn Write, args: &[&str]) -> i32 {
    if args.is_empty() {
        let _ = out.write_all(b"cat: missing file operand\n");
        return 1;
    }
    let mut rc = 0;
    for a in args {
        match cat_one(out, a.as_bytes()) {
            Ok(()) => {}
            Err(Fail::Write) => return 1,
            Err(Fail::Errno(e)) => {
                if report(out, b"cat", a.as_bytes(), e).is_err() {
                    return 1;
                }
                rc = 1;
            }
        }
    }
    rc
}

enum Fail {
    /// `out` failed: the reader went away.
    Write,
    /// Opening or reading the file failed.
    Errno(i32),
}

fn cat_one(out: &mut dyn Write, name: &[u8]) -> Result<(), Fail> {
    let path = CPath::new(name).map_err(Fail::Errno)?;
    let fd = Fd::open_read(&path).map_err(Fail::Errno)?;
    // FreeBSD 11 (the console) lets read(2) return a directory's raw
    // records; refuse a directory up front, as the host's read does.
    if fd.meta().map_err(Fail::Errno)?.is_dir() {
        return Err(Fail::Errno(libc::EISDIR));
    }
    let mut buf = [0u8; CAT_BUF];
    loop {
        let n = fd.read(&mut buf).map_err(Fail::Errno)?;
        if n == 0 {
            return Ok(());
        }
        let chunk = buf.get(..n).unwrap_or(&[]);
        out.write_all(chunk).map_err(|_| Fail::Write)?;
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-cat-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn cat_missing_file_is_status_1_with_message() {
        let d = tmp("missing");
        let f = d.join("nope");
        let fs = f.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[fs]), 1);
        let want = format!("cat: {fs}: no such file or directory\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cat_no_operand_is_status_1() {
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[]), 1);
        assert_eq!(out, b"cat: missing file operand\n");
    }

    #[test]
    fn cat_empty_file_prints_nothing() {
        let d = tmp("empty");
        let f = d.join("e");
        std::fs::write(&f, b"").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[f.to_str().unwrap()]), 0);
        assert!(out.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cat_file_larger_than_buffer_is_byte_identical() {
        let d = tmp("large");
        let f = d.join("big");
        // 3.5 buffers of non-repeating-at-buffer-size bytes.
        let data: Vec<u8> = (0..CAT_BUF * 3 + CAT_BUF / 2).map(|i| (i % 251) as u8).collect();
        std::fs::write(&f, &data).unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[f.to_str().unwrap()]), 0);
        assert_eq!(out.len(), data.len());
        assert!(out == data);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cat_continues_past_a_bad_operand() {
        let d = tmp("multi");
        let a = d.join("a");
        let b = d.join("b");
        std::fs::write(&a, b"one\n").unwrap();
        std::fs::write(&b, b"two\n").unwrap();
        let missing = d.join("zz");
        let (a, b, m) = (a.to_str().unwrap(), b.to_str().unwrap(), missing.to_str().unwrap());
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[a, m, b]), 1);
        let want = format!("one\ncat: {m}: no such file or directory\ntwo\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn cat_directory_is_an_error() {
        let d = tmp("dir");
        let ds = d.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_cat(&mut out, &[ds]), 1);
        let want = format!("cat: {ds}: is a directory\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
