//! `mkdir` rescue builtin, ported from zsshd `cmd_mkdir` and `mkdir_p`
//! (`src/app/shell.c`, MIT). Child-safe: see `super` (mod.rs) for the
//! rules. One stack `CPath` per call, no heap.
//!
//! Same as zsshd: `mkdir [-p] DIR...`, mode 0755 (the umask applies), and
//! `-p` creates missing parents and accepts a directory that already
//! exists. Differences: `-p` reports an existing non-directory as an error
//! (zsshd's `mkdir_p` ignored every `EEXIST`); paths are used as given
//! (relative to the process cwd: psshd has no `cd`).

use std::io::Write;

use super::sys::{mkdir, report, stat, CPath};

/// Mode for a new directory, before the umask (zsshd's 0755).
const DIR_MODE: u32 = 0o755;

/// `mkdir [-p] DIR...`. Status 0; 1 if any directory could not be made
/// (its message goes to `out` and the rest are still tried), with no
/// operand, or if a write fails.
pub fn do_mkdir(out: &mut dyn Write, args: &[&str]) -> i32 {
    let (parents, ops) = match args.first() {
        Some(&"-p") => (true, args.get(1..).unwrap_or(&[])),
        _ => (false, args),
    };
    if ops.is_empty() {
        let _ = out.write_all(b"mkdir: missing operand\n");
        return 1;
    }
    let mut rc = 0;
    for a in ops {
        let name = a.as_bytes();
        let r = if parents {
            mkdir_p(name)
        } else {
            CPath::new(name).and_then(|p| mkdir(&p, DIR_MODE))
        };
        if let Err(e) = r {
            if report(out, b"mkdir", name, e).is_err() {
                return 1;
            }
            rc = 1;
        }
    }
    rc
}

/// Make `path` and any missing parent, as `mkdir -p`. An existing
/// directory at any step is fine; an existing non-directory is `EEXIST`
/// (or `ENOTDIR` from the next step down).
fn mkdir_p(path: &[u8]) -> Result<(), i32> {
    // Each prefix ending before a `/` (skipping a leading one), then the
    // whole path. `CPath::new` reuses one stack slot per iteration.
    let ends = path
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'/' && i > 0)
        .map(|(i, _)| i)
        .chain(core::iter::once(path.len()));
    for end in ends {
        let prefix = path.get(..end).unwrap_or(&[]);
        if prefix.is_empty() || prefix.last() == Some(&b'/') {
            continue;
        }
        let p = CPath::new(prefix)?;
        match mkdir(&p, DIR_MODE) {
            Ok(()) => {}
            Err(libc::EEXIST) => {
                if !stat(&p)?.is_dir() {
                    return Err(libc::EEXIST);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-mkdir-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn mkdir_creates_a_directory() {
        let d = tmp("new");
        let n = d.join("sub");
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &[n.to_str().unwrap()]), 0);
        assert!(out.is_empty());
        assert!(n.is_dir());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mkdir_of_an_existing_dir_is_status_1() {
        let d = tmp("exists");
        let ds = d.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &[ds]), 1);
        let want = format!("mkdir: {ds}: file exists\n");
        assert_eq!(String::from_utf8(out).unwrap(), want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mkdir_without_parent_fails_and_p_makes_parents() {
        let d = tmp("parents");
        let deep = d.join("a/b/c");
        let s = deep.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &[s]), 1);
        assert!(!deep.exists());
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &["-p", s]), 0);
        assert!(deep.is_dir());
        // -p on what now exists (with a trailing slash) is fine.
        let again = format!("{s}/");
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &["-p", &again]), 0);
        assert!(out.is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mkdir_p_over_a_file_is_an_error() {
        let d = tmp("file");
        let f = d.join("f");
        std::fs::write(&f, b"x").unwrap();
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &["-p", f.to_str().unwrap()]), 1);
        let under = f.join("x");
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &["-p", under.to_str().unwrap()]), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mkdir_no_operand_is_status_1() {
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &[]), 1);
        assert_eq!(out, b"mkdir: missing operand\n");
        let mut out = Vec::new();
        assert_eq!(do_mkdir(&mut out, &["-p"]), 1);
    }
}
