// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init's single-instance lock (#257 hardening, from the 257.9 review; plain init too since
//! #257.21, decision 17): an exclusive, non-blocking `flock` on `PREFIX/run/init.lock`, held for
//! init's whole life, taken first thing in `main`. A second init started meanwhile logs one line and
//! exits before its banner, its run marker, its unpack (a bundled init) and its psshd. Moved here
//! from `unpack.rs` (which is built only with `bundle`); the lock body is unchanged.

use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// The single-instance lock file, relative to the prefix ([`lock_single_instance`]).
/// Never unlinked: a new file at the path would be a new inode, and two inits would both "hold" it.
pub const LOCK: &str = "run/init.lock";

/// The result of [`lock_single_instance`].
#[derive(Debug)]
pub enum Lock {
    /// This process holds the lock as long as the file stays open (keep it until exit).
    Held(fs::File),
    /// Another process holds it.
    Busy,
}

/// An exclusive, non-blocking `flock` on `PREFIX/run/init.lock`. Two inits started at once would
/// otherwise supervise two psshds (and, bundled, unpack into the same `.unpack-tmp` names). The
/// lock lives on the open file, so it goes away with the process (no stale lock after a crash);
/// the file is opened close-on-exec (std's default), so no child keeps it. `Busy` only for
/// EWOULDBLOCK; any other error is returned and the caller fails closed (maintainer accepted 2026-12-15
/// 07:24 PST, ITEM-257 decision 18; installer-257.md "257.9").
pub fn lock_single_instance(prefix: &Path) -> Result<Lock, String> {
    let p = prefix.join(LOCK);
    if let Some(d) = p.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(d)
            .map_err(|e| format!("create {}: {}", d.display(), e))?;
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        // Never truncate: the lock is the inode, not its bytes, and a second init must not
        // write to the file the first one holds.
        .truncate(false)
        .mode(0o644)
        .open(&p)
        .map_err(|e| format!("open {}: {}", p.display(), e))?;
    // SAFETY: flock on a valid fd that `f` owns for the whole call.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Lock::Held(f));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(Lock::Busy)
    } else {
        Err(format!("flock {}: {}", p.display(), e))
    }
}

/// init's start-up gate, first thing in `main`: `Some(file)` (keep it open until exit) after the
/// klog line `init: holds PREFIX/run/init.lock` when this init holds the lock; `None` after one klog
/// line when another init holds it or the lock fails, and the caller then exits 1 without a banner,
/// a run marker, an unpack or a psshd (fails closed).
pub fn guard(prefix: &Path, log: &mut dyn FnMut(&str)) -> Option<fs::File> {
    match lock_single_instance(prefix) {
        Ok(Lock::Held(f)) => {
            log(&format!("init: holds {}/{}", prefix.display(), LOCK));
            Some(f)
        }
        Ok(Lock::Busy) => {
            log(&format!(
                "init: another init holds {}/{}, exiting (no unpack, no psshd)",
                prefix.display(),
                LOCK
            ));
            None
        }
        Err(e) => {
            log(&format!("init: SINGLE-INSTANCE LOCK FAILED, psshd not started: {}", e));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_prefix(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("init-instance-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn a_second_instance_is_refused_while_the_lock_is_held() {
        let p = temp_prefix("lock");
        let first = match lock_single_instance(&p) {
            Ok(Lock::Held(f)) => f,
            other => panic!("first lock: {:?}", other),
        };
        assert!(p.join(LOCK).is_file());
        // flock belongs to the open file, so a second open in this process stands in for a
        // second init.
        assert!(matches!(lock_single_instance(&p), Ok(Lock::Busy)));
        assert!(matches!(lock_single_instance(&p), Ok(Lock::Busy)));
        drop(first);
        assert!(matches!(lock_single_instance(&p), Ok(Lock::Held(_))));
        let _ = fs::remove_dir_all(&p);
    }

    /// #257.21: the gate `main` runs first (plain and bundled init alike): the first init passes with
    /// a `holds` line; a second one gets `None` (main exits 1 before the banner, the run marker and
    /// psshd) and one klog line; once the first is gone the next init passes again.
    #[test]
    fn guard_lets_one_init_through_and_turns_a_second_away() {
        let p = temp_prefix("guard");
        let mut lines: Vec<String> = Vec::new();
        let first = guard(&p, &mut |s: &str| lines.push(s.to_string()));
        assert!(first.is_some());
        assert_eq!(lines, vec![format!("init: holds {}/run/init.lock", p.display())]);
        lines.clear();
        assert!(guard(&p, &mut |s: &str| lines.push(s.to_string())).is_none());
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].starts_with("init: another init holds "), "{}", lines[0]);
        assert!(lines[0].ends_with("/run/init.lock, exiting (no unpack, no psshd)"), "{}", lines[0]);
        drop(first);
        assert!(guard(&p, &mut |s: &str| lines.push(s.to_string())).is_some());
        let _ = fs::remove_dir_all(&p);
    }

    /// A lock that cannot be taken (here: `run` is a file, so the directory cannot be made) fails
    /// closed with one klog line.
    #[test]
    fn guard_fails_closed_on_a_lock_error() {
        let p = temp_prefix("guard-err");
        fs::write(p.join("run"), b"not a directory").unwrap();
        let mut lines: Vec<String> = Vec::new();
        assert!(guard(&p, &mut |s: &str| lines.push(s.to_string())).is_none());
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].starts_with("init: SINGLE-INSTANCE LOCK FAILED, psshd not started: "), "{}", lines[0]);
        let _ = fs::remove_dir_all(&p);
    }
}
