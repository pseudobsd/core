// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init's marker file `PREFIX/run/init.pid` (ITEM-046 #46.3).
//!
//! Format (docs/pseudobsd.md "The first init (#46, design
//! 2026-11-19)"): one ASCII `key=value` per line,
//!
//! ```text
//! pid=<init pid>
//! boot=<kern.boottime tv_sec>
//! ```
//!
//! `boot=0` when `kern.boottime` is unreadable. Readers ignore unknown
//! keys and treat the marker as live only when `boot=` equals the current
//! boot time AND the pid is alive. Written by temp file + `rename` so a
//! reader never sees half a file; removed when init gives up.
//!
//! Portable: the host tests write real files under a temp directory.

use std::fs;
use std::io::{self, Write};
use std::path::Path;

/// Directory the marker lives in (created if missing).
pub const MARKER_DIR: &str = concat!(crate::pseudobsd_prefix!(), "/run");
/// The marker's file name inside `MARKER_DIR`.
pub const MARKER_NAME: &str = "init.pid";
// Temp name for the atomic write; same directory so `rename` is atomic.
const TEMP_NAME: &str = "init.pid.tmp";

/// What the marker records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marker {
    pub pid: u32,
    /// `kern.boottime` seconds, or 0 when unreadable.
    pub boot: u64,
}

/// The file's bytes for `m`.
pub fn format(m: &Marker) -> String {
    format!("pid={}\nboot={}\n", m.pid, m.boot)
}

/// Parse a marker. Needs `pid=` and `boot=` (decimal); ignores unknown
/// keys and blank lines; a later duplicate key wins. `None` on anything
/// else missing or malformed. init itself only writes; this is the reader
/// side's reference (reactor #221) and the tests' round trip.
#[cfg_attr(not(test), allow(dead_code))]
pub fn parse(s: &str) -> Option<Marker> {
    let mut pid = None;
    let mut boot = None;
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=')?;
        match k {
            "pid" => pid = Some(v.parse().ok()?),
            "boot" => boot = Some(v.parse().ok()?),
            _ => {}
        }
    }
    Some(Marker { pid: pid?, boot: boot? })
}

/// Write `m` to `dir/init.pid` atomically, creating `dir` if needed and
/// replacing any existing marker (an old boot's, or our own).
pub fn write_atomic(dir: &Path, m: &Marker) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(TEMP_NAME);
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(format(m).as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(MARKER_NAME))
}

/// Remove `dir/init.pid`; a marker that is already gone is not an error.
pub fn remove(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(MARKER_NAME)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

/// `kern.boottime` seconds via `sysctl({CTL_KERN, KERN_BOOTTIME})`, the
/// call zsshd's `uptime -v` makes; 0 when the call fails.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub fn boot_time() -> u64 {
    let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut len = std::mem::size_of::<libc::timeval>();
    // SAFETY: mib names a timeval-sized value; tv and len are valid and
    // len holds tv's size.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            &mut tv as *mut libc::timeval as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if r != 0 || len != std::mem::size_of::<libc::timeval>() || tv.tv_sec <= 0 {
        return 0;
    }
    tv.tv_sec as u64
}

/// Linux has no KERN_BOOTTIME sysctl: the CI host-test build only needs this
/// to compile (init runs on FreeBSD).
#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
pub fn boot_time() -> u64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("init-marker-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn format_is_two_lines() {
        assert_eq!(format(&Marker { pid: 142, boot: 1763590000 }), "pid=142\nboot=1763590000\n");
        assert_eq!(format(&Marker { pid: 7, boot: 0 }), "pid=7\nboot=0\n");
    }

    #[test]
    fn parse_round_trips() {
        let m = Marker { pid: 188, boot: 1763590123 };
        assert_eq!(parse(&format(&m)), Some(m));
    }

    #[test]
    fn parse_ignores_unknown_keys_and_order() {
        assert_eq!(
            parse("boot=5\nversion=2\n\npid=9\n"),
            Some(Marker { pid: 9, boot: 5 })
        );
    }

    #[test]
    fn parse_rejects_missing_or_malformed() {
        assert_eq!(parse("pid=9\n"), None);
        assert_eq!(parse("boot=5\n"), None);
        assert_eq!(parse("pid=x\nboot=5\n"), None);
        assert_eq!(parse("pid=9\nboot=-1\n"), None);
        assert_eq!(parse("pid 9\nboot=5\n"), None);
        assert_eq!(parse(""), None);
    }

    #[test]
    fn write_creates_dir_replaces_and_leaves_no_temp() {
        let d = temp_dir("write").join("freepsd");
        write_atomic(&d, &Marker { pid: 1, boot: 2 }).unwrap();
        write_atomic(&d, &Marker { pid: 3, boot: 4 }).unwrap();
        let s = fs::read_to_string(d.join(MARKER_NAME)).unwrap();
        assert_eq!(parse(&s), Some(Marker { pid: 3, boot: 4 }));
        assert!(!d.join(TEMP_NAME).exists());
        remove(&d).unwrap();
        assert!(!d.join(MARKER_NAME).exists());
        // Removing again is fine.
        remove(&d).unwrap();
        let _ = fs::remove_dir_all(d.parent().unwrap());
    }

    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    #[test]
    fn boot_time_reads_on_the_host() {
        // The dev Mac has kern.boottime; the console is 46.5's to check.
        let b = boot_time();
        assert!(b > 1_500_000_000, "boot_time {}", b);
    }
}
