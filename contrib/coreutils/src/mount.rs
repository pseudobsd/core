// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `mount` applet (#182's list part, built in #187): list the mounted filesystems, read-only.
//!
//! `mount` with no operand prints one line per filesystem,
//! `<from> on <mountpoint> (<type>[, <flag>...])`, the layout of BSD `mount(8)` without
//! arguments. Any operand is refused: mounting is the system's business on the console.
//! The flags shown are the subset whose bit values agree between the PS5 SDK
//! (`sys/mount.h`: RDONLY 1, SYNCHRONOUS 2, NOEXEC 4, NOSUID 8, ASYNC 0x40, LOCAL 0x1000,
//! NOATIME 0x10000000) and a macOS or FreeBSD host.
//!
//! The list comes from `getfsstat(2)`. On the console it is the raw syscall (SDK
//! `sys/syscall.h` `SYS_getfsstat` 395) into the SDK's `struct statfs`, 472 bytes, field
//! for field from `sys/mount.h`, because the `libc` crate's `statfs` is not that layout.
//! The host build calls `libc::getfsstat`. Written from the man page and those headers.

use std::ffi::OsString;
use std::io::{self, Write};

const USAGE: &str = "usage: mount   (read-only: lists the mounted filesystems)";

/// One mounted filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub from: String,
    pub on: String,
    pub fstype: String,
    pub flags: u64,
}

const FLAGS: &[(u64, &str)] = &[
    (0x0000_0001, "read-only"),
    (0x0000_0002, "synchronous"),
    (0x0000_0004, "noexec"),
    (0x0000_0008, "nosuid"),
    (0x0000_0040, "asynchronous"),
    (0x0000_1000, "local"),
    (0x1000_0000, "noatime"),
];

/// The line for `r`, without its newline.
pub fn format_row(r: &Row) -> String {
    let mut s = format!("{} on {} ({}", r.from, r.on, r.fstype);
    for &(bit, name) in FLAGS {
        if r.flags & bit != 0 {
            s.push_str(", ");
            s.push_str(name);
        }
    }
    s.push(')');
    s
}

fn cstr(b: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = b.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// SDK `sys/mount.h` `struct statfs`: `MFSNAMELEN` 16, `MNAMELEN` 88, `uid_t` 32 bits,
/// `fsid_t` two `int32_t`.
#[cfg(target_vendor = "sie")]
#[repr(C)]
struct Statfs {
    f_version: u32,
    f_type: u32,
    f_flags: u64,
    f_bsize: u64,
    f_iosize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: i64,
    f_files: u64,
    f_ffree: i64,
    f_syncwrites: u64,
    f_asyncwrites: u64,
    f_syncreads: u64,
    f_asyncreads: u64,
    f_spare: [u64; 10],
    f_namemax: u32,
    f_owner: u32,
    f_fsid: [i32; 2],
    f_charspare: [libc::c_char; 80],
    f_fstypename: [libc::c_char; 16],
    f_mntfromname: [libc::c_char; 88],
    f_mntonname: [libc::c_char; 88],
}

// 8 + 12*8 + 80 + 4 + 4 + 8 + 80 + 16 + 88 + 88.
#[cfg(target_vendor = "sie")]
const _: () = assert!(core::mem::size_of::<Statfs>() == 472);

#[cfg(target_vendor = "sie")]
fn list() -> Result<Vec<Row>, i32> {
    const SYS_GETFSSTAT: libc::c_int = 395;
    const MNT_NOWAIT: libc::c_int = 2;
    let call = |buf: *mut Statfs, bytes: usize| -> Result<usize, i32> {
        // SAFETY: `buf` is null with 0 bytes, or writable for `bytes` bytes of `Statfs`.
        let r = unsafe { libc::syscall(SYS_GETFSSTAT, buf, bytes as libc::c_long, MNT_NOWAIT) };
        if r < 0 {
            Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
        } else {
            Ok(r as usize)
        }
    };
    let count = call(core::ptr::null_mut(), 0)?;
    // Room for a mount that appears between the two calls.
    let cap = count + 8;
    // SAFETY: `Statfs` is plain integers and byte arrays; all-zero is valid.
    let mut v: Vec<Statfs> = (0..cap).map(|_| unsafe { core::mem::zeroed() }).collect();
    let n = call(v.as_mut_ptr(), cap * core::mem::size_of::<Statfs>())?;
    Ok(v.iter()
        .take(n.min(cap))
        .map(|s| Row {
            from: cstr(&s.f_mntfromname),
            on: cstr(&s.f_mntonname),
            fstype: cstr(&s.f_fstypename),
            flags: s.f_flags,
        })
        .collect())
}

#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn list() -> Result<Vec<Row>, i32> {
    // SAFETY: a null buffer asks for the count.
    let total = unsafe { libc::getfsstat(core::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if total < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    let cap = total as usize + 8;
    // SAFETY: `statfs` is plain data; all-zero is valid.
    let mut v: Vec<libc::statfs> = (0..cap).map(|_| unsafe { core::mem::zeroed() }).collect();
    let bytes = (cap * core::mem::size_of::<libc::statfs>()) as _;
    // SAFETY: `v` is writable for `bytes` bytes.
    let n = unsafe { libc::getfsstat(v.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    Ok(v.iter()
        .take((n as usize).min(cap))
        .map(|s| Row {
            from: cstr(&s.f_mntfromname),
            on: cstr(&s.f_mntonname),
            fstype: cstr(&s.f_fstypename),
            #[allow(clippy::unnecessary_cast)]
            flags: s.f_flags as u64,
        })
        .collect())
}

#[cfg(all(not(target_vendor = "sie"), not(any(target_os = "macos", target_os = "freebsd"))))]
fn list() -> Result<Vec<Row>, i32> {
    Err(libc::ENOSYS)
}

pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    if args.count() > 1 {
        eprintln!("{USAGE}");
        return 1;
    }
    let rows = match list() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("mount: getfsstat: {}", crate::iohelp::os_msg(&io::Error::from_raw_os_error(e)));
            return 1;
        }
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    for r in &rows {
        if writeln!(out, "{}", format_row(r)).is_err() {
            return 1;
        }
    }
    if out.flush().is_err() {
        1
    } else {
        0
    }
}

// ---- mountpoint (#239) ----

const MOUNTPOINT_USAGE: &str = "usage: mountpoint [-q] dir";

/// True when `dir` is the same directory (device and inode, symlinks followed) as one of the
/// mounted filesystems' mount points, so `/data/` and a symlink to it count too. A mount point
/// that cannot be stat'ed is skipped.
fn is_mount_point(dir: &std::fs::Metadata, rows: &[Row]) -> bool {
    use std::os::unix::fs::MetadataExt;
    rows.iter().any(|r| {
        std::fs::metadata(&r.on).is_ok_and(|m| (m.dev(), m.ino()) == (dir.dev(), dir.ino()))
    })
}

/// `mountpoint [-q] dir`: status 0 when `dir` is a mount point, 1 when it is not or cannot be
/// read; `-q` prints nothing. args[0] is the applet name.
pub fn mountpoint_main(args: impl Iterator<Item = OsString>) -> i32 {
    let mut quiet = false;
    let mut dirs: Vec<OsString> = Vec::new();
    let mut flags_done = false;
    for a in args.skip(1) {
        let s = a.to_string_lossy();
        if flags_done || s == "-" || !s.starts_with('-') {
            dirs.push(a);
        } else if s == "--" {
            flags_done = true;
        } else if s == "-q" {
            quiet = true;
        } else {
            eprintln!("mountpoint: unknown option {s}\n{MOUNTPOINT_USAGE}");
            return 1;
        }
    }
    let [dir] = dirs.as_slice() else {
        eprintln!("{MOUNTPOINT_USAGE}");
        return 1;
    };
    let shown = dir.to_string_lossy();
    let meta = match std::fs::metadata(dir) {
        Ok(m) => m,
        Err(e) => {
            if !quiet {
                eprintln!("mountpoint: {shown}: {}", crate::iohelp::os_msg(&e));
            }
            return 1;
        }
    };
    let rows = match list() {
        Ok(r) => r,
        Err(e) => {
            if !quiet {
                eprintln!("mountpoint: getfsstat: {}", crate::iohelp::os_msg(&io::Error::from_raw_os_error(e)));
            }
            return 1;
        }
    };
    let found = is_mount_point(&meta, &rows);
    if !quiet {
        let not = if found { "" } else { "not " };
        if writeln!(io::stdout(), "{shown} is {not}a mountpoint").is_err() {
            return 1;
        }
    }
    i32::from(!found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_text_with_and_without_flags() {
        let r = Row { from: "/dev/da0".into(), on: "/data".into(), fstype: "ufs".into(), flags: 0 };
        assert_eq!(format_row(&r), "/dev/da0 on /data (ufs)");
        let r = Row { flags: 0x1 | 0x8 | 0x1000, ..r };
        assert_eq!(format_row(&r), "/dev/da0 on /data (ufs, read-only, nosuid, local)");
    }
}
