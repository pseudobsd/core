// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `hostname` applet: print the host name from libc `gethostname(3)`.
//!
//! Read-only: the SDK libc has no `sethostname` (docs/records/pseudobsd-applets-165.md
//! "165.2"), so any argument is a usage error, not a silent no-op.

use std::ffi::OsString;

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    if args.count() > 1 {
        eprintln!("usage: hostname   (read-only: no sethostname on the console)");
        return 1;
    }
    let mut buf = [0 as libc::c_char; 256];
    // SAFETY: `buf` is a valid writable buffer of the length passed.
    if unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len() - 1) } != 0 {
        eprintln!("hostname: {}", std::io::Error::last_os_error());
        return 1;
    }
    let bytes: Vec<u8> = buf.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    println!("{}", String::from_utf8_lossy(&bytes));
    0
}
