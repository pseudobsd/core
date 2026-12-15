// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `tty` applet: report whether standard input is a terminal (#238).
//!
//! `uu_tty` 0.13.0 calls `ttyname_r`, which the PS5 SDK libc lacks (link error, #238), so
//! this is hand-written on `isatty(3)`. Stdin not a terminal: prints `not a tty` and returns 1
//! (as GNU). Stdin a terminal: the name cannot be looked up, so it prints `/dev/tty`, the
//! generic name of the controlling terminal. `-s` / `--silent` / `--quiet` print nothing.

use std::ffi::OsString;

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let mut silent = false;
    for a in args.skip(1) {
        match a.to_str() {
            Some("-s" | "--silent" | "--quiet") => silent = true,
            Some("--version") => {
                println!("tty (PseudoBSD hand-written, isatty only)");
                return 0;
            }
            Some("--help" | "-h") => {
                println!("Usage: tty [OPTION]...\nPrint the file name of the terminal connected to standard input.\n\n  -s, --silent, --quiet  print nothing, only return an exit status");
                return 0;
            }
            _ => {
                eprintln!("tty: invalid argument {:?}\nUsage: tty [-s]", a);
                return 2;
            }
        }
    }
    // SAFETY: isatty only inspects fd 0.
    let is_tty = unsafe { libc::isatty(0) } == 1;
    if !silent {
        println!("{}", if is_tty { "/dev/tty" } else { "not a tty" });
    }
    if is_tty { 0 } else { 1 }
}
