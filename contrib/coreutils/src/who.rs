// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `who` applet: list logged-in users -- always none. The console has no utmp
//! (the SDK libc has no `*utx*` family, docs/records/pseudobsd-applets-165.md
//! "165.2") and psshd records no sessions, so the answer is the one an empty
//! utmp gives: no output, status 0. Arguments are ignored.

use std::ffi::OsString;

/// The applet entry point; prints nothing and returns 0.
pub fn uumain(_args: impl Iterator<Item = OsString>) -> i32 {
    0
}
