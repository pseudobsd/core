// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `usleep` applet (#239): `usleep N` sleeps N microseconds.

use crate::iohelp::parse_count;
use std::ffi::OsString;
use std::time::Duration;

const USAGE: &str = "usage: usleep microseconds";

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    let [n] = args.as_slice() else {
        eprintln!("{USAGE}");
        return 1;
    };
    let Some(us) = parse_count(n) else {
        eprintln!("usleep: bad number: {n}\n{USAGE}");
        return 1;
    };
    std::thread::sleep(Duration::from_micros(us));
    0
}
