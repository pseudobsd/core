// SPDX-License-Identifier: GPL-3.0-or-later
//
//! sysutils -- multicall binary for the zsshd session commands PseudoBSD's `sh`
//! had no program for (ITEM-166). `applets.rs` holds the applet list and the
//! dispatch; this file only collects argv and the standard streams.

mod applets;

// applets.rs names the builtins as `crate::platform::builtins` (the
// host-tests crate provides the same path).
use psshd::platform;

use std::io::Write;

fn main() {
    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let stdout = std::io::stdout();
    let stderr = std::io::stderr();
    let mut out = stdout.lock();
    let mut err = stderr.lock();
    let code = applets::run(&argv, &mut out, &mut err);
    let _ = out.flush();
    std::process::exit(code);
}
