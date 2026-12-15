// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! coreutils -- uutils multicall binary.
//!
//! Dispatches on `basename(argv[0])` (a symlink, hard link or copy named
//! after the applet), or on `coreutils <applet> [args...]`. With no applet,
//! `coreutils --list` prints the applet names, one per line.
//!
//! The applet list and dispatch live in the `coreutils` library crate
//! (src/lib.rs, ITEM-065 #65.1) so `sh` can link them into one ELF; this
//! binary is a thin wrapper over that library.

use coreutils::{dispatch, APPLETS};

use std::ffi::OsString;
use std::io::Write;
use std::path::Path;

/// Final path component of `argv[0]`, lossily decoded.
fn basename(argv0: &OsString) -> String {
    Path::new(argv0)
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn main() {
    let mut args: Vec<OsString> = std::env::args_os().collect();
    let argv0 = args.first().cloned().unwrap_or_default();
    let name = basename(&argv0);

    // Called by applet name (link/copy), or as `coreutils <applet> ...`.
    if name != "coreutils" {
        if let Some(code) = dispatch(&name, args.clone().into_iter()) {
            std::process::exit(code);
        }
    }

    // `coreutils` itself: the applet is argv[1].
    if args.len() < 2 {
        eprintln!("coreutils: missing applet name; try 'coreutils --list'");
        std::process::exit(1);
    }
    args.remove(0);
    if args[0] == "--list" {
        let out = std::io::stdout();
        let mut out = out.lock();
        for a in APPLETS {
            if writeln!(out, "{a}").is_err() {
                std::process::exit(1);
            }
        }
        std::process::exit(0);
    }
    let applet = args[0].to_string_lossy().into_owned();
    match dispatch(&applet, args.into_iter()) {
        Some(code) => std::process::exit(code),
        None => {
            eprintln!("coreutils: unknown applet '{applet}'");
            std::process::exit(127);
        }
    }
}
