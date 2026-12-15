// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! hello -- argv/env/cwd echo, `-c` shell stand-in, `exit N`, `crash`.
//!
//! No args, or `-c <s>` with `<s>` starting with `cat`: copy stdin to
//! stdout until EOF, print nothing else, exit 0 -- UNLESS the no-argv
//! sentinel file (below) is present, in which case it crashes instead.
//! Otherwise print argv, env and cwd one per line, then act on argv[1]:
//!   `-c <s>`   print `C=<s>`; `exit N` exits N, `crash` segfaults,
//!              anything else exits 0.
//!   `exit N`   exit N.
//!   `crash`    segfault.
//! Any write error exits 1.
//!
//! ITEM-066 66.3: reactor's loader sends a payload with no argv (the
//! same constraint run-applet-probe.sh's header already documents for
//! its own sentinel-file trigger), so `crash` needs a no-argv path too
//! to be usable as a real, Syscore-reaped crash generator deployed
//! standalone (not forked from psshd -- the forked-applet crash this
//! binary's `crash` mode once reproduced via Wall 1 was fixed upstream
//! on 2026-11-23, #69.2/#71.1). `HELLO_CRASH_SENTINEL` checked first,
//! before the stdin-copy path, so its presence is a deliberate override
//! of the normal no-argv behavior, not a silent default.

// Link the std runtime glue on the PS5 target (see Cargo.toml).
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use std::io::{self, Read, Write};
use std::process::exit;

fn crash() -> ! {
    // SAFETY: deliberate null write to raise SIGSEGV.
    unsafe { std::ptr::write_volatile(std::ptr::null_mut::<u8>(), 1) };
    exit(139)
}

/// ITEM-066 66.3: the path a no-argv deploy checks before falling back
/// to stdin-copy. Present -> crash(); absent (the common case, `Path::exists`
/// false on ENOENT) -> unchanged behavior.
const HELLO_CRASH_SENTINEL: &str = "/data/psshd/hello-crash-sentinel";

fn exit_arg(s: &str) -> Option<i32> {
    s.strip_prefix("exit ").and_then(|n| n.trim().parse().ok())
}

fn copy_stdin(out: &mut impl Write) -> io::Result<()> {
    let mut buf = [0u8; 4096];
    let mut stdin = io::stdin().lock();
    loop {
        let n = match stdin.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        out.write_all(&buf[..n])?;
        out.flush()?;
    }
}

fn run() -> io::Result<()> {
    let args: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let out = io::stdout();
    let mut out = out.lock();

    // No args, or `-c cat...`: copy stdin to stdout until EOF and nothing
    // else (so a stdin test sees exactly its own bytes back) -- unless the
    // no-argv crash sentinel is present, checked first since a loader send
    // carries no argv at all.
    let c_cat = args.len() > 2 && args[1] == "-c" && args[2].starts_with("cat");
    if args.len() <= 1 || c_cat {
        if args.len() <= 1 && std::path::Path::new(HELLO_CRASH_SENTINEL).exists() {
            crash();
        }
        return copy_stdin(&mut out);
    }

    for (i, a) in args.iter().enumerate() {
        writeln!(out, "ARGV[{}]={}", i, a)?;
    }
    for (k, v) in std::env::vars_os() {
        writeln!(out, "ENV {}={}", k.to_string_lossy(), v.to_string_lossy())?;
    }
    match std::env::current_dir() {
        Ok(d) => writeln!(out, "CWD={}", d.display())?,
        Err(_) => writeln!(out, "CWD=(error)")?,
    }

    let code = if args[1] == "-c" {
        let c = args.get(2).map(String::as_str).unwrap_or("");
        writeln!(out, "C={}", c)?;
        out.flush()?;
        if c == "crash" {
            crash();
        }
        exit_arg(c).unwrap_or(0)
    } else if args[1] == "crash" {
        out.flush()?;
        crash();
    } else if args[1] == "exit" {
        args.get(2).and_then(|n| n.parse().ok()).unwrap_or(0)
    } else {
        0
    };
    out.flush()?;
    exit(code)
}

fn main() {
    if run().is_err() {
        exit(1);
    }
}
