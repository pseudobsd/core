// SPDX-License-Identifier: GPL-3.0-or-later
//
//! `pipecount` -- the #41 orphan ratchet instrument (ITEM-065 D4), test-
//! only behind the `forkd-test` cargo feature (off by default). Counts the
//! pipes this process can create-and-write-one-byte before ENOMEM.
//!
//! The whole module is gated at its `mod` declaration in main.rs
//! (`#[cfg(feature = "forkd-test")]`), so it compiles only into live
//! probe/acceptance builds of `sh.elf`.

use std::ffi::c_int;

/// The number of pipes this process can create-and-write-one-byte before
/// ENOMEM (docs/pipe-space.md section 6, the orphan ratchet). Each pipe
/// is charged its 16 KiB at `pipe()`, not on write, so the one-byte write
/// only proves the pipe is real. The read end of each is kept open (to
/// hold the charge) and everything is released before returning, so two
/// calls measure available space before/after a run. Mirrors
/// tools/fork-probe/src/forkd_probe.rs `count_pipes`.
#[cfg(target_vendor = "sie")]
pub fn count_pipes() -> i32 {
    // Raise the fd limit first (the count can exceed the default).
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        rl.rlim_cur = rl.rlim_max;
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    }
    let mut n = 0i32;
    let mut keep: Vec<c_int> = Vec::new();
    loop {
        let mut p = [0i32; 2];
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            break;
        }
        let byte = [0x78u8; 1];
        // SAFETY: byte is live for the call.
        let w = unsafe { libc::write(p[1], byte.as_ptr() as *const _, 1) };
        if w != 1 {
            // A bufferless/dead pipe (prediction 1): stop here.
            unsafe {
                libc::close(p[0]);
                libc::close(p[1]);
            }
            break;
        }
        unsafe { libc::close(p[1]) };
        keep.push(p[0]);
        n += 1;
    }
    for r in &keep {
        unsafe { libc::close(*r) };
    }
    n
}

/// The `pipecount` applet body (ITEM-065 D4): print the pipe count to
/// stdout and return it as the exit status. Runs as a forked child in the
/// live acceptance (65.5), so it leaks nothing itself. Wired as an applet
/// in 65.4; until then it is only dead code in the self-test build.
#[allow(dead_code)]
#[cfg(target_vendor = "sie")]
pub fn run() -> i32 {
    let n = count_pipes();
    println!("pipecount: {n}");
    n
}
