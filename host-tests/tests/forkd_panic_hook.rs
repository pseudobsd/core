// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #74.2: host-side test that
//! `panic_hook::install_fork_child_panic_hook()` turns a subsequent
//! `panic!` in a `libc::fork()` child into a clean SIGABRT exit,
//! short-circuiting Rust's default panic machinery.
//!
//! The 74.1b bug is NOT host-reproducible: the host's fork child
//! inherits an intact libstd `.bss`, so `HOOK` is `Hook::Default` and
//! `default_hook` runs as normal. What this test catches is a
//! regression in the FIX: if the hook is removed, changed to not
//! abort, or changed to print before aborting, the child's exit
//! shape / stderr content changes in detectable ways.
//!
//! The test runs the probe three times:
//!   (1) Baseline (no hook installed): child panics, Rust's default
//!       hook prints to stderr, panic=unwind on the host test profile
//!       (release's panic=abort does not apply to `cargo test`) exits
//!       the child with 101 unsignaled. Confirms the "before" state.
//!   (2) With the hook installed: child panics, SIGABRT, empty-ish
//!       stderr (just the hook's "fork-child panic: ..." line). This
//!       is the "after" state the production fix produces.
//!   (3) With the hook installed but panic triggered via
//!       `std::panic::panic_any(0u8)`: covers the non-string payload
//!       path so a regression that assumes `info.payload().is::<&str>()`
//!       does not slip in.

use psshd_host_tests::panic_hook::install_fork_child_panic_hook;
use std::io::Read;
use std::os::unix::io::FromRawFd;

#[derive(Debug)]
struct ChildOutcome {
    status: i32,
    stderr: String,
}

/// Fork a child, run `body` in the child, capture its stderr, and
/// waitpid. Returns the raw wait status + the stderr the child wrote.
fn run_in_fork<F: FnOnce() + std::panic::UnwindSafe>(body: F) -> ChildOutcome {
    let mut pipefd = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
    let (r, w) = (pipefd[0], pipefd[1]);
    // SAFETY: well-formed POSIX fork.
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        // Child: redirect stderr to the pipe write end, then run body.
        // Close the read end; do NOT drop any std handles explicitly
        // (we want a realistic shape).
        unsafe {
            libc::close(r);
            libc::dup2(w, 2);
            libc::close(w);
        }
        // Run body. If it panics with the default (unwind) handler,
        // the catch_unwind below records it; without catch_unwind the
        // process would exit 101 unsignaled on the host.
        //
        // We deliberately do NOT catch_unwind here: the whole point
        // is to observe the child's actual exit shape.
        body();
        // If body returns without panicking, exit cleanly.
        unsafe { libc::_exit(0) };
    }
    // Parent: close the write end, read stderr, waitpid.
    unsafe { libc::close(w) };
    let mut stderr = String::new();
    let mut f = unsafe { std::fs::File::from_raw_fd(r) };
    let _ = f.read_to_string(&mut stderr);
    let mut status: i32 = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "waitpid returned {waited}, expected {pid}");
    ChildOutcome { status, stderr }
}

fn term_sig(status: i32) -> Option<i32> {
    if libc::WIFSIGNALED(status) {
        Some(libc::WTERMSIG(status))
    } else {
        None
    }
}

// (Baseline test removed: a fork child inside a `cargo test` process
// inherits libtest's panic hook, which does not unwind the way a
// standalone binary does; the baseline outcome is dominated by
// libtest's internals and is not a faithful "before-fix" shape. The
// two tests below -- which set the hook before the panic -- do not
// depend on the inherited hook and are sufficient to catch
// regressions in the fix.)

/// The fix: install the hook, then panic. Child exits via SIGABRT
/// with the hook's "fork-child panic: ..." line on stderr. Any
/// regression (hook removed, changed to not abort, changed to not
/// print, changed to print the raw default-hook output) fails one of
/// the asserts below.
#[test]
fn fork_child_with_hook_aborts_on_panic_with_tagged_stderr() {
    let outcome = run_in_fork(|| {
        install_fork_child_panic_hook();
        panic!("hooked test panic");
    });
    eprintln!("hooked outcome: {outcome:?}");
    assert_eq!(
        term_sig(outcome.status),
        Some(libc::SIGABRT),
        "expected SIGABRT, got status=0x{:x}",
        outcome.status,
    );
    assert!(
        outcome.stderr.contains("fork-child panic:"),
        "expected hook's 'fork-child panic:' tag on stderr; got {:?}",
        outcome.stderr,
    );
    assert!(
        outcome.stderr.contains("hooked test panic"),
        "expected the actual panic message in the hook's output; got {:?}",
        outcome.stderr,
    );
}

/// Non-string panic payload: `std::panic::panic_any(u8)` sends a
/// non-string payload. The hook formats `info` via Display, which
/// handles any payload. Catches a regression that tries to downcast
/// the payload as `&str` and loses the message for non-string panics.
#[test]
fn fork_child_with_hook_aborts_on_non_string_panic() {
    let outcome = run_in_fork(|| {
        install_fork_child_panic_hook();
        std::panic::panic_any(0xABu8);
    });
    eprintln!("non-string outcome: {outcome:?}");
    assert_eq!(
        term_sig(outcome.status),
        Some(libc::SIGABRT),
        "expected SIGABRT on non-string panic, got status=0x{:x}",
        outcome.status,
    );
    assert!(
        outcome.stderr.contains("fork-child panic:"),
        "expected hook's tag even for a non-string panic; got {:?}",
        outcome.stderr,
    );
}

/// #165.8: the hook must not depend on std's stderr lock/`RefCell`.
/// On the console a forked uutils 0.13.0 `cp --version` panicked while
/// std's stderr `RefCell` was already borrowed; the old hook
/// (`std::io::stderr().lock()` + `writeln!`) then hit `BorrowMutError`
/// (std/src/io/stdio.rs:1089) and std aborted with "thread panicked
/// while processing panic", losing the first panic's message.
///
/// The host cannot leave std's own `RefCell` borrowed from outside std,
/// so this drives the same dependency through the lock: another thread
/// holds `stderr().lock()` for good, then the main thread panics. A
/// hook that goes through std stderr blocks on that lock (the alarm
/// turns the block into SIGALRM); the raw-fd-2 hook writes the
/// message and dies by SIGABRT.
#[test]
fn fork_child_hook_does_not_need_std_stderr() {
    let outcome = run_in_fork(|| {
        // Alarm first: a malloc lock inherited from another test thread
        // could otherwise hang the child before any timeout exists.
        // SAFETY: plain alarm(2) in the fork child.
        unsafe { libc::alarm(5) };
        install_fork_child_panic_hook();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _held = std::io::stderr().lock();
            tx.send(()).unwrap();
            loop {
                std::thread::park();
            }
        });
        rx.recv().unwrap();
        panic!("panic while stderr is held");
    });
    eprintln!("held-stderr outcome: {outcome:?}");
    assert_eq!(
        term_sig(outcome.status),
        Some(libc::SIGABRT),
        "expected SIGABRT (SIGALRM = the hook blocked on std stderr), got status=0x{:x}",
        outcome.status,
    );
    assert!(
        outcome.stderr.contains("fork-child panic:")
            && outcome.stderr.contains("panic while stderr is held"),
        "expected the panic's message on stderr; got {:?}",
        outcome.stderr,
    );
}
