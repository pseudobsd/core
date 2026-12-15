//! ITEM-086 86.8: close psshd's listening sockets on a crash before the
//! Syscore dump completes, so the dying process's listen socket stops
//! absorbing new SSH connections.
//!
//! Attempt 9 (`docs/records/init-composite-86.md` "Live result (#86.3)") proved SO_REUSEPORT
//! alone cannot fix the outage: after a SIGABRT, the kernel keeps the
//! crashed psshd's listen socket in the SO_REUSEPORT group and routes
//! new TCP connections to it, where no process ever calls `accept()`
//! until the Syscore dump finishes ~150 s later. 0/9 SIGABRT generations
//! served a `session open` after the SO_REUSEPORT bind. The correct fix
//! is for the crashing psshd to `close(2)` its own listen sockets as
//! early as possible on the crash path, which removes them from the
//! kernel's dispatch set.
//!
//! Design:
//! - Two `static AtomicI32` hold the listen fds (tcp/2222 and the
//!   control port at 127.0.0.1:28890). Main stores each via
//!   `AtomicI32::store` right after `bind + listen` returns, then
//!   calls `install`.
//! - `install` registers one `extern "C"` handler for `SIGABRT`,
//!   `SIGSEGV`, `SIGBUS` and `SIGILL` via `sigaction(2)`, saving the
//!   previously installed handler for each.
//! - The handler calls ONLY async-signal-safe libc (`close`,
//!   `sigaction`, `raise`) and reads the fd atomics (`load` with
//!   `SeqCst` is lock-free). It swaps each fd to `-1` so a repeated
//!   signal does not double-close.
//! - `SIGSEGV` / `SIGBUS` CHAIN to the previously installed handler
//!   (Rust std installs one for stack-overflow detection via guard page;
//!   preserving it keeps that behavior intact).
//! - Other signals (`SIGABRT`, `SIGILL`) restore `SIG_DFL` for that
//!   signal and `raise(sig)` so the crash and the Syscore dump still
//!   happen exactly as before.
//!
//! Portable (libc only); builds on host for the child-process test.

use std::sync::atomic::{AtomicI32, Ordering};

/// Listen fd for tcp/2222 (set by main.rs right after bind). `-1` when
/// not yet seeded or already closed by the crash handler.
pub static LISTEN_FD_MAIN: AtomicI32 = AtomicI32::new(-1);
/// Listen fd for 127.0.0.1:28890 (set by main.rs right after
/// `start_control`). `-1` when not yet seeded or already closed.
pub static LISTEN_FD_CONTROL: AtomicI32 = AtomicI32::new(-1);
/// Fork-server control-socket fd, psshd's end of the socketpair to
/// `sh --forkd` (set by `forkd::lifecycle::server_handle` on successful
/// server start, cleared on server death). Attempt 10 found: without
/// this, a crashed psshd keeps the socketpair's parent end open through
/// Syscore's ~150 s dump of the crashed pid, so `sh --forkd` never sees
/// EOF on fd 0 and stays alive -- causing check8 (`S_prev gone within
/// 10 s`) to FAIL on every SIGABRT generation. Closing this fd in the
/// crash handler makes forkd exit immediately.
pub static FORKD_FD: AtomicI32 = AtomicI32::new(-1);

// Previous handlers, saved by `install` and read by `on_crash` so a
// chained signal reaches whatever Rust std installed before us. One
// slot per signal number we handle; `install` runs single-threaded at
// boot before any crash can fire, and the handler reads these from
// signal context with no writers after install -- safe.
static mut PREV_SIGABRT: Option<libc::sigaction> = None;
static mut PREV_SIGSEGV: Option<libc::sigaction> = None;
static mut PREV_SIGBUS: Option<libc::sigaction> = None;
static mut PREV_SIGILL: Option<libc::sigaction> = None;

/// Install the crash handler for `SIGABRT`, `SIGSEGV`, `SIGBUS` and
/// `SIGILL`. Must be called AFTER `LISTEN_FD_MAIN` and
/// `LISTEN_FD_CONTROL` have been seeded; a crash before that point
/// would find no fd to close (which is still safe -- the handler no-ops
/// for a `-1` slot).
///
/// `log` is called once with the install result, or a one-line error per
/// signal if `sigaction` fails. Never panics; a `sigaction` failure for
/// one signal does not stop the others.
pub fn install(mut log: impl FnMut(&str)) {
    // SAFETY: single-threaded at boot; no other caller touches these
    // statics.
    unsafe {
        for (sig, slot) in [
            (libc::SIGABRT, &raw mut PREV_SIGABRT),
            (libc::SIGSEGV, &raw mut PREV_SIGSEGV),
            (libc::SIGBUS, &raw mut PREV_SIGBUS),
            (libc::SIGILL, &raw mut PREV_SIGILL),
        ] {
            let mut act: libc::sigaction = std::mem::zeroed();
            act.sa_sigaction = on_crash as *const () as usize;
            // SA_SIGINFO so on_crash sees (sig, info, ctx). SA_ONSTACK
            // so a real stack overflow (SIGSEGV on the guard page) runs
            // this handler on the per-thread alt stack set up by Rust
            // std, not on the exhausted regular stack -- which would
            // double-fault before we close the listen fd (pi review of
            // 86.8). SA_RESTART so EINTR does not spuriously fail a
            // syscall some other thread is waiting on; the crash path
            // itself does not retry anything.
            act.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK | libc::SA_RESTART;
            libc::sigemptyset(&mut act.sa_mask);
            let mut old: libc::sigaction = std::mem::zeroed();
            if libc::sigaction(sig, &act, &mut old) == 0 {
                *slot = Some(old);
            } else {
                // Portable errno read: std::io::Error::last_os_error
                // wraps `errno` on BSD/Darwin/Linux alike, where
                // libc::__error() is BSD/Darwin-only.
                let errno = std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(0);
                log(&format!(
                    "psshd: crash_close: sigaction({}) failed errno={}",
                    sig, errno
                ));
            }
        }
    }
    log("psshd: crash_close installed (SIGABRT SIGSEGV SIGBUS SIGILL)");
}

/// Close every tracked fd (listen fds and the fork-server control fd),
/// swapping each atomic to `-1` so a repeated call does not double-close.
/// Async-signal-safe (uses only atomic reads and `libc::close(2)`), so
/// the signal handler can call it directly; also callable from normal
/// code for host tests that need to observe the close without a signal
/// context (the "pi review 86.8 attempt-11" test refactor -- a live
/// SIGABRT reaps the whole fd table too fast to distinguish the
/// handler's close from the kernel's cleanup, so the real guarantee
/// must be tested through this helper).
///
/// Returns the number of fds actually closed (0..=3). Writes no logs:
/// a crash handler cannot allocate.
pub fn close_tracked_fds() -> usize {
    let mut closed = 0usize;
    for atomic in [&LISTEN_FD_MAIN, &LISTEN_FD_CONTROL, &FORKD_FD] {
        let fd = atomic.swap(-1, Ordering::SeqCst);
        if fd >= 0 {
            unsafe { libc::close(fd) };
            closed += 1;
        }
    }
    closed
}

// The actual crash handler. extern "C" because sigaction expects a
// C-ABI function pointer. Only async-signal-safe calls.
extern "C" fn on_crash(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    // 1. Close every tracked fd (both listen fds and the fork-server
    // control fd). See `close_tracked_fds` for the ordering guarantee.
    close_tracked_fds();

    // 2. SIGSEGV / SIGBUS: chain to the previously-installed handler
    // (Rust std's stack-overflow detection fires on these). Any other
    // signal: restore SIG_DFL and re-raise so the crash and Syscore
    // dump happen exactly as before.
    let prev = unsafe {
        match sig {
            libc::SIGABRT => (&raw const PREV_SIGABRT).as_ref().and_then(Option::as_ref),
            libc::SIGSEGV => (&raw const PREV_SIGSEGV).as_ref().and_then(Option::as_ref),
            libc::SIGBUS => (&raw const PREV_SIGBUS).as_ref().and_then(Option::as_ref),
            libc::SIGILL => (&raw const PREV_SIGILL).as_ref().and_then(Option::as_ref),
            _ => None,
        }
    };
    if sig == libc::SIGSEGV || sig == libc::SIGBUS {
        if let Some(prev) = prev {
            let fp = prev.sa_sigaction;
            // SIG_DFL / SIG_IGN encode as sentinel usizes rather than
            // real function pointers; skip the call in those cases and
            // fall through to the SIG_DFL + re-raise path below.
            if fp != libc::SIG_DFL && fp != libc::SIG_IGN {
                unsafe {
                    if (prev.sa_flags & libc::SA_SIGINFO) != 0 {
                        let handler: extern "C" fn(
                            libc::c_int,
                            *mut libc::siginfo_t,
                            *mut libc::c_void,
                        ) = std::mem::transmute(fp);
                        handler(sig, info, ctx);
                    } else {
                        let handler: extern "C" fn(libc::c_int) = std::mem::transmute(fp);
                        handler(sig);
                    }
                }
                // Prev handler returned (common for Rust's stack-
                // overflow handler: it writes a message and returns,
                // letting SIG_DFL take over on the next delivery).
                return;
            }
        }
    }
    // 3. Restore SIG_DFL for this signal and re-raise so the kernel's
    // default action (dump + terminate) takes effect. This also covers
    // the SIGSEGV / SIGBUS case when there was no prev handler or it
    // was SIG_DFL/SIG_IGN.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut dfl.sa_mask);
        libc::sigaction(sig, &dfl, std::ptr::null_mut());
        libc::raise(sig);
    }
}
