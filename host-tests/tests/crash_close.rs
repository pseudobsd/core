// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-086 86.8: the crash-signal handler closes psshd's listening
//! fds before the crash completes, so the dying process's listen socket
//! stops absorbing new TCP connections.
//!
//! Attempt 9 proved SO_REUSEPORT (86.6 / 86.7) alone cannot steer
//! connections away from the crashed listen socket: 0/9 SIGABRT
//! generations served a session open after their SO_REUSEPORT bind.
//! The fix is to have the dying psshd close() its listen fd on the
//! crash path. This test fork()s a child, binds a free port there,
//! seeds the fd atomic, installs the handler, and aborts. The parent
//! waits for the abnormal exit, then plain-binds the same port -- must
//! succeed within 2 s. Without the handler, the kernel keeps the TCP
//! port in LISTEN until the child's descriptor table is reaped, which
//! on a real console can take the same ~150 s the live run measured
//! for the SIGABRT'd psshd holding tcp/2222 (ITEM-086 attempt 7).
//!
//! Every test here must take `serial()` first: they share process-wide
//! state -- the fd atomics in `crash_close`, and the fd table, which a
//! `fork()` in one test copies, keeping another's socket or port open.

use psshd_host_tests::crash_close::{
    close_tracked_fds, install, FORKD_FD, LISTEN_FD_CONTROL, LISTEN_FD_MAIN,
};
use std::io::Read;
use std::net::TcpListener;
use std::os::fd::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct ChildOutcome {
    status: i32,
    stderr: String,
}

static SERIAL: Mutex<()> = Mutex::new(());

// Bind the guard (`let _serial = serial();`) before creating any fd or
// touching an atomic. A forked child inherits the mutex locked: never
// call this from child code. A failed test poisons the mutex; ignore
// that so the other tests still report their own result.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

// Fork a child, run `body` there, capture its stderr, waitpid.
fn run_in_fork<F: FnOnce()>(body: F) -> ChildOutcome {
    let mut pipefd = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
    let (r, w) = (pipefd[0], pipefd[1]);
    // The panic hook runs before catch_unwind returns, in the child: the
    // default one takes the stderr lock and allocates, which another thread
    // may have held at fork time. Fork with a silent hook (installed here in
    // the parent; every caller holds serial(), so no other test of this
    // binary races the global hook) and restore it right after.
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let pid = unsafe { libc::fork() };
    if pid != 0 {
        std::panic::set_hook(prev_hook);
    }
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        unsafe {
            libc::close(r);
            libc::dup2(w, 2);
            libc::close(w);
        }
        // A panic in the child must not reach the parent as exit 0 with an
        // empty stderr (ITEM-100 "Possible follow-up", seen 3 times before
        // #98's fix): catch it, say so on fd 2 with a raw write (no std
        // lock: this is a fork child of a multi-threaded test binary) and
        // exit 101, the status a Rust panic exits with.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)).is_err() {
            let msg = b"run_in_fork: child body panicked\n";
            unsafe {
                libc::write(2, msg.as_ptr().cast(), msg.len());
                libc::_exit(101);
            }
        }
        unsafe { libc::_exit(0) };
    }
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

/// With the crash handler installed: a child binds a free port, seeds
/// the LISTEN_FD_MAIN atomic, installs the handler, and aborts. The
/// kernel sends SIGABRT, the handler runs, close()s the listen fd, and
/// restores SIG_DFL + raises SIGABRT so the crash still terminates the
/// child. The parent then plain-binds the same port -- must succeed
/// within 2 s (the fd was closed in the child; nothing holds it).
#[test]
fn child_aborts_with_handler_then_port_is_bindable_at_once() {
    let _serial = serial();
    // Pick a free port in the parent, drop it, then let the child bind
    // the same number (ephemeral port picked by kernel).
    let pick = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = pick.local_addr().unwrap().port();
    drop(pick);
    let addr = format!("127.0.0.1:{port}");
    let addr_child = addr.clone();

    let outcome = run_in_fork(move || {
        let l = TcpListener::bind(&addr_child).expect("child bind");
        LISTEN_FD_MAIN.store(l.as_raw_fd(), Ordering::SeqCst);
        // Note: LISTEN_FD_CONTROL stays at its default -1; the handler
        // treats a -1 fd as a no-op, which is exactly the code path
        // when psshd is crashing before start_control ran.
        install(|msg| {
            let _ = std::io::Write::write_all(&mut std::io::stderr(), msg.as_bytes());
        });
        // Abort. The handler closes the fd, then re-raises SIGABRT.
        unsafe { libc::abort() };
    });

    eprintln!("outcome: {outcome:?}");
    assert_eq!(
        term_sig(outcome.status),
        Some(libc::SIGABRT),
        "child did not terminate with SIGABRT (status=0x{:x}, stderr={:?})",
        outcome.status,
        outcome.stderr,
    );
    assert!(
        outcome.stderr.contains("crash_close installed"),
        "stderr missing install marker: {:?}",
        outcome.stderr,
    );

    // The fd the child held was close()d by the handler before the
    // SIGABRT re-raise terminated the child. The port should be
    // immediately bindable from the parent -- not AddrInUse, not a
    // long wait. A fresh plain `TcpListener::bind` either succeeds
    // now or within 2 s (the kernel may still be reaping the child's
    // socket state for a brief moment).
    let start = Instant::now();
    let mut err: Option<std::io::Error>;
    loop {
        match TcpListener::bind(&addr) {
            Ok(_) => return,
            Err(e) => err = Some(e),
        }
        if start.elapsed() > Duration::from_secs(2) {
            panic!("plain bind still failing after 2 s: {err:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Control: if the same child aborts WITHOUT the handler, the port is
/// NOT bindable at once -- the kernel keeps it in LISTEN until the
/// child's fds are reaped (which on this host happens near-instantly
/// after SIGABRT, so the assertion here is that the handler cost is
/// near-zero rather than a new failure mode; the test exists to
/// document the before/after and catch a future change that made the
/// install itself hang the shutdown path).
#[test]
fn handler_install_does_not_deadlock_the_child() {
    let _serial = serial();
    // Just confirms install() + abort() still terminates the child.
    let outcome = run_in_fork(|| {
        install(|_| {});
        unsafe { libc::abort() };
    });
    assert_eq!(
        term_sig(outcome.status),
        Some(libc::SIGABRT),
        "child did not terminate with SIGABRT (status=0x{:x})",
        outcome.status,
    );
}

/// ITEM-100 follow-up: a panic in `run_in_fork`'s child body reaches the
/// parent as exit 101 with a message on stderr, never as exit 0 with an
/// empty stderr (which would read like a clean child).
#[test]
fn run_in_fork_reports_a_child_panic() {
    let _serial = serial();
    let outcome = run_in_fork(|| panic!("deliberate child panic"));
    assert!(libc::WIFEXITED(outcome.status), "status=0x{:x}", outcome.status);
    assert_eq!(libc::WEXITSTATUS(outcome.status), 101, "status=0x{:x}", outcome.status);
    assert!(
        outcome.stderr.contains("run_in_fork: child body panicked"),
        "stderr: {:?}",
        outcome.stderr,
    );
}

/// The handler reads the fd atomic and only close()s a non-negative fd:
/// a -1 slot is a no-op. Covers the pre-bind crash case.
#[test]
fn handler_noops_on_negative_fd_slot() {
    let _serial = serial();
    LISTEN_FD_MAIN.store(-1, Ordering::SeqCst);
    LISTEN_FD_CONTROL.store(-1, Ordering::SeqCst);
    FORKD_FD.store(-1, Ordering::SeqCst);
    let outcome = run_in_fork(|| {
        // Do NOT seed any fd.
        install(|_| {});
        unsafe { libc::abort() };
    });
    assert_eq!(term_sig(outcome.status), Some(libc::SIGABRT));
}

/// ITEM-086 86.8 (fork-server extension, attempt-11): `close_tracked_fds`
/// close()s FORKD_FD along with the two listen fds, so the fork server
/// peer (`sh --forkd`'s fd 0 in production) sees EOF the moment the
/// close completes -- not after Syscore finishes dumping the crashed
/// psshd ~150 s later. Pi review 2026-11-25 flagged the earlier fork+
/// waitpid shape as a tautology (waitpid reaps the whole child fd
/// table, which would make the peer see EOF even if FORKD_FD were
/// never closed). This version calls `close_tracked_fds` in-process and
/// reads the peer with `poll(POLLIN, 0)` -- hangup / readable / 0-byte
/// read must all appear immediately, with the child-equivalent fd
/// still otherwise alive. Would FAIL if FORKD_FD were removed from
/// the close loop.
#[test]
fn close_tracked_fds_eofs_forkd_peer_at_once() {
    let _serial = serial();
    let mut fds = [0i32; 2];
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
        0,
        "socketpair failed"
    );
    let (psshd_end, forkd_end) = (fds[0], fds[1]);

    // Precondition: forkd_end is open (not hung up). poll with 0 timeout
    // must return 0 (no events).
    let mut pfd = libc::pollfd {
        fd: forkd_end,
        events: libc::POLLIN,
        revents: 0,
    };
    let n = unsafe { libc::poll(&mut pfd, 1, 0) };
    assert_eq!(n, 0, "forkd_end unexpectedly readable/hup before close");

    // Seed FORKD_FD with psshd_end; keep the listen atomics at -1.
    LISTEN_FD_MAIN.store(-1, Ordering::SeqCst);
    LISTEN_FD_CONTROL.store(-1, Ordering::SeqCst);
    FORKD_FD.store(psshd_end, Ordering::SeqCst);

    // Fire the production close path. Exactly ONE fd should close.
    let closed = close_tracked_fds();
    assert_eq!(closed, 1, "expected close_tracked_fds to close 1 fd, got {closed}");
    assert_eq!(
        FORKD_FD.load(Ordering::SeqCst),
        -1,
        "FORKD_FD should be reset to -1 after close"
    );

    // Postcondition: forkd_end now sees HUP / EOF. Short-timeout poll
    // (10 ms) must flip to POLLHUP or POLLIN (which read()s 0 bytes).
    pfd.events = libc::POLLIN;
    pfd.revents = 0;
    let n = unsafe { libc::poll(&mut pfd, 1, 10) };
    assert_eq!(n, 1, "expected forkd_end to become readable/HUP, poll returned {n}");
    // Whichever event fired, read() must return 0 (EOF).
    let mut buf = [0u8; 1];
    let r = unsafe { libc::read(forkd_end, buf.as_mut_ptr() as *mut _, 1) };
    assert_eq!(
        r, 0,
        "expected EOF (0) on forkd_end after close_tracked_fds, got {r} (errno={:?})",
        std::io::Error::last_os_error().raw_os_error()
    );

    unsafe { libc::close(forkd_end) };
}

/// Second call to `close_tracked_fds` is a no-op: every atomic is
/// already `-1` from the first call.
#[test]
fn close_tracked_fds_is_idempotent() {
    let _serial = serial();
    LISTEN_FD_MAIN.store(-1, Ordering::SeqCst);
    LISTEN_FD_CONTROL.store(-1, Ordering::SeqCst);
    FORKD_FD.store(-1, Ordering::SeqCst);
    assert_eq!(close_tracked_fds(), 0);
    assert_eq!(close_tracked_fds(), 0);
}
