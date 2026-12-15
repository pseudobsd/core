// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-134, end to end on the host: a real `brush_core::Shell` built
//! with psshd's own `SpawnLauncher` (same shape `exec_ambient_fds.rs`
//! already uses), exercising `spawner::start()`'s new "always forward
//! sh's own ambient control descriptor" path (Decision 2(a),
//! 2026-12-04) through the real host spawn path in `process.rs`
//! (`validate_extra_fds`, the `F_DUPFD_CLOEXEC`/`dup2` install) -- not a
//! hand-built `LaunchRequest`.
//!
//! What simulates "this `sh` process has a live control descriptor from
//! psshd" here: a real `AF_UNIX` socketpair end forced (`dup2`) onto
//! the exact OS fd number 10, matching production (`CONTROL_FD = 10`,
//! `src/main.rs`, and the real control descriptor's own type, a
//! `UnixStream` pair) -- the only reason `launcher::SAFE_EXTRA_FDS`
//! accepts that number at all, and the only type `ambient_control_fd`'s
//! own `fstat`/`S_IFSOCK` check now accepts. `PSSHD_PTY_FD=10` is then
//! set in this test process's own env, exactly as `src/exec.rs`'s
//! `terminal_env` would set it for a real `sh` child.
//!
//! The forced descriptor is also marked `FD_CLOEXEC` (ask-claude.sh
//! --diff review, 2026-12-06): without it, this test's own raw,
//! non-Rust-std fd would survive into the grandchild via ordinary
//! fork+exec inheritance regardless of whether `spawner::start` ever
//! forwards it, since `psshd::platform::process::spawn_host` does not
//! close arbitrary non-explicit descriptors itself -- it relies on
//! CLOEXEC (set automatically by `std::fs`/`std::net` opens, but never
//! by a raw `libc::pipe`/`libc::socketpair` call) to keep anything NOT
//! named in `Command::extra_fds` from leaking through. A first version
//! of this test used a plain, non-CLOEXEC pipe and so passed whether or
//! not `spawner::start`'s new forwarding code ran at all -- caught only
//! by directly disabling that code and finding the (supposedly
//! unaffected) test still ran to completion instead of failing. With
//! `FD_CLOEXEC` set, the same disable makes `ambient_control_fd_reaches_
//! a_plain_external_command` fail outright (a short read timeout below
//! turns "the fd never arrived" into a clean failure instead of a hang).

use std::io::Read as _;
use std::os::fd::FromRawFd as _;
use std::sync::Mutex;

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

/// Serializes this file's tests against each other (both mutate the
/// process-wide `PSSHD_PTY_FD` env var and the real OS fd 10) and, via
/// the same `#[allow(clippy::await_holding_lock)]` shape
/// `exec_ambient_fds.rs` uses, keeps a bare `cargo test` (parallel
/// threads by default) from interleaving them.
///
/// Each test below is a plain `#[test]` (not `#[tokio::test]`) that
/// builds its OWN `tokio` runtime INSIDE this lock, rather than letting
/// the `#[tokio::test]` macro build one before the lock is even taken:
/// a per-test tokio runtime's own setup can itself allocate a fresh low
/// fd (its I/O driver's kqueue/epoll instance), and with several test
/// threads starting at once (`--test-threads` > 1, cargo's default),
/// that allocation could land on fd 10 at the exact moment a DIFFERENT
/// thread's `force_fd_to(10)` is dup2-ing something else onto it --
/// Rust's std debug-mode IO-safety check then aborts the whole process
/// ("IO Safety violation: owned file descriptor already closed") when
/// the loser's own `OwnedFd` later finds its fd silently gone.
/// Building the runtime only after the lock is held closes that race:
/// every thread doing ANYTHING that might claim a low fd here is fully
/// serialized, not just the fd-10 manipulation itself.
static SERIAL: Mutex<()> = Mutex::new(());

/// A `current_thread` runtime, built fresh per test -- see `SERIAL`'s
/// own doc comment for why this must happen only after that lock is
/// held, never via `#[tokio::test]`'s implicit pre-lock runtime.
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime")
}

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

type TestExtensions = ShellExtensionsImpl<DefaultErrorFormatter, SpawnLauncher>;

async fn build_shell() -> brush_core::Shell<TestExtensions> {
    brush_core::Shell::builder_with_extensions::<TestExtensions>()
        .login(false)
        .interactive(false)
        .command_string_mode(true)
        .read_commands_from_stdin(false)
        .profile(brush_core::ProfileLoadBehavior::Skip)
        .rc(brush_core::RcLoadBehavior::Skip)
        .disable_option("monitor")
        .shell_name("sh".to_string())
        .default_builtins(brush_builtins::BuiltinSet::BashMode)
        .builtin("exec", Registration::of::<ExecCommand>().special())
        .build()
        .await
        .expect("build a minimal test shell")
}

fn read_file(path: &std::path::Path) -> String {
    let mut f = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {path:?}: {e}"));
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    s
}

/// A fresh `AF_UNIX` socketpair whose first end sits at exactly OS fd
/// `fd` (whatever was there before, if anything, is closed first;
/// matches the real control descriptor's own type, a `UnixStream`
/// pair, so `ambient_control_fd`'s `fstat`/`S_IFSOCK` check accepts
/// it). Marked `FD_CLOEXEC` on both ends after the move -- see this
/// file's module doc for why that matters to this test's discriminating
/// power. Returns `(read_end, write_end)`; the caller must keep
/// `write_end` alive for as long as this process's "ambient control
/// descriptor" should stay open, same as a real `sh` process keeps its
/// own control fd open for its whole session.
fn force_fd_to(fd: libc::c_int) -> (std::os::unix::net::UnixStream, std::fs::File) {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds has room for the two descriptors socketpair() writes.
    assert_eq!(
        unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
        0
    );
    let (r, w) = (fds[0], fds[1]);
    // SAFETY: dup2 duplicates w onto fd, closing whatever fd held
    // before; w is still our own fd afterward (only fd's old occupant,
    // if any, is affected) and is closed below since fd is a distinct
    // descriptor from here on. dup2's own target always starts without
    // FD_CLOEXEC (cleared "per dup2(2)", `process.rs`'s own comment),
    // so it is set explicitly right after.
    assert_eq!(unsafe { libc::dup2(w, fd) }, fd);
    if w != fd {
        unsafe { libc::close(w) };
    }
    for keep_closed in [r, fd] {
        // SAFETY: both fds are open (r from socketpair, fd from dup2
        // above); F_SETFD only changes the close-on-exec flag.
        assert_eq!(unsafe { libc::fcntl(keep_closed, libc::F_SETFD, libc::FD_CLOEXEC) }, 0);
    }
    // SAFETY: r came from socketpair() above; fd was just populated by dup2.
    let read_end = unsafe { std::os::unix::net::UnixStream::from_raw_fd(r) };
    read_end
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("set a read timeout so a broken forward fails fast instead of hanging");
    // SAFETY: fd was just populated by dup2 above.
    unsafe { (read_end, std::fs::File::from_raw_fd(fd)) }
}

/// The core ITEM-134 case: `sh` runs a plain external command with NO
/// redirect of its own naming fd 10 at all -- before this item's fix,
/// `req.open_files` never names 10 either, so the old code dropped it
/// silently and a grandchild trying to use it would see `EBADF`. After
/// the fix, `spawner::start()` forwards it anyway.
#[test]
fn ambient_control_fd_reaches_a_plain_external_command() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    let (mut read_end, _write_end) = force_fd_to(10);
    std::env::set_var("PSSHD_PTY_FD", "10");
    let (status, result) = rt().block_on(async {
        let mut shell = build_shell().await;
        let script = "/bin/sh -c 'echo hi >&10'";
        let result = shell.run_dash_c_command(script.to_string()).await;
        (shell.last_exit_status(), result)
    });
    std::env::remove_var("PSSHD_PTY_FD");
    let _ = result.expect("script runs");
    assert_eq!(status, 0, "the grandchild must see a live fd 10, not a spawn/EBADF failure");
    let mut buf = [0u8; 3];
    read_end
        .read_exact(&mut buf)
        .expect("the grandchild's own `echo hi >&10` must have reached this process's pipe");
    assert_eq!(&buf, b"hi\n");
}

/// Regression guard for `launcher::ambient_control_forward`'s own
/// precedence rule: a command whose OWN script line explicitly
/// redirects fd 10 elsewhere must get THAT file, not the ambient
/// control descriptor silently overriding it (which would also hit
/// `validate_extra_fds`' "duplicated child_fd" refusal if the ambient
/// forward were pushed on top of an existing explicit entry for the
/// same number).
#[test]
fn an_explicit_redirect_at_fd_10_wins_over_the_ambient_forward() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    let (_read_end, _write_end) = force_fd_to(10);
    std::env::set_var("PSSHD_PTY_FD", "10");
    let dir = std::env::temp_dir().join(format!("psshd-134-explicit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    let script = format!("/bin/sh -c 'echo hi >&10' 10>{p}", p = out.display());
    let (status, result) = rt().block_on(async {
        let mut shell = build_shell().await;
        let result = shell.run_dash_c_command(script).await;
        (shell.last_exit_status(), result)
    });
    std::env::remove_var("PSSHD_PTY_FD");
    let _ = result.expect("script runs");
    assert_eq!(status, 0);
    assert_eq!(
        read_file(&out),
        "hi\n",
        "the command's own explicit `10>file` redirect must win over the ambient control fd"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// With no `PSSHD_PTY_FD` set at all (every other host test's own
/// ordinary case), behavior is byte for byte unchanged: a plain external
/// command naming no fd 10 of its own simply does not get one. Checked
/// via `/dev/fd/10`'s existence, not a redirect's own success/failure --
/// this host's ancient system `/bin/sh` (bash 3.2) silently falls back
/// to fd 1 on `>&10` with no error and exit 0 when 10 is not open
/// (**Checked**, live on this Mac: `bash --version` reports 3.2.57,
/// `/bin/bash -c 'echo hi >&10'` prints `hi` and exits 0, while a
/// NEWER `bash` resolved via `$PATH` correctly fails with "Bad file
/// descriptor"/exit 1), so a redirect-based assertion here would not
/// actually distinguish "fd forwarded" from "fd absent."
#[test]
fn no_control_fd_set_changes_nothing() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    std::env::remove_var("PSSHD_PTY_FD");
    // Best-effort: fd 10 must be closed in THIS process regardless of
    // what ran before (another test here closes its own on scope exit
    // under `SERIAL`, but this removes any doubt independent of order).
    // A harmless no-op if it was already closed.
    unsafe { libc::close(10) };
    let status = rt().block_on(async {
        let mut shell = build_shell().await;
        let script = "/bin/sh -c 'test ! -e /dev/fd/10'";
        let _ = shell.run_dash_c_command(script.to_string()).await;
        shell.last_exit_status()
    });
    assert_eq!(
        status,
        0,
        "with no ambient control fd and no explicit redirect, fd 10 must stay closed in the child"
    );
}
