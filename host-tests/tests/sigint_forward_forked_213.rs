// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-213 #213.4: the fork route of #213.3's SIGINT forward, on the host
//! (the `sigwinch_forward_forked_151.rs` shape). `forkd::external_client()`
//! is `Some` here, so `SpawnLauncher::spawn`'s external is a `Child` with
//! `forked` set and `Child::kill` sends `ClientMsg::Kill(sig)` on the
//! per-command socket. A fake server (a thread on a socketpair) answers each
//! `Run` with `Started`, and the test process sets SIGINT to `SIG_IGN` first,
//! as `sh` does, and raises SIGINT in itself to stand in for psshd.
//!
//! Cases, in one test (this binary holds exactly one: the external channel
//! is a process-wide `OnceLock` with no reset hook, and SIGINT is
//! process-wide too): (iv) a SIGINT with no command running leaves the
//! process alive and no `Kill` frame reaches the next command; (ii) a SIGINT
//! raised while a command runs becomes a `Kill(SIGINT)` frame BEFORE
//! `Exited`; (iii) the record's (e) shape `(sleep 1; kill -INT $$) & true`:
//! the background command's wait ends first, then the foreground command
//! still gets its `Kill(SIGINT)`; (i) afterwards SIGINT, SIGTSTP and SIGCHLD
//! have no handler. The `spawn_host` reset is not on this route (the real
//! server forks the child); (ii) here covers only the forward line.
//!
//! Discriminating power, checked when the row was built (each mutation run,
//! then reverted; `docs/records/sh-sigint-213.md` "213.4 results"):
//! - the `child.kill(..)` forward of SIGINT in `wait_forwarding_signals`
//!   removed: the test fails (no `Kill(SIGINT)` frame reaches the server);
//! - brush patch reverted (`contrib/brush-core-fbd1eb3/src/sys/unix/signal.rs`
//!   cfg narrowed to freebsd only): the final (i) check fails;
//! - `spawn_host` reset removed: this test still passes (the fork route does
//!   not use `spawn_host`; `sigint_forward_213.rs` covers that mutation);
//! - per-wait kqueue put back to one per process: the test fails ((iii):
//!   the foreground command gets no `Kill(SIGINT)` once the background wait
//!   ended).

use std::ffi::c_int;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, Instant};

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::forkd;
use psshd_host_tests::forkd::proto;
use psshd_host_tests::spawner::SpawnLauncher;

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

fn disposition(sig: c_int) -> libc::sighandler_t {
    // SAFETY: sigaction(2) with a null new action only reads.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut old), 0);
        old.sa_sigaction
    }
}

fn raise_sigint() {
    // SAFETY: plain kill(2) of this process; SIGINT is SIG_IGN, so only
    // sh's kqueue watch records it.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
}

/// What the fake server saw on one per-command socket after `Started`.
#[derive(Debug, PartialEq)]
enum Seen {
    Kill(c_int),
    Timeout,
    /// The handler read nothing (it answered at once).
    NotRead,
    Other(String),
}

/// What a handler does with one command.
#[derive(Clone, Copy, Debug)]
enum Mode {
    /// Wait 500 ms for a frame (none is expected), then `Exited`.
    ExpectNothing,
    /// Raise SIGINT in this process, then wait up to 10 s for one frame.
    RaiseThenExpect,
    /// Wait up to 10 s for one frame (another command raises SIGINT).
    ExpectFrame,
    /// `Exited` after 300 ms: a background `sleep` that ends first.
    QuickExit,
}

fn set_rcvtimeo(sock: c_int, d: Duration) {
    let tv = libc::timeval { tv_sec: d.as_secs() as _, tv_usec: d.subsec_micros() as _ };
    // SAFETY: a valid timeval for SO_RCVTIMEO on a live socket.
    let rc = unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const _,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_RCVTIMEO: {}", std::io::Error::last_os_error());
}

/// One command: `Started`, the mode's behaviour, then `Exited` (sent only
/// after the read, so a forward that arrives late is a failure).
fn handle(mode: Mode, cmd_sock: OwnedFd) -> Seen {
    let sock = cmd_sock.as_raw_fd();
    let started = proto::encode_server_msg(&proto::ServerMsg::Started(4343));
    proto::send_frame(sock, &started, &[]).expect("send Started");
    let seen = match mode {
        Mode::QuickExit => {
            std::thread::sleep(Duration::from_millis(300));
            Seen::NotRead
        }
        Mode::ExpectNothing | Mode::RaiseThenExpect | Mode::ExpectFrame => {
            if matches!(mode, Mode::RaiseThenExpect) {
                raise_sigint();
            }
            let wait = if matches!(mode, Mode::ExpectNothing) {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(10)
            };
            set_rcvtimeo(sock, wait);
            let mut got = Vec::new();
            match proto::recv_frame(sock, &mut got) {
                Ok(body) => match proto::decode_client_msg(&body) {
                    Ok(proto::ClientMsg::Kill(sig)) => Seen::Kill(sig),
                    Err(e) => Seen::Other(format!("undecodable frame: {e:?}")),
                },
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    Seen::Timeout
                }
                Err(e) => Seen::Other(format!("recv_frame: {e}")),
            }
        }
    };
    let exited = proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
    let _ = proto::send_frame(sock, &exited, &[]);
    seen
}

/// Fake fork server: takes `runs` `Run`s from the control socket and hands
/// each to its own handler thread. A `sleep` argv is a background
/// `QuickExit`; any other argv takes the next mode from `modes` (in order).
/// Returns what each handler saw, labelled by argv[0].
fn fake_server(
    control: c_int,
    runs: usize,
    modes: Vec<Mode>,
) -> std::thread::JoinHandle<Vec<(String, Seen)>> {
    std::thread::spawn(move || {
        let mut modes = modes.into_iter();
        let mut handlers = Vec::new();
        for _ in 0..runs {
            let mut fds = Vec::new();
            let body = proto::recv_frame(control, &mut fds).expect("recv Run");
            let run = proto::decode_run(&body).expect("decode Run");
            assert_eq!(fds.len(), proto::RUN_FD_COUNT, "expected the stdio triple + cmd sock");
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            // Owned so every exit path closes the command socket.
            let cmd_sock = unsafe { OwnedFd::from_raw_fd(fds[proto::FD_CMD_SOCK]) };
            let name = String::from_utf8_lossy(run.argv.first().map_or(&[][..], |a| &a[..]))
                .into_owned();
            // The background sleep may arrive before or after the foreground
            // command, so route it by name and keep `modes` for the others.
            let mode = if name.ends_with("sleep") {
                Mode::QuickExit
            } else {
                modes.next().expect("a mode for every non-sleep run")
            };
            handlers.push((name, std::thread::spawn(move || handle(mode, cmd_sock))));
        }
        let seen: Vec<_> = handlers
            .into_iter()
            .map(|(n, h)| (n, h.join().expect("handler thread")))
            .collect();
        // Only now: the client watches the control fd for EOF while it waits
        // for a command's first reply (`wait_first_reply`), so closing it
        // while a handler is still to answer reads as "server gone".
        unsafe { libc::close(control) };
        seen
    })
}

fn run_script(rt: &tokio::runtime::Runtime, script: &str) -> (u8, Duration) {
    let started = Instant::now();
    let (status, result) = rt.block_on(async {
        let mut shell = build_shell().await;
        let result = shell.run_dash_c_command(script.to_string()).await;
        (shell.last_exit_status(), result)
    });
    let _ = result.expect("script runs");
    (status, started.elapsed())
}

#[test]
fn sigint_becomes_a_kill_frame_and_the_process_survives() {
    // SAFETY: signal(2) with SIG_IGN installs no handler (what `sh` does).
    assert_ne!(unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) }, libc::SIG_ERR);

    let (client_end, server_end) = {
        let mut fds = [0 as c_int; 2];
        let rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", std::io::Error::last_os_error());
        (fds[0], fds[1])
    };
    forkd::set_external_channel(client_end);
    assert!(forkd::external_client().is_some(), "set_external_channel did not take");

    // Four runs: (iv) /bin/true with nothing raised; (ii) /bin/true with the
    // server raising SIGINT; (iii) the foreground /bin/true (the background
    // sleep is the fourth run, routed by name).
    let server = fake_server(
        server_end,
        4,
        vec![Mode::ExpectNothing, Mode::RaiseThenExpect, Mode::ExpectFrame],
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime");

    // (iv) SIGINT with no command running: alive, and not forwarded later.
    raise_sigint();
    std::thread::sleep(Duration::from_millis(100));
    let (st, took) = run_script(&rt, "/bin/true");
    assert_eq!(st, 0, "(iv) the fake server's Exited status");
    assert!(took < Duration::from_secs(8), "(iv) took {took:?}; the wait must not stall");

    // (ii) SIGINT while a command runs.
    let (st, took) = run_script(&rt, "/bin/true");
    assert_eq!(st, 0, "(ii) the fake server's Exited status");
    assert!(took < Duration::from_secs(8), "(ii) took {took:?}; the wait must not stall");

    // (iii) a background wait ends first, then its `kill -INT $$` lands.
    let (st, took) = run_script(&rt, "(/bin/sleep 1; kill -INT $$) & /bin/true");
    assert_eq!(st, 0, "(iii) the fake server's Exited status");
    assert!(took < Duration::from_secs(8), "(iii) took {took:?}; the wait must not stall");

    let seen = server.join().expect("server thread panicked");
    let of = |name: &str| -> Vec<&Seen> {
        seen.iter().filter(|(n, _)| n.ends_with(name)).map(|(_, s)| s).collect()
    };
    assert_eq!(
        of("true"),
        vec![&Seen::Timeout, &Seen::Kill(libc::SIGINT), &Seen::Kill(libc::SIGINT)],
        "true: (iv) no frame, (ii) Kill(SIGINT), (iii) Kill(SIGINT); all runs: {seen:?}"
    );
    assert_eq!(of("sleep"), vec![&Seen::NotRead], "the background sleep: {seen:?}");

    // (i) No handler for any of the three, SIGINT still SIG_IGN.
    assert_eq!(disposition(libc::SIGINT), libc::SIG_IGN, "SIGINT must stay SIG_IGN");
    for (sig, name) in [(libc::SIGINT, "SIGINT"), (libc::SIGTSTP, "SIGTSTP"), (libc::SIGCHLD, "SIGCHLD")] {
        let d = disposition(sig);
        assert!(
            d == libc::SIG_DFL || d == libc::SIG_IGN,
            "{name} has a handler installed (sa_sigaction={d:#x})"
        );
    }
}
