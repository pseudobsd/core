// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-151 #151.2: the fork route of #151.1's SIGWINCH forward, on the
//! host. `forkd::external_client()` is `Some` here (this process plays a
//! forked `sh` child talking back to its fork server), so
//! `SpawnLauncher::spawn`'s external is a `Child` with `forked` set and
//! `Child::kill` sends `ClientMsg::Kill(sig)` on the per-command socket
//! instead of `kill(2)`. A fake server (a thread on a socketpair, the
//! `spawn_external_client_extra_fds.rs` shape) answers the `Run` with
//! `Started`, raises `SIGWINCH` in this process (standing in for psshd
//! signalling `sh`), and requires a `Kill(SIGWINCH)` frame on the command
//! socket BEFORE it sends `Exited`.
//!
//! This file is its own test binary and must hold exactly one test:
//! `forkd::external_client()` is a process-wide `OnceLock` with no reset
//! hook, and a `SIGWINCH` is process-wide too.
//!
//! Discriminating power, checked when the row was built: with the
//! `forward(child, libc::SIGWINCH, ..)` line in `spawner.rs`'s
//! `wait_forwarding_signals` removed, the server times out waiting for the
//! frame and the test fails.

use std::ffi::c_int;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::Duration;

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

/// What the fake server saw on the per-command socket after `Started`.
#[derive(Debug, PartialEq)]
enum Seen {
    Kill(c_int),
    Timeout,
    Other(String),
}

/// Fake fork server for one command: take the `Run`, send `Started`,
/// raise `SIGWINCH` in this process, wait (bounded) for one client frame,
/// then send `Exited` and report what the frame was. `Exited` is sent
/// only after the read, so a forward that arrives late is a failure.
fn fake_server(control: c_int) -> std::thread::JoinHandle<Seen> {
    std::thread::spawn(move || {
        let mut fds = Vec::new();
        let body = proto::recv_frame(control, &mut fds).expect("recv Run");
        proto::decode_run(&body).expect("decode Run");
        assert_eq!(fds.len(), proto::RUN_FD_COUNT, "expected the stdio triple + cmd sock");
        for fd in fds.iter().take(3) {
            unsafe { libc::close(*fd) };
        }
        // Owned so every exit path closes the command socket.
        let cmd_sock = unsafe { OwnedFd::from_raw_fd(fds[proto::FD_CMD_SOCK]) };
        let sock = cmd_sock.as_raw_fd();

        let started = proto::encode_server_msg(&proto::ServerMsg::Started(4343));
        proto::send_frame(sock, &started, &[]).expect("send Started");

        // SAFETY: plain kill(2) of this process; the disposition is
        // tokio's handler, installed by the spawner before `start()`.
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGWINCH) }, 0);

        let tv = libc::timeval { tv_sec: 10, tv_usec: 0 };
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

        let mut got = Vec::new();
        let seen = match proto::recv_frame(sock, &mut got) {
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
        };

        let exited =
            proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
        let _ = proto::send_frame(sock, &exited, &[]);
        unsafe { libc::close(control) };
        seen
    })
}

#[test]
fn sigwinch_becomes_a_kill_frame_before_exited() {
    let (client_end, server_end) = {
        let mut fds = [0 as c_int; 2];
        let rc =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair failed: {}", std::io::Error::last_os_error());
        (fds[0], fds[1])
    };
    forkd::set_external_channel(client_end);
    assert!(forkd::external_client().is_some(), "set_external_channel did not take");

    let server = fake_server(server_end);

    let started = std::time::Instant::now();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime");
    let (status, result) = rt.block_on(async {
        let mut shell = build_shell().await;
        let result = shell.run_dash_c_command("/bin/true".to_string()).await;
        (shell.last_exit_status(), result)
    });
    let took = started.elapsed();

    let seen = server.join().expect("server thread panicked");
    let _ = result.expect("script runs");
    assert_eq!(seen, Seen::Kill(libc::SIGWINCH), "the server must read Kill(SIGWINCH)");
    assert_eq!(status, 0, "the fake server's Exited status");
    assert!(took < Duration::from_secs(8), "took {took:?}; the wait must not stall");
}
