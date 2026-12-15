// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #74.2a: a host-side loop test that drives the production brush-side
//! fork-server interaction (`Client::spawn` + `tokio::task::spawn_blocking(move
//! || child.wait())`, contrib/sh/src/spawner.rs:60) against a fake fork
//! server for three iterations, trying to reproduce either the 74.1 iter-1
//! brush crash (rc=139, no `IT=1 end`) or the 65.5 step-2 hang (brush in
//! state S for 7 min) off-console.
//!
//! What this covers (and what it does NOT): the brush uses a current-thread
//! tokio runtime built AFTER the fork (contrib/sh/src/forkd.rs's child
//! setup), then `tokio::task::spawn_blocking(move || child.wait())` on each
//! external. The PS5-only pieces (`fork_applet`'s rfork + budget_set + rdup,
//! the kernel reap path that runs `klog_rlimits_from` / `klog_fmem_from`
//! BEFORE `send_exited`, SIGCHLD disposition inherited from the loader)
//! cannot run on the host and are NOT exercised here; a fake server stands
//! in for them with a scripted `Started` + `Exited` frame sequence over a
//! real Unix socketpair. So a repro here tells us the bug is reachable in
//! the portable brush-side path (`Client::spawn` -> `ForkedChild::wait` ->
//! `recv_exited` -> `recv_frame`, src/platform/forkd/client.rs:130-141,176),
//! not in the PS5-only server plumbing; a non-repro tells us the fault
//! lives in that server plumbing (or somewhere else in the live sh.elf's
//! brush setup) and the next live run (#74.1b) has to localise it there.
//!
//! The test deliberately covers two frame-response shapes per iteration --
//! Exited(0) for the common clean case, and Crashed via raw=0 for an
//! iteration where the fake server writes no status byte -- so a hang
//! that only triggers on a specific exit shape still shows.
//!
//! Outcome recording: the test prints a per-iteration ITER line to stderr
//! (status, wall ms, which scenario) and writes a summary stderr line that
//! lane evidence can grep for.
//!
//! Pattern lifted from `src/platform/forkd/client.rs`'s own `fake_server`
//! (the internal unit tests already prove the single-iteration shape).

use std::time::{Duration, Instant};

use psshd_host_tests::forkd::client::Client;
use psshd_host_tests::forkd::proto;
use psshd_host_tests::process::ExitStatus;

type Fd = libc::c_int;

/// A minimal test Run matching `client.rs`'s own test_run().
fn test_run() -> proto::Run {
    proto::Run {
        path: b"/data/pseudobsd/bin/sh".to_vec(),
        argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"true".to_vec()],
        env: vec![],
        cwd: None,
        extra_fds: Vec::new(),
    }
}

/// One scripted server reply per iteration.
#[derive(Clone, Copy, Debug)]
enum IterReply {
    /// Started(42+i) then Exited(raw=0x80, byte=Some(0)) -- a clean exit 0.
    Exited0,
    /// Started(42+i) then Exited(raw=0, byte=None) -- the server-side
    /// Crashed shape (contrib/sh/src/forkd.rs:417-419, Syscore coredump+
    /// reap case: `waitpid` returns raw status 0 and no status byte was
    /// written). `proto::decode_status(0, None)` returns
    /// `ExitStatus::Crashed` (src/platform/forkd/proto.rs:136), which is
    /// what the brush's `recv_exited` returns. Pi review 2026-11-23:
    /// `raw=139` (the previous value in this enum) would decode to
    /// `Signaled(11)` instead -- 139 is the SHELL encoding (128+11), not
    /// a waitpid raw status.
    Crashed,
}

/// A thread that acts as the fork server for a scripted sequence of
/// per-iteration replies. Returns the number of Run frames received.
fn scripted_server(control: Fd, script: Vec<IterReply>) -> std::thread::JoinHandle<usize> {
    std::thread::spawn(move || {
        let mut got = 0usize;
        for (i, reply) in script.into_iter().enumerate() {
            let mut fds = Vec::new();
            let body = match proto::recv_frame(control, &mut fds) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("scripted_server: iter {i}: recv Run failed: {e}");
                    break;
                }
            };
            got += 1;
            let _ = proto::decode_run(&body).expect("decode Run");
            assert_eq!(
                fds.len(),
                proto::RUN_FD_COUNT,
                "expected {} fds",
                proto::RUN_FD_COUNT
            );
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let started_body =
                proto::encode_server_msg(&proto::ServerMsg::Started(42 + i as libc::pid_t));
            proto::send_frame(cmd_sock, &started_body, &[]).expect("send Started");
            match reply {
                IterReply::Exited0 => {
                    let b = proto::encode_server_msg(&proto::ServerMsg::Exited {
                        raw: 0x80,
                        byte: Some(0),
                    });
                    proto::send_frame(cmd_sock, &b, &[]).expect("send Exited(0)");
                }
                IterReply::Crashed => {
                    let b = proto::encode_server_msg(&proto::ServerMsg::Exited {
                        raw: 0,
                        byte: None,
                    });
                    proto::send_frame(cmd_sock, &b, &[]).expect("send Exited(Crashed)");
                }
            }
            unsafe { libc::close(cmd_sock) };
        }
        got
    })
}

/// Allocate three pipes for the forked child's stdin/stdout/stderr.
fn pipe_triple() -> [[Fd; 2]; 3] {
    let mut out = [[0i32; 2]; 3];
    for pair in out.iter_mut() {
        assert_eq!(unsafe { libc::pipe(pair.as_mut_ptr()) }, 0);
    }
    out
}

fn close_pipes(pipes: [[Fd; 2]; 3]) {
    for pair in pipes {
        for fd in pair {
            unsafe { libc::close(fd) };
        }
    }
}

/// Drive `n` spawn -> spawn_blocking(wait) iterations against a scripted
/// server in a current-thread tokio runtime (the brush's own shape).
/// Returns per-iteration outcomes so the test can assert on them.
fn drive_loop(script: Vec<IterReply>) -> Vec<(IterReply, ExitStatus, Duration)> {
    let (ctl_client, ctl_server) = proto::socketpair_stream().expect("socketpair");
    let client = Client::new(ctl_client);
    let server = scripted_server(ctl_server, script.clone());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current-thread runtime");

    let outcomes: Vec<(IterReply, ExitStatus, Duration)> = rt.block_on(async {
        let mut out = Vec::new();
        for (i, reply) in script.iter().enumerate() {
            let pipes = pipe_triple();
            let [r0, _w0] = pipes[0];
            let [_r1, w1] = pipes[1];
            let [_r2, w2] = pipes[2];
            // Give the child read end of stdin and write ends of stdout/stderr;
            // close the other ends after the handoff.
            let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).expect("spawn");
            let t0 = Instant::now();
            // The production brush-side pattern (contrib/sh/src/spawner.rs:60):
            // spawn_blocking(move || child.wait()). Wrap in tokio::time::timeout
            // so a hang shows up as a test FAIL instead of a wedged test slot.
            let status = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::task::spawn_blocking(move || child.wait()),
            )
            .await
            .expect("iter did not produce an exit within 5s")
            .expect("spawn_blocking join")
            .expect("child.wait io");
            let elapsed = t0.elapsed();
            eprintln!(
                "ITER {i}: scenario={reply:?} status={status:?} wall_ms={}",
                elapsed.as_millis()
            );
            out.push((*reply, status, elapsed));
            close_pipes(pipes);
        }
        out
    });

    let got = server.join().expect("server thread join");
    assert_eq!(got, script.len(), "server received every Run");
    outcomes
}

/// Three clean iterations: the brush-side loop completes, each returns
/// Exited(0), no hang. If this one FAILS (hang or panic or any non-clean
/// status), the 65.5 stall / 74.1 crash is at least partly in the
/// portable brush-side path.
#[test]
fn brush_loop_three_clean_externals_all_complete() {
    let outcomes = drive_loop(vec![
        IterReply::Exited0,
        IterReply::Exited0,
        IterReply::Exited0,
    ]);
    assert_eq!(outcomes.len(), 3);
    for (i, (_scn, st, _wall)) in outcomes.iter().enumerate() {
        assert_eq!(*st, ExitStatus::Exited(0), "iter {i}: expected Exited(0)");
    }
    eprintln!(
        "SUMMARY74.2a clean: iters=3 status=all-Exited(0) HANG=none CRASH=none REPRODUCED=none"
    );
}

/// Three mixed iterations: first clean, second a scripted Crashed
/// (server raw=0, byte=None -- the real console Syscore reap-and-dump
/// shape), third clean again. If the brush-side wedge is triggered by
/// the Crashed decode path (so iter 3's recv_exited never returns),
/// this test times out at iter 3 and FAILs with "iter did not produce
/// an exit within 5s" -- the reproducer signature.
#[test]
fn brush_loop_three_mixed_externals_do_not_wedge() {
    let outcomes = drive_loop(vec![
        IterReply::Exited0,
        IterReply::Crashed,
        IterReply::Exited0,
    ]);
    assert_eq!(outcomes.len(), 3);
    assert_eq!(outcomes[0].1, ExitStatus::Exited(0));
    // Hard-assert the Crashed decode landed: pi review 2026-11-23 caught
    // the earlier commit's open-ended match that accepted every variant
    // and asserted nothing. raw=0, byte=None IS the Crashed shape per
    // proto::decode_status (src/platform/forkd/proto.rs:136); if this
    // ever changes, the test should hard-fail so the discrepancy is
    // visible.
    assert_eq!(
        outcomes[1].1,
        ExitStatus::Crashed,
        "iter 1's scripted (raw=0, byte=None) must decode to Crashed",
    );
    assert_eq!(
        outcomes[2].1,
        ExitStatus::Exited(0),
        "iter 3 must still complete after an iter-2 Crashed",
    );
    eprintln!(
        "SUMMARY74.2a mixed: iters=3 iter0=Exited(0) iter1=Crashed iter2=Exited(0) HANG=none"
    );
}

// Explicit note on the 65.5 hang scenario, not a runnable test case.
//
// The 65.5 stall is the brush parked in `recvmsg` waiting for an
// `Exited`/`Started` frame that never arrives (pi #75's top-ranked
// mechanisms, both server-side: klog wedge BEFORE `send_exited`;
// SIGCHLD SIG_IGN auto-reap so `waitpid(WNOHANG)` returns ECHILD and
// the reap block never runs). A scripted fake server that WITHHOLDS
// `Exited` for an iteration would of course make the brush block
// forever -- that is a tautology about any blocking recv on a socket
// whose peer stops sending, not evidence about the production bug. So
// this test file deliberately does NOT include a "withhold Exited"
// scenario. The 65.5 hang cannot be reproduced on the host without the
// live PS5 server plumbing; 74.1b is the row that captures it live.
