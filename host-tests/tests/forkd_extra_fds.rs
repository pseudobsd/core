// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! ITEM-105 #105.3: host test for `Client::spawn`'s new
//! `extra_parent_fds` parameter. A socketpair stands in for the fork
//! server (the same pattern as `src/platform/forkd/client.rs`'s own
//! `fake_server`, seen here through this crate's path-included copy of
//! `client.rs`), widened to also receive the extra fds that now ride
//! after the per-command socket in the one SCM_RIGHTS send.
//!
//! Checks the row's DoD:
//! - the stand-in server receives exactly `4 + 2 = 6` fds in order (the
//!   stdio triple, the per-command socket, then the two extras);
//! - the decoded `Run.extra_fds` matches what the caller sent;
//! - the two SCM_RIGHTS copies the server received really are the
//!   caller's own two pipes, in the same order `extra_parent_fds` named
//!   them (proven by a marker byte written through each received copy
//!   and read back through the caller's matching read end);
//! - the caller's own copies of the two extra fds stay open and valid
//!   right after `spawn` returns (SCM_RIGHTS does not close the
//!   sender's fds; `Client::spawn` never touches them either); and
//! - the whole round trip (spawn, wait, close everything once) leaves
//!   this process's open-fd count exactly where it started: no leak, no
//!   double close.

use std::ffi::c_int;

use psshd_host_tests::fds::open_fd_count;
use psshd_host_tests::forkd::client::Client;
use psshd_host_tests::forkd::proto;
use psshd_host_tests::process::ExitStatus;

/// A minimal `Run` carrying the given extra-fd child numbers.
fn test_run_with_extras(extra_fds: Vec<c_int>) -> proto::Run {
    proto::Run {
        path: b"/data/pseudobsd/bin/sh".to_vec(),
        argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"true".to_vec()],
        env: vec![],
        cwd: None,
        extra_fds,
    }
}

fn pipe_pair() -> (c_int, c_int) {
    let mut p = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
    (p[0], p[1])
}

/// `true` if `fd` is still a live descriptor (`fcntl(fd, F_GETFD)`
/// succeeds), same check `src/platform/process.rs`'s own tests use.
fn fd_open(fd: c_int) -> bool {
    // SAFETY: F_GETFD only queries the descriptor's flags.
    unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
}

/// The stand-in server for one command: receives the `Run` request,
/// asserts the fd count and decodes the `Run`, writes a distinct marker
/// byte through each of the two received extra fds (proving they are the
/// caller's own pipes, in order), then runs the ordinary
/// Started/Exited handshake on the per-command socket. Returns the
/// decoded `Run` for the test to check.
fn fake_server_with_extras(control: c_int) -> std::thread::JoinHandle<proto::Run> {
    std::thread::spawn(move || {
        let mut fds = Vec::new();
        let body = proto::recv_frame(control, &mut fds).expect("recv Run");
        let run = proto::decode_run(&body).expect("decode Run");

        assert_eq!(fds.len(), proto::RUN_FD_COUNT + 2, "expected 4 + 2 fds");

        let cmd_sock = fds[proto::FD_CMD_SOCK];
        for fd in fds.iter().take(3) {
            unsafe { libc::close(*fd) };
        }

        // The two extras ride after the cmd sock, in `run.extra_fds`'s own
        // order (proto.rs module doc, "The fork-server wire format").
        let extra0 = fds[4];
        let extra1 = fds[5];
        assert_eq!(unsafe { libc::write(extra0, b"A".as_ptr() as *const _, 1) }, 1);
        assert_eq!(unsafe { libc::write(extra1, b"B".as_ptr() as *const _, 1) }, 1);
        unsafe {
            libc::close(extra0);
            libc::close(extra1);
        }

        let started = proto::encode_server_msg(&proto::ServerMsg::Started(4242));
        proto::send_frame(cmd_sock, &started, &[]).expect("send Started");
        let exited =
            proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
        proto::send_frame(cmd_sock, &exited, &[]).expect("send Exited");
        unsafe {
            libc::close(cmd_sock);
            // The server's own end of the control socketpair: nothing
            // else closes it, and leaving it open would show up as a
            // one-fd leak in the test's own before/after count.
            libc::close(control);
        }

        run
    })
}

#[test]
fn spawn_sends_extra_fds_after_cmd_sock_in_order() {
    let baseline = open_fd_count();

    let (ctl_client, ctl_server) = proto::socketpair_stream().unwrap();
    let client = Client::new(ctl_client);
    let server = fake_server_with_extras(ctl_server);

    let (r0, w0) = pipe_pair();
    let (r1, w1) = pipe_pair();
    let (r2, w2) = pipe_pair();
    let (er0, ew0) = pipe_pair();
    let (er1, ew1) = pipe_pair();

    let extra_parent_fds = [ew0, ew1];
    let run = test_run_with_extras(vec![13, 14]);

    let mut child = client
        .spawn(&run, [r0, w1, w2], &extra_parent_fds)
        .expect("spawn with two extras");

    // `sendmsg` never closes the sender's own fds, and `Client::spawn`
    // does not touch `extra_parent_fds` beyond that one send: both of the
    // caller's copies must still be open and valid right after the call.
    assert!(fd_open(ew0), "ew0 was closed by spawn");
    assert!(fd_open(ew1), "ew1 was closed by spawn");

    assert_eq!(child.pid(), 4242);
    assert_eq!(child.wait().expect("wait"), ExitStatus::Exited(0));

    let received_run = server.join().expect("server thread panicked");
    assert_eq!(
        received_run.extra_fds,
        vec![13, 14],
        "decoded Run.extra_fds must match what the caller sent"
    );

    // Prove the SCM_RIGHTS copies the server received really are the
    // caller's own two pipes, in the same order `extra_parent_fds` named
    // them: read back the marker the server wrote through each one.
    let mut buf = [0u8; 1];
    assert_eq!(unsafe { libc::read(er0, buf.as_mut_ptr() as *mut _, 1) }, 1);
    assert_eq!(&buf, b"A", "first extra fd did not carry ew0's data");
    assert_eq!(unsafe { libc::read(er1, buf.as_mut_ptr() as *mut _, 1) }, 1);
    assert_eq!(&buf, b"B", "second extra fd did not carry ew1's data");

    // Close every fd exactly once, the same discipline the stdio triple
    // already uses in `client.rs`'s own tests: one close per fd, never a
    // second.
    unsafe {
        libc::close(r0);
        libc::close(w0);
        libc::close(r1);
        libc::close(w1);
        libc::close(r2);
        libc::close(w2);
        libc::close(er0);
        libc::close(ew0);
        libc::close(er1);
        libc::close(ew1);
    }

    // Drop the client (closes its control fd) and the child (closes its
    // per-command socket end) before the final count, so the whole round
    // trip is accounted for.
    drop(child);
    drop(client);

    assert_eq!(
        open_fd_count(),
        baseline,
        "fd leak (or an extra close) across the spawn + extras round trip"
    );
}
