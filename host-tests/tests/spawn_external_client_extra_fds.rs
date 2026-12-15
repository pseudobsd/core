// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! ITEM-105 #105.6: `process::spawn_routed`'s forked-child site
//! (`forkd::external_client()` is `Some` -- i.e. this process IS itself
//! a forked `sh` child talking back to its fork server over its
//! external channel, `forkd::set_external_channel` / `src/platform/
//! forkd/mod.rs`) used to refuse a command carrying extra fds
//! (`ITEM-048` #48.5b's review finding). #105.3/#105.4/#105.5 widened
//! the wire protocol and the server's own routing to carry extra fds
//! through by SCM_RIGHTS; #105.6 lifts the refusal at this call site, so
//! this process now sends the `Run` (extras included) to the server
//! instead of refusing it -- the server, not itself a forked child, does
//! the loader-spawn on this process's behalf.
//!
//! `forkd::external_client()` is backed by a process-wide `OnceLock`
//! with no test-reset hook (forkd's own source is out of this row's
//! scope, so no reset hook is added there). This file is its own
//! integration-test binary (a separate OS process per `cargo test`
//! convention for each `tests/*.rs` file), so setting it here once
//! cannot leak into any other test -- unlike a unit test inside
//! `process.rs`'s own `mod tests`, which shares one process with every
//! other unit test in that binary.
//!
//! Only the crate's public API is reachable from here (a `tests/*.rs`
//! file compiles against `psshd_host_tests` as an external crate), so
//! this goes through `process::spawn`, not the private `spawn_routed`.
//! On the host (`#[cfg(not(target_vendor = "sie"))]`), `process::spawn`
//! always passes `server: None` to `spawn_routed` -- but the
//! `external_client()` check happens first, unconditionally, so this
//! still exercises the exact branch in question.

use std::ffi::c_int;

use psshd_host_tests::forkd;
use psshd_host_tests::forkd::proto;
use psshd_host_tests::process::{self as process, Command, ExitStatus, Stdio};

/// The stand-in fork server for one command: receives the `Run` request
/// over the control socket, asserts it carried exactly the stdio triple,
/// the cmd sock and one extra (`RUN_FD_COUNT + 1`), decodes the `Run` and
/// checks its `extra_fds` names child fd 10, writes a marker byte
/// through the received extra fd (proving the SCM_RIGHTS copy really is
/// the caller's own pipe, not a stand-in), then runs the ordinary
/// Started/Exited handshake on the per-command socket. Returns the
/// decoded `Run` for the test to check.
fn fake_server(control: c_int) -> std::thread::JoinHandle<proto::Run> {
    std::thread::spawn(move || {
        let mut fds = Vec::new();
        let body = proto::recv_frame(control, &mut fds).expect("recv Run");
        let run = proto::decode_run(&body).expect("decode Run");

        assert_eq!(fds.len(), proto::RUN_FD_COUNT + 1, "expected 4 + 1 fds");
        assert_eq!(run.extra_fds, vec![10], "Run.extra_fds must carry child fd 10");

        let cmd_sock = fds[proto::FD_CMD_SOCK];
        for fd in fds.iter().take(3) {
            unsafe { libc::close(*fd) };
        }

        // The one extra rides after the cmd sock, in `run.extra_fds`'s
        // own order (proto.rs module doc, "The fork-server wire format").
        let extra = fds[4];
        assert_eq!(unsafe { libc::write(extra, b"X".as_ptr() as *const _, 1) }, 1);
        unsafe { libc::close(extra) };

        let started = proto::encode_server_msg(&proto::ServerMsg::Started(4343));
        proto::send_frame(cmd_sock, &started, &[]).expect("send Started");
        let exited =
            proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
        proto::send_frame(cmd_sock, &exited, &[]).expect("send Exited");
        unsafe {
            libc::close(cmd_sock);
            // The server's own end of the control socketpair: nothing
            // else closes it.
            libc::close(control);
        }

        run
    })
}

#[test]
fn spawn_with_extra_fds_sends_them_to_the_server_when_this_process_is_a_forked_child() {
    let (client_end, server_end) = {
        let mut fds = [0 as c_int; 2];
        let rc = unsafe {
            libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr())
        };
        assert_eq!(rc, 0, "socketpair failed: {}", std::io::Error::last_os_error());
        (fds[0], fds[1])
    };

    forkd::set_external_channel(client_end);
    assert!(
        forkd::external_client().is_some(),
        "set_external_channel did not take (OnceLock already set by an earlier test in \
         this binary? this file must stay the only test here)"
    );

    let server = fake_server(server_end);

    let mut cmd = Command::new("/data/pseudobsd/bin/cat".into());
    cmd.argv.push(std::ffi::CString::new("cat").unwrap());
    let (r, w) = {
        let mut fds = [0 as c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    };
    cmd.extra_fds[0] = Some((10, w));

    // `process::Child` has no `Debug` impl, so `expect` on the `Result`
    // itself is not usable here -- match instead.
    let mut child = match process::spawn(&cmd, Stdio::null()) {
        Ok(c) => c,
        Err(e) => panic!(
            "a forked sh child must now be able to carry extra fds through to the server \
             instead of being refused (ITEM-105 #105.6): {e}"
        ),
    };

    assert_eq!(child.pid(), 4343);
    assert_eq!(child.wait().expect("wait"), ExitStatus::Exited(0));

    let received_run = server.join().expect("server thread panicked");
    assert_eq!(received_run.extra_fds, vec![10]);

    // Prove the SCM_RIGHTS copy the server received really is the
    // caller's own pipe: read back the marker the server wrote through
    // it, over `r`, the caller's matching read end.
    unsafe { libc::close(w) };
    let mut buf = [0u8; 1];
    let n = unsafe { libc::read(r, buf.as_mut_ptr() as *mut _, 1) };
    assert_eq!(n, 1, "extra fd never reached the server");
    assert_eq!(&buf, b"X", "extra fd did not carry the server's marker");
    unsafe { libc::close(r) };
}
