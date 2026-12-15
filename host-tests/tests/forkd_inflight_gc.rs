// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #106.1: host reproduction of the forkd kill seen in the #26 soak
//! (`forkd: cmd <pid> socket closed before exit: peer closed mid-frame;
//! kill`, 2 of 9047 echo calls).
//!
//! Mechanism under test (docs/records/small-findings.md "In-flight socket flushed by
//! unix-socket GC (#100 ...)" and its "#106" subsection): the real
//! `Client::spawn` (src/platform/forkd/client.rs) sends the per-command
//! socket end `a` by SCM_RIGHTS and closes its own copy before the server
//! has received it. While `a` is in flight its only reference is the
//! message, so a unix-socket GC pass (set off by any thread closing a unix
//! socket) that races the server's `recvmsg` can flush it. The server then
//! reads EOF on a socket whose peer `b` the client still holds, and the
//! real fork server (`contrib/sh/src/forkd.rs` `handle_cmd_sock`) kills
//! the child.
//!
//! Shape: `THREADS` spawner threads call the real `Client::spawn` against
//! one fake server thread. Like `handle_cmd_sock`, the server polls the
//! received per-command socket right after sending `Started`; the client
//! sends nothing on it until `Exited`, and still holds `b` (it is blocked
//! in `wait`), so ANY readable state there is a flushed socket: the server
//! reads it and counts an EOF as "killed". Each spawner hands its finished
//! `ForkedChild` to a dropper thread, which closes `b` -- the concurrent
//! session ends that close unix sockets in psshd -- and the server closes
//! each per-command socket as forkd does after `exit pid=N`.
//!
//! Regression test for the #106.3 fix (`Client::spawn` holds `a` until the
//! first reply): it runs in the normal suite with a small default bound
//! (8 x 500 commands, a few seconds). On a tree where `Client::spawn`
//! closes `a` early it FAILS (that is the reproduction: 106.1 measured
//! 15982 EOFs of 16000 commands at 8 threads on the Mac host). Bounded by
//! env:
//!   FORKD_GC_ITERS   commands per spawner thread (default 500; 106.1's
//!     reproduction used 20000)
//!   FORKD_GC_THREADS spawner threads (default 8)
//!   FORKD_GC_DROPPERS dropper threads (default 2)
//!   FORKD_GC_SERVER_DELAY_US server sleep after each command (default 0;
//!     a throughput control: with 1000 the tip runs about as slowly as a
//!     tree that holds `a`, whose 1 ms poll times out on every command)
//! e.g. `cargo test --manifest-path host-tests/Cargo.toml --target <host>
//! --test forkd_inflight_gc -- --nocapture`.
//! The summary line is `FORKD_GC_SUMMARY ...`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Instant;

use psshd_host_tests::forkd::client::{Client, ForkedChild};
use psshd_host_tests::forkd::proto;
use psshd_host_tests::process::ExitStatus;

type Fd = libc::c_int;

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn test_run() -> proto::Run {
    proto::Run {
        path: b"/data/pseudobsd/bin/sh".to_vec(),
        argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"echo hi".to_vec()],
        env: vec![],
        cwd: None,
        extra_fds: Vec::new(),
    }
}

#[derive(Default)]
struct ServerCounts {
    runs: AtomicU64,
    /// Server read EOF on the per-command socket while the client still
    /// held `b` (the #106 kill condition).
    eof_killed: AtomicU64,
    /// Readable per-command socket that yielded a frame or another error
    /// (unexpected: the client sends nothing before `Exited`).
    other_readable: AtomicU64,
}

/// The fake fork server: one thread, like forkd's single poll loop.
fn fake_server(
    control: Fd,
    counts: Arc<ServerCounts>,
    delay_us: u64,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut pid: libc::pid_t = 1000;
        loop {
            let mut fds = Vec::new();
            match proto::recv_frame(control, &mut fds) {
                Ok(body) => {
                    let _ = proto::decode_run(&body).expect("decode Run");
                }
                Err(_) => break, // EOF: every Client clone is gone.
            }
            counts.runs.fetch_add(1, Ordering::Relaxed);
            assert_eq!(fds.len(), proto::RUN_FD_COUNT, "expected four fds");
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            pid += 1;
            let started = proto::encode_server_msg(&proto::ServerMsg::Started(pid));
            let _ = proto::send_frame(cmd_sock, &started, &[]);

            // handle_cmd_sock's view: is the per-command socket readable
            // right after Started? A short poll covers a GC flush that
            // lands just after our recvmsg returned.
            let mut p = libc::pollfd { fd: cmd_sock, events: libc::POLLIN, revents: 0 };
            let r = unsafe { libc::poll(&mut p, 1, 1) };
            if r > 0 {
                let mut got = Vec::new();
                // recv_frame maps a 0-byte read to UnexpectedEof ("peer
                // closed mid-frame", proto::recv_into) -- forkd's kill case.
                match proto::recv_frame(cmd_sock, &mut got) {
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        counts.eof_killed.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        counts.other_readable.fetch_add(1, Ordering::Relaxed);
                    }
                }
                for f in got {
                    unsafe { libc::close(f) };
                }
            }

            let exited =
                proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
            let _ = proto::send_frame(cmd_sock, &exited, &[]);
            // forkd closes the per-command socket after `exit pid=N`.
            unsafe { libc::close(cmd_sock) };
            if delay_us > 0 {
                std::thread::sleep(std::time::Duration::from_micros(delay_us));
            }
        }
    })
}

#[test]
fn inflight_cmd_sock_is_never_flushed_while_client_holds_it() {
    let iters = env_usize("FORKD_GC_ITERS", 500);
    let threads = env_usize("FORKD_GC_THREADS", 8);
    let droppers = env_usize("FORKD_GC_DROPPERS", 2);
    let delay_us = env_usize("FORKD_GC_SERVER_DELAY_US", 0) as u64;

    let (ctl_client, ctl_server) = proto::socketpair_stream().expect("socketpair");
    let counts = Arc::new(ServerCounts::default());
    let server = fake_server(ctl_server, counts.clone(), delay_us);
    let client = Client::new(ctl_client);

    let spawn_errors = Arc::new(AtomicU64::new(0));
    let wait_errors = Arc::new(AtomicU64::new(0));
    let ok = Arc::new(AtomicU64::new(0));

    // Dropper threads: close finished ForkedChilds (unix socket `b`).
    let (tx, rx) = mpsc::channel::<ForkedChild>();
    let rx = Arc::new(std::sync::Mutex::new(rx));
    let dropper_handles: Vec<_> = (0..droppers.max(1))
        .map(|_| {
            let rx = rx.clone();
            std::thread::spawn(move || loop {
                let next = rx.lock().unwrap().recv();
                match next {
                    Ok(child) => drop(child),
                    Err(_) => break,
                }
            })
        })
        .collect();

    let t0 = Instant::now();
    let spawners: Vec<_> = (0..threads)
        .map(|_| {
            let client = client.clone();
            let tx = tx.clone();
            let (spawn_errors, wait_errors, ok) =
                (spawn_errors.clone(), wait_errors.clone(), ok.clone());
            std::thread::spawn(move || {
                let mut p = [[0i32; 2]; 3];
                for pair in p.iter_mut() {
                    assert_eq!(unsafe { libc::pipe(pair.as_mut_ptr()) }, 0);
                }
                for _ in 0..iters {
                    match client.spawn(&test_run(), [p[0][0], p[1][1], p[2][1]], &[]) {
                        Ok(mut child) => {
                            match child.wait() {
                                Ok(ExitStatus::Exited(0)) => {
                                    ok.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {
                                    wait_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            let _ = tx.send(child);
                        }
                        Err(_) => {
                            spawn_errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                for pair in p {
                    for fd in pair {
                        unsafe { libc::close(fd) };
                    }
                }
            })
        })
        .collect();
    for h in spawners {
        h.join().expect("spawner join");
    }
    drop(tx);
    for h in dropper_handles {
        h.join().expect("dropper join");
    }
    drop(client); // last Client clone: closes control, server sees EOF.
    server.join().expect("server join");

    let runs = counts.runs.load(Ordering::Relaxed);
    let eof = counts.eof_killed.load(Ordering::Relaxed);
    let other = counts.other_readable.load(Ordering::Relaxed);
    let se = spawn_errors.load(Ordering::Relaxed);
    let we = wait_errors.load(Ordering::Relaxed);
    let okn = ok.load(Ordering::Relaxed);
    eprintln!(
        "FORKD_GC_SUMMARY threads={threads} iters_per_thread={iters} droppers={droppers} \
         server_delay_us={delay_us} \
         runs={runs} ok={okn} eof_while_client_holds={eof} other_readable={other} \
         spawn_errors={se} wait_errors={we} elapsed_ms={}",
        t0.elapsed().as_millis()
    );
    assert_eq!(runs, (threads * iters) as u64, "server received every Run");
    assert_eq!(eof, 0, "server read EOF on a per-command socket the client still held");
    assert_eq!(other, 0, "per-command socket readable with no client message");
    assert_eq!(se + we, 0, "spawn/wait errors");
}
