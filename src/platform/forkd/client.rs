// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The client half of the fork-server protocol: send `Run` over the
//! caller's control channel and back `wait` / `wait_timeout` / `kill`
//! with the per-command socket (ITEM-064 sub-item 64.9).
//!
//! `Client` is the caller's handle on its private fork server (the client
//! end of the control socketpair). It is `Clone` and shared across the
//! threads that start commands (psshd runs `process::spawn` from several
//! blocking-pool threads): the control channel is used only for the send,
//! serialized by a mutex, and every reply comes back on the per-command
//! socket the `Run` carried, so there is no demultiplexer.
//!
//! Portable: names only `libc` and `crate::platform::forkd::proto` /
//! `crate::platform::process`, so host-tests exercise it against a host
//! fake server over a real socketpair.

use std::ffi::c_int;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::platform::forkd::proto;
use crate::platform::process::ExitStatus;

/// The caller's fork-server handle: the client end of the control
/// socketpair. Cheap to clone; closing the last clone closes the control
/// fd, which makes the server see EOF on its fd 0 and exit (64.7).
#[derive(Clone)]
pub struct Client {
    control: c_int,
    send_lock: Arc<Mutex<()>>,
    _keepalive: Arc<ControlFd>,
    first_reply_timeout: Duration,
}

/// Bound on `Client::spawn`'s wait for the server's first reply
/// (`Started` / `SpawnFailed`) on the per-command socket (#106.3).
///
/// Source of the number: the #26 soak (docs/records/soak-26.md "ITEM-026 soak",
/// "Latency", 2026-12-01) measured whole ssh calls under load -- echo
/// (fork set) max 5014 ms with 4 echo loops + 1 loader loop, phase 1 (8
/// loops) echo p99 5153 ms, loader-spawned `sort` max 5478 ms. The first
/// reply comes before the command ends, so each call's first-reply time is
/// at most its whole-call time; 30 s is more than 5x the largest of those.
/// Margin against the soak's echo max of 5014 ms (the call shape #106 hit):
/// 30000 / 5014 = 5.98x, i.e. 24986 ms of head room; against the loader
/// `sort` max of 5478 ms: 5.48x (24522 ms).
///
/// A first-reply timeout is klogged as `forkd: no first reply within
/// <ms> ms` and a server death before the reply as `forkd: server gone
/// before the first reply` (both also the returned error's text), so a
/// klog grep tells them apart from a real `SpawnFailed` (an errno text).
/// The bound only fires when the server is alive but never replies (a
/// request it could not parse into a `Run` with four fds) or is wedged; a
/// dead server is seen at once through the control fd (POLLIN + a peek
/// that reads EOF; `wait_first_reply`).
pub const FIRST_REPLY_TIMEOUT: Duration = Duration::from_secs(30);

/// Owns the control fd and closes it when the last `Client` clone goes.
struct ControlFd(c_int);

impl Drop for ControlFd {
    fn drop(&mut self) {
        // SAFETY: the control fd is ours and no longer in use.
        unsafe { libc::close(self.0) };
    }
}

impl Client {
    /// Wrap the client end of a control socketpair.
    pub fn new(control: c_int) -> Self {
        Client {
            control,
            send_lock: Arc::new(Mutex::new(())),
            _keepalive: Arc::new(ControlFd(control)),
            first_reply_timeout: FIRST_REPLY_TIMEOUT,
        }
    }

    /// The same handle with a different first-reply bound (tests; the
    /// production bound is `FIRST_REPLY_TIMEOUT`).
    pub fn with_first_reply_timeout(mut self, timeout: Duration) -> Self {
        self.first_reply_timeout = timeout;
        self
    }

    /// The raw control fd (for tests and the lifecycle).
    pub fn control_fd(&self) -> c_int {
        self.control
    }

    /// Start one command on the fork server. `stdio` is the child-side
    /// stdio triple (the far ends of the pipes `process::spawn` already
    /// made, still owned by the caller); the client sends them plus a
    /// fresh per-command socket end, then `extra_parent_fds` (ITEM-105
    /// #105.3; the caller's own fds for `run.extra_fds`' child numbers,
    /// in the same order), all by SCM_RIGHTS, then reads `Started` or
    /// `SpawnFailed` on the per-command socket. On success the returned
    /// `ForkedChild` owns the caller's end of that socket. The caller
    /// keeps and closes the `stdio` fds and `extra_parent_fds`.
    pub fn spawn(
        &self,
        run: &proto::Run,
        stdio: [c_int; 3],
        extra_parent_fds: &[c_int],
    ) -> io::Result<ForkedChild> {
        let (a, b) = proto::socketpair_stream()?;
        let mut fds = Vec::with_capacity(proto::RUN_FD_COUNT + extra_parent_fds.len());
        fds.extend_from_slice(&[stdio[0], stdio[1], stdio[2], a]);
        fds.extend_from_slice(extra_parent_fds);
        let body = proto::encode_run(run);

        // Serialize the send: the control channel carries one frame at a
        // time. The fds are attached to this send and this send only.
        {
            let _g = self.send_lock.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) = proto::send_frame(self.control, &body, &fds) {
                unsafe {
                    libc::close(a);
                    libc::close(b);
                }
                return Err(e);
            }
        }

        // Keep our copy of `a` open until the server's first reply, then
        // close it on every path (#100, #106). Closing it while `a` is
        // still in flight (sent, not yet received) leaves the in-flight
        // message as its only reference, so a unix-socket GC pass set off
        // by any other close can flush it: the server's received `a` then
        // reads EOF and forkd kills the command ("socket closed before
        // exit: peer closed mid-frame; kill"). docs/records/small-findings.md "In-flight
        // socket flushed by unix-socket GC (#100 ...)" and its #106
        // subsection. Because we hold `a`, `b` can no longer see EOF when
        // the server drops `a`, so the wait is bounded and watches the
        // control fd for the server's death (`wait_first_reply`).
        let reply = wait_first_reply(b, self.control, self.first_reply_timeout);
        unsafe { libc::close(a) };
        let reply = match reply {
            Ok(r) => r,
            Err(e) => {
                unsafe { libc::close(b) };
                return Err(e);
            }
        };

        // The server's first reply on our end `b`.
        match reply {
            proto::ServerMsg::Started(pid) => Ok(ForkedChild { sock: b, pid, waited: None }),
            proto::ServerMsg::SpawnFailed(errno) => {
                unsafe { libc::close(b) };
                Err(io::Error::from_raw_os_error(errno))
            }
            proto::ServerMsg::Exited { .. } => {
                unsafe { libc::close(b) };
                Err(io::Error::other("forkd: Exited before Started"))
            }
        }
    }
}

/// One command running on the fork server: the caller's end of the
/// per-command socket. `wait` / `wait_timeout` block on `Exited`; `kill`
/// sends `Kill`. Dropping it closes the socket (the server kills the
/// child when the socket closes before `Exited`).
pub struct ForkedChild {
    sock: c_int,
    pid: libc::pid_t,
    waited: Option<ExitStatus>,
}

/// Test-only constructor + offset reporter for `ForkedChild`, used by
/// `host-tests/tests/forked_child_layout.rs` (ITEM-079 #79.17 desk) to
/// inspect in-memory layout. Not part of the public API; the struct
/// itself stays with private fields in production use.
#[doc(hidden)]
pub struct ForkedChildCtor;

impl ForkedChildCtor {
    /// Build a `ForkedChild { sock, pid, waited: None }` without going
    /// through `Client::spawn`. Not for production code; see the type's
    /// doc comment.
    #[doc(hidden)]
    pub fn new_for_test(sock: c_int, pid: libc::pid_t) -> ForkedChild {
        ForkedChild { sock, pid, waited: None }
    }

    /// Byte offsets of each field (sock, pid, waited) within
    /// `ForkedChild`, computed with `std::mem::offset_of!` (visible
    /// here where the fields are in scope).
    #[doc(hidden)]
    pub fn field_offsets() -> (usize, usize, usize) {
        (
            std::mem::offset_of!(ForkedChild, sock),
            std::mem::offset_of!(ForkedChild, pid),
            std::mem::offset_of!(ForkedChild, waited),
        )
    }
}

impl ForkedChild {
    /// The server-reported pid of the forked child.
    pub fn pid(&self) -> libc::pid_t {
        self.pid
    }

    /// Send `Kill { sig }` to the server (which signals only this child).
    pub fn kill(&mut self, sig: c_int) -> io::Result<()> {
        let body = proto::encode_client_msg(&proto::ClientMsg::Kill(sig));
        proto::send_frame(self.sock, &body, &[])
    }

    /// Block until `Exited` and decode it into the spawn library's
    /// `ExitStatus`. A server gone mid-command (EOF or error on the
    /// socket) is an error, not a hang.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(s) = self.waited {
            return Ok(s);
        }
        let st = self.recv_exited()?;
        self.waited = Some(st);
        Ok(st)
    }

    /// Non-blocking poll for `Exited`, bounded by `timeout`. Returns
    /// `Ok(None)` when the deadline passes first.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<Option<ExitStatus>> {
        if let Some(s) = self.waited {
            return Ok(Some(s));
        }
        let start = Instant::now();
        loop {
            let elapsed = start.elapsed();
            if elapsed >= timeout {
                return Ok(None);
            }
            let ms = (timeout - elapsed).as_millis().min(c_int::MAX as u128) as c_int;
            let mut p = libc::pollfd { fd: self.sock, events: libc::POLLIN, revents: 0 };
            // SAFETY: one live pollfd.
            let r = unsafe { libc::poll(&mut p, 1, ms) };
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if r == 0 {
                return Ok(None);
            }
            match self.recv_exited() {
                Ok(st) => {
                    self.waited = Some(st);
                    return Ok(Some(st));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn recv_exited(&self) -> io::Result<ExitStatus> {
        let mut fds = Vec::new();
        let body = proto::recv_frame(self.sock, &mut fds)?;
        for f in &fds {
            unsafe { libc::close(*f) };
        }
        match proto::decode_server_msg(&body)? {
            proto::ServerMsg::Exited { raw, byte } => {
                let status = proto::decode_status(raw, byte);
                log_sh_fmem_if_forked(self.pid, status);
                Ok(status)
            }
            other => Err(io::Error::other(format!("forkd: unexpected reply {other:?}"))),
        }
    }

    /// Async wait: await readability on the per-command socket through
    /// tokio's current-thread I/O driver, then read the `Exited` reply
    /// in-place. No thread is spawned.
    ///
    /// ITEM-079 #79.17: replaces a `tokio::task::spawn_blocking(move ||
    /// child.wait())` wait path in the fork-child's `SpawnLauncher`. The
    /// first `spawn_blocking` in a fork child creates the blocking pool's
    /// first worker thread, and the `{applet pid, -1}` writer in 79.14
    /// fits Sony thread/libc state not reset across fork (CLAUDE.md
    /// "Child-process scheme" already bans thread-pool init in a forked
    /// command for the same class of bite). Awaiting on the current-thread
    /// runtime keeps the fork child single-threaded.
    ///
    /// Host- AND PS5-portable: builds on `tokio::io::unix::AsyncFd`, which
    /// uses kqueue on BSD. The socket is left in BLOCKING mode on purpose
    /// (pi review 2026-11-24 Q2): `recv_frame` reads a 4-byte length then
    /// the body in two `recvmsg` calls with no retained state, so an
    /// `EAGAIN` between the two would mis-frame the stream. With a
    /// blocking fd, once `readable()` says data is available, `recvmsg`
    /// consumes the (tiny: 4-6 byte) `Exited` frame in one shot, and if a
    /// spurious readiness ever fires with no data the single blocking
    /// `recv_frame` waits briefly for the real message. The Exited reply
    /// fits in one `sendmsg` into an empty socket buffer, so the frame is
    /// practically atomic on `SOCK_STREAM` here; keeping the fd blocking
    /// closes the partial-frame-desync risk entirely without needing to
    /// retain state across `readable()` loops.
    pub async fn wait_async(&mut self) -> io::Result<ExitStatus> {
        if let Some(s) = self.waited {
            return Ok(s);
        }
        // Wrap the raw fd in a non-owning type so AsyncFd's readiness
        // tracker drives kqueue without closing the fd on drop (the fd is
        // owned by `self`, closed in `Drop for ForkedChild`).
        let fd = BorrowedSockFd(self.sock);
        // SAFETY: `self.sock` is owned by this `ForkedChild`; the
        // `AsyncFd` registration borrows it via `BorrowedSockFd` and is
        // dropped before this async fn returns, before `self` is dropped.
        let async_fd = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(
                fd,
                tokio::io::Interest::READABLE,
            )
        }?;
        // Await readiness, then do the blocking recv once. The server
        // never sends a partial Exited (one `sendmsg` of a small frame
        // into an empty buffer).
        let _guard = async_fd.readable().await?;
        let st = self.recv_exited()?;
        self.waited = Some(st);
        Ok(st)
    }
}

/// Non-owning `AsRawFd` wrapper for an `AsyncFd` registration whose
/// close-on-drop is held by the owner (here, `ForkedChild::sock`).
struct BorrowedSockFd(c_int);

impl std::os::fd::AsRawFd for BorrowedSockFd {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.0
    }
}

/// ITEM-066 row 66.1/66.5 (2026-11-22, Wall 3 instrument): when THIS
/// process is a forked-sh child (`crate::platform::forkd::
/// external_client().is_some()`), klog a fmem/budget snapshot after
/// each external round-trip, with a monotonic sequence number so a
/// 50-iteration loop shows per-iteration drift. The widened 66.5
/// snapshot (budget_get Dmem/Vmem/Fmem entries + resident_fmem_count
/// resident/mapped pages, labelled errnos) is rendered through
/// `proto::format_fmem`. Gated on `target_vendor = "sie"` so the host
/// build does not pay for a syscall that always returns -1. The
/// top-level psshd process does not set the external-channel flag, so
/// it never enters this branch even though it also uses `Client::wait`.
///
/// `child_pid` is the external child's pid (server-reported, from
/// `ServerMsg::Started`, already reaped by the server when this line
/// runs) -- logged as `child_pid=` so a reader can correlate the line
/// with the server's own `forkd: external exit pid=...` klog. The
/// `pid=` field is THIS process's getpid() so every `sh-fmem` line
/// (including the `seq=init` baseline in `child_main`) carries the
/// forked sh's own pid; pi review 2026-11-22 caught the earlier shape
/// that logged the external's pid here and so misattributed the
/// Wall 3 measurement to a dead process.
// ITEM-079 #79.13: when `hook-wp` is on, `SH_FMEM_SEQ` (at +0x00 of
// HOOK's .bss page per 79.8's packing) is on a page the fork child
// has `mprotect(PROT_READ)`'d by the time this function runs (first
// external round-trip in `run_brush`). The fetch_add here would
// then fault AT THIS call site and be read as "the corruptor fired
// at HOOK's page +0x00" -- a false positive. Gating the whole
// function to a no-op under `hook-wp` removes the self-inflicted
// write entirely. The per-round-trip `sh-fmem` klog is lost for
// that boot; the one strict-fresh-boot 79.13 live run does not
// depend on it (per-fork fmem evidence stays available through the
// `sh-fmem seq=init` baseline emitted in `child_main` before
// `apply_env`, and the forkd parent's own fmem klogs). Pi review
// 2026-11-24.
#[cfg(all(target_vendor = "sie", not(feature = "hook-wp")))]
fn log_sh_fmem_if_forked(child_pid: libc::pid_t, status: ExitStatus) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SH_FMEM_SEQ: AtomicU64 = AtomicU64::new(0);
    if crate::platform::forkd::external_client().is_none() {
        return;
    }
    let seq = SH_FMEM_SEQ.fetch_add(1, Ordering::Relaxed);
    // SAFETY: plain getpid syscall.
    let sh_pid = unsafe { libc::getpid() };
    // ITEM-066 row 66.5: use the shared fmem snapshot writer so the
    // per-round-trip line carries the same widened layout
    // (budget_rc/errno/count + Dmem/Vmem/Fmem entries +
    // resident_rc/errno + resident/mapped pages) as the per-applet
    // and the `seq=init` baseline. One layout definition, one decoder.
    let mut buf = [0u8; crate::platform::forkd::proto::FMEM_SNAPSHOT_LEN];
    crate::platform::budget::fill_fmem_snapshot(&mut buf);
    let snap = crate::platform::forkd::proto::decode_fmem_snapshot(&buf);
    crate::platform::klog(&format!(
        "forkd: sh-fmem seq={seq} pid={sh_pid} child_pid={child_pid} {snapfmt} status={status:?}",
        snapfmt = crate::platform::forkd::proto::format_fmem(snap),
    ));
}

#[cfg(not(target_vendor = "sie"))]
fn log_sh_fmem_if_forked(_child_pid: libc::pid_t, _status: ExitStatus) {}

// ITEM-079 #79.13: no-op shim under `hook-wp` on PS5 -- SH_FMEM_SEQ
// is on HOOK's write-protected page, so the fetch_add above would
// fault.
#[cfg(all(target_vendor = "sie", feature = "hook-wp"))]
fn log_sh_fmem_if_forked(_child_pid: libc::pid_t, _status: ExitStatus) {}

impl Drop for ForkedChild {
    fn drop(&mut self) {
        // SAFETY: our per-command socket end; the server kills the child
        // when it sees this close before `Exited`.
        unsafe { libc::close(self.sock) };
    }
}

/// Wait for the server's first reply on the per-command socket `b`,
/// bounded by `timeout`, and read it. While the caller holds `a`, `b` sees
/// no EOF when the server drops the request, so two other ends are
/// watched (no wire change, #106.3):
/// - the control fd: the server never writes on the control channel, so
///   any event there is its end closing (the server is gone). It is
///   polled for POLLIN, not with no events: on macOS a peer close
///   raised no POLLHUP for `events: 0` (the 106.3 test
///   `server_dies_before_first_reply_is_an_error_not_a_hang` timed out),
///   while EOF always reads as POLLIN. `control_gone` confirms with a
///   non-consuming peek (0 bytes = EOF);
/// - the deadline: an alive server that drops the request without a reply
///   (only a frame it cannot turn into a `Run` with four fds; every other
///   rejection replies `SpawnFailed`, contrib/sh/src/forkd.rs) or a wedged
///   one.
///
/// `b` is checked first in each poll result: a server that replied and then
/// died still gives its reply.
fn wait_first_reply(b: c_int, control: c_int, timeout: Duration) -> io::Result<proto::ServerMsg> {
    let start = Instant::now();
    let mut watch_control = true;
    loop {
        let elapsed = start.elapsed();
        if elapsed >= timeout {
            let msg = format!("forkd: no first reply within {} ms", timeout.as_millis());
            crate::platform::klog(&msg);
            return Err(io::Error::new(io::ErrorKind::TimedOut, msg));
        }
        // Round up so a sub-millisecond remainder does not spin at 0.
        let left = timeout - elapsed;
        let ms = left.as_millis().saturating_add(u128::from(left.subsec_nanos() % 1_000_000 != 0));
        let ms = ms.min(c_int::MAX as u128) as c_int;
        let mut p = [
            libc::pollfd { fd: b, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: control, events: libc::POLLIN, revents: 0 },
        ];
        let n = if watch_control { 2 } else { 1 };
        // SAFETY: `n` live pollfds.
        let r = unsafe { libc::poll(p.as_mut_ptr(), n, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if r == 0 {
            continue; // the deadline check above ends the loop
        }
        if p[0].revents != 0 {
            // A frame, or EOF / error (read_server_msg reports it).
            return read_server_msg(b);
        }
        if watch_control && p[1].revents != 0 {
            match control_gone(control) {
                Some(true) => {
                    let msg = "forkd: server gone before the first reply";
                    crate::platform::klog(msg);
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg));
                }
                // Bytes the server never sends: stop watching the control
                // fd for this spawn (polling it again would spin); the
                // deadline still bounds the wait.
                Some(false) => watch_control = false,
                None => {} // spurious wakeup: poll again
            }
        }
    }
}

/// Peek at the control fd after poll reported an event on it, without
/// consuming anything: `Some(true)` = EOF or a socket error (the server's
/// end is closed), `Some(false)` = unexpected bytes, `None` = nothing to
/// read after all.
fn control_gone(control: c_int) -> Option<bool> {
    let mut byte = 0u8;
    // SAFETY: one-byte out-buffer; MSG_PEEK leaves the data queued.
    let n = unsafe {
        libc::recv(
            control,
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n == 0 {
        return Some(true);
    }
    if n > 0 {
        return Some(false);
    }
    match io::Error::last_os_error().kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => None,
        _ => Some(true),
    }
}

/// Read one `ServerMsg` frame from `fd`.
fn read_server_msg(fd: c_int) -> io::Result<proto::ServerMsg> {
    let mut fds = Vec::new();
    let body = proto::recv_frame(fd, &mut fds)?;
    for f in &fds {
        unsafe { libc::close(*f) };
    }
    proto::decode_server_msg(&body).map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal `Run` for tests: `sh -c 'true'`.
    fn test_run() -> proto::Run {
        proto::Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"true".to_vec()],
            env: vec![],
            cwd: None,
            extra_fds: Vec::new(),
        }
    }

    /// A thread that acts as the fork server for `n` commands: receives
    /// each `Run` (with its four fds), replies `Started(4242)` then
    /// `Exited(raw=0x80, byte=Some(0))`, and closes the per-command
    /// socket. Returns the received runs for assertion.
    fn fake_server(control: c_int, n: usize) -> std::thread::JoinHandle<Vec<proto::Run>> {
        std::thread::spawn(move || {
            let mut runs = Vec::new();
            for _ in 0..n {
                let mut fds = Vec::new();
                let body = proto::recv_frame(control, &mut fds).expect("recv Run");
                runs.push(proto::decode_run(&body).expect("decode Run"));
                assert_eq!(fds.len(), proto::RUN_FD_COUNT, "expected four fds");
                let cmd_sock = fds[proto::FD_CMD_SOCK];
                for fd in fds.iter().take(3) {
                    unsafe { libc::close(*fd) };
                }
                let body = proto::encode_server_msg(&proto::ServerMsg::Started(4242));
                proto::send_frame(cmd_sock, &body, &[]).expect("send Started");
                let body = proto::encode_server_msg(&proto::ServerMsg::Exited {
                    raw: 0x80,
                    byte: Some(0),
                });
                proto::send_frame(cmd_sock, &body, &[]).expect("send Exited");
                unsafe { libc::close(cmd_sock) };
            }
            runs
        })
    }

    fn pipe_pair() -> (c_int, c_int) {
        let mut p = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        (p[0], p[1])
    }

    #[test]
    fn spawn_then_wait_reads_exit_status() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = fake_server(b, 1);

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).expect("spawn");
        assert_eq!(child.pid(), 4242);
        assert_eq!(child.wait().expect("wait"), ExitStatus::Exited(0));

        server.join().unwrap();
        unsafe {
            libc::close(r0);
            libc::close(w0);
            libc::close(r1);
            libc::close(w1);
            libc::close(r2);
            libc::close(w2);
        }
    }

    #[test]
    fn spawn_failed_is_an_io_error() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::SpawnFailed(libc::ENOMEM));
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            unsafe { libc::close(cmd_sock) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let e = client.spawn(&test_run(), [r0, w1, w2], &[]).err().expect("SpawnFailed");
        assert_eq!(e.raw_os_error(), Some(libc::ENOMEM));
        server.join().unwrap();
        unsafe {
            libc::close(r0);
            libc::close(w0);
            libc::close(r1);
            libc::close(w1);
            libc::close(r2);
            libc::close(w2);
        }
    }

    #[test]
    fn kill_is_delivered_to_the_server() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(1));
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            // Now expect a Kill.
            let mut fds2 = Vec::new();
            let body = proto::recv_frame(cmd_sock, &mut fds2).unwrap();
            assert_eq!(
                proto::decode_client_msg(&body).unwrap(),
                proto::ClientMsg::Kill(libc::SIGKILL)
            );
            unsafe { libc::close(cmd_sock) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).unwrap();
        child.kill(libc::SIGKILL).expect("kill");
        server.join().unwrap();
        unsafe {
            libc::close(r0);
            libc::close(w0);
            libc::close(r1);
            libc::close(w1);
            libc::close(r2);
            libc::close(w2);
        }
    }

    #[test]
    fn server_gone_mid_command_is_an_error_not_a_hang() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(1));
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            // Server dies without sending Exited.
            unsafe { libc::close(cmd_sock) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).unwrap();
        let e = child.wait().expect_err("server death is an error");
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        server.join().unwrap();
        unsafe {
            libc::close(r0);
            libc::close(w0);
            libc::close(r1);
            libc::close(w1);
            libc::close(r2);
            libc::close(w2);
        }
    }

    fn close_pipes(fds: [c_int; 6]) {
        for f in fds {
            unsafe { libc::close(f) };
        }
    }

    /// #106.3: the server takes the `Run` (and `a`) and dies before any
    /// reply. The client still holds `a`, so `b` sees no EOF; the control
    /// fd's hangup must end the wait at once, well inside the bound.
    #[test]
    fn server_dies_before_first_reply_is_an_error_not_a_hang() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let bound = Duration::from_secs(10);
        let client = Client::new(a).with_first_reply_timeout(bound);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            assert_eq!(fds.len(), proto::RUN_FD_COUNT);
            // Server death: every fd it holds closes, the control end too.
            for f in fds {
                unsafe { libc::close(f) };
            }
            unsafe { libc::close(b) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let t0 = Instant::now();
        let e = client.spawn(&test_run(), [r0, w1, w2], &[]).err().expect("server death is an error");
        let took = t0.elapsed();
        server.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe, "{e}");
        assert_eq!(e.to_string(), "forkd: server gone before the first reply");
        assert!(took < Duration::from_secs(2), "took {took:?}, bound {bound:?}");
        close_pipes([r0, w0, r1, w1, r2, w2]);
    }

    /// #106.3: an alive server that takes the request and drops it with no
    /// reply (forkd's "fewer than four fds" path) -> Err at the bound.
    #[test]
    fn server_drops_request_is_an_error_within_the_bound() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let bound = Duration::from_millis(300);
        let client = Client::new(a).with_first_reply_timeout(bound);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            for f in fds {
                unsafe { libc::close(f) };
            }
            // Stay alive (control open) until the client has given up.
            let _ = done_rx.recv();
            unsafe { libc::close(b) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let t0 = Instant::now();
        let e = client.spawn(&test_run(), [r0, w1, w2], &[]).err().expect("dropped request is an error");
        let took = t0.elapsed();
        done_tx.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        // The exact text 106.4 greps the klog for.
        assert_eq!(e.to_string(), "forkd: no first reply within 300 ms");
        assert!(took >= bound, "took {took:?}, bound {bound:?}");
        assert!(took < bound + Duration::from_secs(2), "took {took:?}, bound {bound:?}");
        close_pipes([r0, w0, r1, w1, r2, w2]);
    }

    /// #106.3 (review): stray bytes on the control fd (the server never
    /// writes there) are not read as a death and do not spin: the client
    /// stops watching the control fd and the deadline ends the wait.
    #[test]
    fn stray_control_bytes_fall_back_to_the_bound() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let bound = Duration::from_millis(300);
        let client = Client::new(a).with_first_reply_timeout(bound);
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            for f in fds {
                unsafe { libc::close(f) };
            }
            let x = [0x55u8];
            assert_eq!(unsafe { libc::write(b, x.as_ptr().cast(), 1) }, 1);
            let _ = done_rx.recv();
            unsafe { libc::close(b) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let t0 = Instant::now();
        let e = client.spawn(&test_run(), [r0, w1, w2], &[]).err().expect("no reply is an error");
        let took = t0.elapsed();
        done_tx.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
        assert!(took >= bound && took < bound + Duration::from_secs(2), "took {took:?}");
        close_pipes([r0, w0, r1, w1, r2, w2]);
    }

    /// #106.3: a server that replies `Started` and then dies at once
    /// (control closed too) still yields its reply: `b` is read before the
    /// control hangup is acted on.
    #[test]
    fn reply_then_server_death_still_returns_the_reply() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a).with_first_reply_timeout(Duration::from_secs(10));
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(77));
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            for f in fds {
                unsafe { libc::close(f) };
            }
            unsafe { libc::close(b) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).expect("Started before death");
        assert_eq!(child.pid(), 77);
        server.join().unwrap();
        let e = child.wait().expect_err("no Exited from a dead server");
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof);
        close_pipes([r0, w0, r1, w1, r2, w2]);
    }

    #[test]
    fn two_commands_from_two_threads() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = fake_server(b, 2);

        let handles: Vec<_> = (0..2)
            .map(|_| {
                let client = client.clone();
                std::thread::spawn(move || {
                    let (r0, w0) = pipe_pair();
                    let (r1, w1) = pipe_pair();
                    let (r2, w2) = pipe_pair();
                    let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).unwrap();
                    let st = child.wait().unwrap();
                    unsafe {
                        libc::close(r0);
                        libc::close(w0);
                        libc::close(r1);
                        libc::close(w1);
                        libc::close(r2);
                        libc::close(w2);
                    }
                    st
                })
            })
            .collect();

        for h in handles {
            assert_eq!(h.join().unwrap(), ExitStatus::Exited(0));
        }
        let runs = server.join().unwrap();
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].argv[0], b"sh");
        assert_eq!(runs[1].argv[0], b"sh");
    }

    #[test]
    fn wait_timeout_returns_none_then_some() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = Client::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _ = proto::recv_frame(b, &mut fds).unwrap();
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(1));
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            // Delay the Exited past the client's first short poll.
            std::thread::sleep(Duration::from_millis(100));
            let body = proto::encode_server_msg(&proto::ServerMsg::Exited { raw: 0x80, byte: Some(0) });
            proto::send_frame(cmd_sock, &body, &[]).unwrap();
            unsafe { libc::close(cmd_sock) };
        });

        let (r0, w0) = pipe_pair();
        let (r1, w1) = pipe_pair();
        let (r2, w2) = pipe_pair();
        let mut child = client.spawn(&test_run(), [r0, w1, w2], &[]).unwrap();
        let first = child.wait_timeout(Duration::from_millis(20)).unwrap();
        assert_eq!(first, None);
        let second = child.wait_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(second, Some(ExitStatus::Exited(0)));
        server.join().unwrap();
        unsafe {
            libc::close(r0);
            libc::close(w0);
            libc::close(r1);
            libc::close(w1);
            libc::close(r2);
            libc::close(w2);
        }
    }
}
