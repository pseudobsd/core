// SPDX-License-Identifier: GPL-3.0-or-later
//
//! brush's `ProcessLauncher` on psshd's spawn library (ITEM-027 #27.3).
//!
//! Takes a brush `LaunchRequest` apart into plain values, hands them to
//! the pure helpers in `launcher.rs`, and starts the child with
//! `psshd::platform::process::spawn`. The wait runs on the current-thread
//! runtime with no extra thread (`wait_forwarding_signals`: the fork-server
//! socket through tokio's I/O driver, else a non-blocking reap on a short
//! tick) and its `ExitStatus` becomes the command's status through
//! `launcher::shell_status`.
//!
//! ITEM-151: while it waits, `sh` forwards every `SIGWINCH` it gets (psshd
//! sends one on an `ssh` `window-change`) to the running external, so a
//! full-screen program started from `sh` sees the resize. Every running
//! external gets it, background `&` jobs included (`sh` has no job
//! control, so no foreground process group to pick).
//!
//! ITEM-213 #213.3: `sh` ignores `SIGINT` (`main.rs` `run()`) and forwards
//! it the same way, so a Ctrl-C interrupts the running external and never
//! the shell (`docs/records/sh-sigint-213.md` (c)). `exec cmd` forwards
//! neither yet (#211).
//!
//! Limits (`docs/shell.md` #27.1): these children are not native
//! children of brush, so job control stays off (no stop, continue or
//! process group). ITEM-226: `spawn` reports the child's pid with
//! `ChildProcess::with_reported_pid`, so `$!`, `jobs -p` and `kill %n`
//! see it; brush never waits on that pid. A request naming a descriptor above 2 that is
//! not in `launcher::SAFE_EXTRA_FDS` fails with `launcher::extra_fd_error`
//! (status 126); one that is (`{10, 1023}`, ITEM-048 #48.4) is mapped
//! into `Command::extra_fds` and actually delivered. `exec cmd` cannot
//! replace this process (the loader has no exec-in-place), so it runs
//! `cmd`, waits, and exits with its status.
//!
//! ITEM-134 (Decision 2(a), 2026-12-04): `start()` also always
//! forwards this `sh` process's own ambient control descriptor (ITEM-131's
//! `PSSHD_PTY_FD`, `docs/terminal.md` "Emulated PTY (#107)" design call
//! (c)) to every child it spawns, independent of `req.open_files` --
//! `ambient_control_fd` below reads it, `launcher::ambient_control_forward`
//! decides the pair. Before this, that descriptor was never named in
//! `req.open_files` (brush does not know about it) and so was silently
//! dropped before the child's own `LaunchRequest` was even built
//! (`docs/records/emulated-pty-107.md`'s "Possible follow-up"); a
//! grandchild that execs under the shim and tries its control channel at
//! the fd number its own `PSSHD_PTY_FD` names would find it closed.

use std::io::{self, Write as _};
use std::os::fd::AsRawFd as _;

use brush_core::extensions::ProcessLauncher;
use brush_core::processes::{ChildProcess, LaunchRequest};
use brush_core::ExecutionResult;

use crate::launcher::{self, FdSource};
use crate::platform::process;

// ITEM-079 #79.18: iter counter + prior-iteration future-child address
// for the heap-reuse signal. `ITER_79_18` is bumped once per
// `SpawnLauncher::spawn` call in the fork child, so a crashed iter N
// still carries the N-1 reading in the klog slice for the core-side
// cross-check. `PREV_FUTURE_CHILD_ADDR_79_18` holds the prior iter's
// `&child as *const _ as u64` captured inside the async block -- the
// address of `Child` within the `Pin<Box<future>>`. See the `spawn`
// impl below and docs/records/crash-mitigation-79.md "79.18".
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
static ITER_79_18: AtomicU64 = AtomicU64::new(0);

#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
static PREV_FUTURE_CHILD_ADDR_79_18: AtomicU64 = AtomicU64::new(0);

#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
static LAYOUT_LOGGED_79_18: AtomicU64 = AtomicU64::new(0);

/// ITEM-079 #79.18: klog `size_of::<Child>()` and `offset_of!(Child, *)`
/// once per sh fork child (first `SpawnLauncher::spawn`). The 79.17 host
/// layout showed `offset_of!(Child, pid) = 48` on the host build (with
/// `host_child` present); the PS5 (`sie`) build drops `host_child` and
/// reorders, so the pid/stdin-niche adjacency still lands somewhere in
/// `Child` but at a different offset. The core-side cross-check needs
/// the live PS5 value. Entries are one `AtomicU64` swap so a second
/// spawn call stays silent (no klog flood under 50-iter loops).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn log_79_18_layout_once() {
    if LAYOUT_LOGGED_79_18.swap(1, Ordering::SeqCst) != 0 {
        return;
    }
    let offsets = process::ChildCtor::field_offsets();
    psshd::platform::klog(&format!(
        "forkd: 79.18-layout size_of_Child={sz} offset_pid={pid} offset_stdin={stdin} offset_stdout={stdout} offset_stderr={stderr} offset_waited={waited} offset_forked={forked}",
        sz = std::mem::size_of::<process::Child>(),
        pid = offsets.pid,
        stdin = offsets.stdin,
        stdout = offsets.stdout,
        stderr = offsets.stderr,
        waited = offsets.waited,
        forked = offsets.forked,
    ));
}

/// ITEM-079 #79.20: emit the alloc-trace ring's base address and the
/// current sequence counter on every `SpawnLauncher::spawn` call (so
/// a crashed fork child always has the base in a recent klog line,
/// even if the layout-once-per-process klog from 79.18 fell outside
/// the klog window). The ring itself is mmap'd anonymous (so Syscore
/// dumps it); this klog gives the post-mortem the address to read
/// in the core. Cheap: one klog line, one `%x` + one `%u` format.
#[cfg(all(feature = "alloc-trace", target_vendor = "sie"))]
fn log_79_20_ring() {
    let (base, seq, bytes) = crate::alloc_trace::ring_state();
    psshd::platform::klog(&format!(
        "forkd: 79.20-ring base=0x{base:x} seq={seq} bytes={bytes} entry_size={esz} cap={cap}",
        esz = crate::alloc_trace::RING_ENTRY_SIZE_79_20,
        cap = crate::alloc_trace::RING_CAP_79_20,
    ));
}

/// ITEM-079 #79.18: Drop guard that klogs `iter-done` when the
/// `ChildProcess`'s boxed future drops. On a normal iteration the drop
/// fires after `wait_async().await` returns and brush consumes the
/// `ExecutionResult`; on a crashing iteration the fork-child panic
/// hook calls `_exit` before any unwind can run, so the absence of
/// `iter-done iter=N` in the klog slice is itself evidence that the
/// crash fired inside iter N's own future lifetime.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
struct IterDoneGuard {
    iter: u64,
}

#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
impl Drop for IterDoneGuard {
    fn drop(&mut self) {
        psshd::platform::klog(&format!("forkd: 79.18-iter-done iter={}", self.iter));
    }
}

/// The launcher `sh` builds its shell with.
#[derive(Clone, Default)]
pub struct SpawnLauncher;

/// This `sh` process's own ambient control descriptor right now, if it
/// has one: `PSSHD_PTY_FD`'s fd number (`crate::platform::pty::
/// PTY_FD_ENV`/`parse_pty_fd_env`, design call (c)), when psshd actually
/// wired one into this process at spawn time AND the named fd is still
/// open (`F_GETFD`, same check `host-tests/tests/forkd_extra_fds.rs`'s
/// own `is_fd_open` makes) AND is still a socket (`fstat`'s `st_mode`),
/// the control descriptor's own real type (`src/main.rs`'s own
/// `socketpair_stream`, a `UnixStream` pair -- `S_IFSOCK`, never
/// `S_IFREG`). `None` for every other case: the var is absent/
/// unparsable (no `pty-req` this session -- today's ordinary case), the
/// named fd is not actually open, or it is open but no longer a socket.
///
/// That last check matters because the fd NUMBER alone survives a
/// script's own `exec 10>f` (ask-claude.sh --diff review, 2026-12-06):
/// if a script picks exactly `CONTROL_FD`'s number for its own
/// persistent redirect, that bare `exec` closes the real control
/// descriptor and reopens the SAME number on the user's file, which
/// `F_GETFD` alone cannot tell apart from the genuine thing -- every
/// command after that `exec` would otherwise "forward" the user's file
/// under the guise of the control descriptor. The type check catches
/// this cheaply; it does not need `ambient_control_fd` to remember
/// anything about the original descriptor, only to ask what is at that
/// number right now.
///
/// Re-checked fresh on every call (one env lookup, one `fcntl`, one
/// `fstat`) rather than cached once in a `OnceLock`: the env var is
/// fixed for the whole process in production, so caching would cost
/// nothing there, but an un-resettable cache would make this untestable
/// from more than one case per test binary (ITEM-134's own host test
/// exercises more than one case in one process) and, more importantly,
/// could never self-correct if ever wrong.
///
/// A live control fd absent by design is the ordinary case and silently
/// forwards nothing (unchanged from before this function existed); a
/// live fd present but somehow not actually open, or no longer a
/// socket, is also silently treated as absent here rather than
/// attempted and failed later -- a bad `parent_fd` reaching
/// `Command::extra_fds`' install step would otherwise fail the ENTIRE
/// spawn (`validate_extra_fds`/the dup step), turning a forwarding bug
/// into a hard failure for every single external command this shell
/// runs, not just a dropped descriptor.
fn ambient_control_fd() -> Option<libc::c_int> {
    let fd = crate::platform::pty::parse_pty_fd_env(
        std::env::var(crate::platform::pty::PTY_FD_ENV).ok().as_deref(),
    )?;
    // SAFETY: F_GETFD only reads the descriptor's flags; an fd that is
    // not open returns -1 (EBADF) and nothing else happens.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is a valid, owned buffer of the size `fstat` expects;
    // `fd` was just confirmed open above.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    ((st.st_mode & libc::S_IFMT) == libc::S_IFSOCK).then_some(fd)
}

/// Start `req`'s child. The request's descriptors stay owned by brush;
/// `spawn` duplicates the ones the child needs before it returns.
fn start(req: &LaunchRequest) -> io::Result<process::Child> {
    // ITEM-048 #48.5c (maintainer decision, 2026-12-01 14:07 PST: "Drop implicit fds,
    // close"): a descriptor above 2 that is only ambient -- left open
    // by an earlier bare `exec N>`, not named by THIS command's own
    // redirect -- is dropped before it ever reaches the unsafe/safe-set
    // checks below. "Ambient" is decided by (shell fd, raw OS fd) PAIR,
    // not the shell fd number alone (ask-claude.sh --diff review,
    // 2026-12-01: a number-only check would also drop an EXPLICIT
    // redirect that happens to reuse an already-ambient number, e.g.
    // `exec 10>f; cmd 10>g` -- `cmd`'s own redirect opens a genuinely
    // different file, so its raw OS fd differs from the one `exec`
    // committed for slot 10, and the pair comparison tells them apart).
    // Resolving every descriptor's raw fd here, in one pass, also keeps
    // `launcher::unsafe_extra_fd`'s own deterministic "smallest
    // offending number" behavior intact: it still runs over the
    // EXPLICIT set only, not whatever order the request's `HashMap`
    // happens to iterate in.
    //
    // Known, accepted gap (exec_builtin.rs's own module doc): a
    // subshell's bare `exec` mutates this SAME process-wide ambient set
    // (brush runs a subshell as an in-process `Box<Shell>` clone, not a
    // real fork), so it can leak into the parent's own later commands.
    // Comparing raw fd identity, not just the number, narrows the
    // practical impact (a leaked entry only suppresses a LATER explicit
    // redirect that happens to reuse the exact same raw OS fd number,
    // which a fresh `open()` rarely does while the ambient file itself
    // stays open) but does not eliminate it. Not exercised by any of
    // this item's live DoD cases (none use a subshell).
    let mut explicit: Vec<(i32, i32)> = Vec::new();
    for (fd, file) in req.open_files.iter_fds() {
        if fd <= 2 {
            continue;
        }
        let raw = file.try_borrow_as_fd().map_err(|e| io::Error::other(e.to_string()))?;
        let raw_fd = raw.as_raw_fd();
        if crate::exec_builtin::is_known_ambient(fd, raw_fd) {
            continue;
        }
        explicit.push((fd, raw_fd));
    }

    // ITEM-134 Decision 2(a): always forward this process's own ambient
    // control descriptor too, independent of `req.open_files` -- unless
    // this command's own redirect already explicitly claims that exact
    // fd number (`launcher::ambient_control_forward`'s own precedence
    // rule). Pushed into `explicit` BEFORE the `unsafe_extra_fd` check
    // below so it is covered by that same safety net: `CONTROL_FD` (10)
    // is already one of `SAFE_EXTRA_FDS`' two live-confirmed numbers, by
    // design (`src/main.rs`'s own `CONTROL_FD` was moved there, #136.6,
    // specifically because 10 was already proven safe) -- if that ever
    // stopped holding, this would refuse clearly instead of silently
    // installing an unconfirmed descriptor.
    if let Some(pair) = launcher::ambient_control_forward(&explicit, ambient_control_fd()) {
        explicit.push(pair);
    }

    if let Some(fd) = launcher::unsafe_extra_fd(explicit.iter().map(|(fd, _)| *fd)) {
        return Err(launcher::extra_fd_error(&req.program, fd));
    }
    let mut src = [FdSource::Closed; 3];
    for (n, slot) in (0..).zip(src.iter_mut()) {
        if let Some(f) = req.open_files.try_fd(n) {
            let fd = f.try_borrow_as_fd().map_err(|e| io::Error::other(e.to_string()))?;
            *slot = FdSource::Open(fd.as_raw_fd());
        }
    }
    // ITEM-048 #48.5: every descriptor in `explicit` already passed the
    // unsafe_extra_fd check above, so it is in `launcher::
    // SAFE_EXTRA_FDS` (currently {10, 1023}). Hand the pairs to
    // `launcher::extra_fd_pairs` -- a pure, host-testable function that
    // does the actual array build (the DoD's "host tests cover the
    // mapping").
    let resolved = explicit;
    let mut cmd = launcher::compose_command(
        &req.program,
        &req.argv0,
        &req.args,
        &req.env,
        &req.working_dir,
    )?;
    cmd.extra_fds = launcher::extra_fd_pairs(resolved);
    process::spawn(&cmd, launcher::stdio_for(src))
}

/// ITEM-151: how often a non-forked wait (loader child on the PS5, a
/// `std::process` child on the host) re-checks for the child's exit. The
/// same 10 ms tick `Child::wait_timeout` polls on.
const REAP_POLL: std::time::Duration = std::time::Duration::from_millis(10);

/// ITEM-151 / ITEM-213: which forwarded signals one `SigWatch::recv`
/// saw (several of one kind coalesce into one: the child re-reads the
/// size, and one SIGINT interrupts as well as two).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Got {
    winch: bool,
    int: bool,
}

impl Got {
    fn any(self) -> bool {
        self.winch || self.int
    }
}

#[cfg(any(target_os = "freebsd", target_os = "macos"))]
type SigWatch = sig_kq::SigWatch;
#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
type SigWatch = sig_tokio::SigWatch;

/// ITEM-151 #151.5 / ITEM-213 #213.3: a watch for `SIGWINCH` and
/// `SIGINT` on the current runtime, one per wait, or `None` (klogged
/// once) when it cannot be made.
///
/// On the console (target os `freebsd`) and the macOS host this is a
/// kqueue `EVFILT_SIGNAL` watch, NOT a signal handler: `SIGWINCH` keeps
/// its default disposition (ignored), `SIGINT` keeps the `SIG_IGN` that
/// `run()` (`main.rs`) set, and the kqueue still records every delivery
/// (kqueue(2): `EVFILT_SIGNAL` "coexists with the signal() and
/// sigaction() facilities, and has a lower precedence"; it records a
/// signal even when it is ignored). Why no handler: on the console a
/// handler installed in a fork-server-forked `sh` is entered at address 0,
/// so the first caught signal kills `sh` with SIGSEGV `rip` 0 (#151.3,
/// #151.5 probe; `docs/records/vi-editor-150.md` "Root cause (#151.5)").
/// Elsewhere (Linux host) it is tokio's own listeners.
///
/// One kqueue per wait, not per process (`docs/records/sh-sigint-213.md`
/// (c)): concurrent waits (a background job's external plus the
/// foreground one) each register their OWN fd with tokio's reactor, so
/// the first wait's end cannot deregister the survivor's, and every
/// kqueue records every signal, so no wait steals another's. A new
/// kqueue sees only signals sent after it was made, so a SIGINT or a
/// resize at the prompt is never forwarded to the next command.
fn sig_watch() -> Option<SigWatch> {
    match SigWatch::new() {
        Ok(w) => Some(w),
        Err(e) => {
            log_listener_failure(&e);
            None
        }
    }
}

/// Once per process: a runtime without an I/O or signal driver would
/// otherwise klog this on every external.
fn log_listener_failure(e: &io::Error) {
    static LOGGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        crate::platform::klog(&format!("sh: SIGWINCH/SIGINT watch failed: {e}"));
    }
}

/// ITEM-151 #151.5 / ITEM-213 #213.3: `SIGWINCH` and `SIGINT` through a
/// per-wait kqueue `EVFILT_SIGNAL` watch, so no signal handler is ever
/// installed (see `sig_watch`).
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
mod sig_kq {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::unix::AsyncFd;

    use super::Got;

    /// `struct kevent` at the FreeBSD 12+ size (64 bytes). The FreeBSD 11
    /// and macOS layout is the same fields in the same order without
    /// `ext`, 32 bytes; every call below passes ONE change or asks for
    /// ONE event, so a kernel of either layout reads or writes only
    /// inside this buffer. Own definition, not `libc::kevent`, so the
    /// size never depends on which FreeBSD version the `libc` crate
    /// assumed for the console target.
    #[repr(C)]
    struct Kev {
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        udata: *mut libc::c_void,
        ext: [u64; 4],
    }

    extern "C" {
        #[link_name = "kevent"]
        fn kevent_raw(
            kq: libc::c_int,
            changes: *const Kev,
            nchanges: libc::c_int,
            events: *mut Kev,
            nevents: libc::c_int,
            timeout: *const libc::timespec,
        ) -> libc::c_int;
    }

    /// `sys/event.h`, the same on FreeBSD and macOS.
    const EVFILT_SIGNAL: i16 = -6;
    const EV_ADD: u16 = 0x0001;
    const EV_CLEAR: u16 = 0x0020;

    /// The signals every watch records, each added by its own `kevent`
    /// call (one change per call, see `Kev`).
    const WATCHED: [libc::c_int; 2] = [libc::SIGWINCH, libc::SIGINT];

    /// A fresh kqueue (`FD_CLOEXEC`) with `EVFILT_SIGNAL` for every
    /// `WATCHED` signal. The `OwnedFd` closes it on every error path.
    fn new_kq() -> io::Result<OwnedFd> {
        // SAFETY: plain syscall.
        let raw = unsafe { libc::kqueue() };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` was just returned by kqueue() and nothing else owns it.
        let kq = unsafe { OwnedFd::from_raw_fd(raw) };
        // Not for any program this process starts (a host
        // `std::process` child inherits every fd without it).
        // SAFETY: plain fcntl on our own fd.
        if unsafe { libc::fcntl(kq.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        for sig in WATCHED {
            let add = Kev {
                ident: sig as usize,
                filter: EVFILT_SIGNAL,
                flags: EV_ADD | EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
                ext: [0; 4],
            };
            // SAFETY: one live change, no event buffer.
            let rc = unsafe {
                kevent_raw(kq.as_raw_fd(), &add, 1, std::ptr::null_mut(), 0, std::ptr::null())
            };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(kq)
    }

    /// Drains every signal the kqueue recorded (`EV_CLEAR` resets each
    /// count), one event per `kevent` call: never two events into a
    /// two-slot array, which a 32-byte-layout kernel would misread.
    fn drain(kq: RawFd) -> io::Result<Got> {
        let mut got = Got::default();
        let zero = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // At most one pending event per watched signal; the bound keeps
        // a misbehaving kernel from spinning this loop.
        for _ in 0..=WATCHED.len() {
            // SAFETY: an all-zero `Kev` is valid (integers and a null pointer).
            let mut ev: Kev = unsafe { std::mem::zeroed() };
            // SAFETY: one live event slot, zero timeout.
            let n = unsafe { kevent_raw(kq, std::ptr::null(), 0, &mut ev, 1, &zero) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                break;
            }
            match ev.ident {
                i if i == libc::SIGWINCH as usize => got.winch = true,
                i if i == libc::SIGINT as usize => got.int = true,
                _ => {}
            }
        }
        Ok(got)
    }

    /// One wait's own kqueue, registered with tokio's reactor. Dropping
    /// it drops the `AsyncFd`, which deregisters the fd and THEN drops
    /// the `OwnedFd`, closing it.
    pub struct SigWatch {
        fd: AsyncFd<OwnedFd>,
    }

    impl SigWatch {
        pub fn new() -> io::Result<Self> {
            let kq = new_kq()?;
            // SAFETY: the `OwnedFd` moves into the `AsyncFd`, so the
            // kqueue stays open, unchanged and owned by nothing else for
            // the registration's whole lifetime; `AsyncFd`'s drop
            // deregisters before it drops (closes) the `OwnedFd`. On a
            // registration error the error owns the fd and closes it.
            let fd = unsafe { AsyncFd::register_with_interest(kq, tokio::io::Interest::READABLE) }?;
            Ok(Self { fd })
        }

        /// The next batch of watched signals; `None` when the kqueue fails.
        pub async fn recv(&mut self) -> Option<Got> {
            loop {
                let mut guard = self.fd.readable().await.ok()?;
                let got = match drain(guard.get_inner().as_raw_fd()) {
                    Ok(got) => got,
                    Err(e) => {
                        crate::platform::klog(&format!("sh: signal kqueue read failed: {e}"));
                        return None;
                    }
                };
                // Not readable again until the next watched signal arrives.
                guard.clear_ready();
                if got.any() {
                    return Some(got);
                }
            }
        }
    }
}

/// ITEM-213 #213.3: the Linux host's watch, tokio's own listeners (no
/// console concern there; tokio's SIGINT handler replaces `SIG_IGN`,
/// so `sh` still survives a SIGINT).
#[cfg(not(any(target_os = "freebsd", target_os = "macos")))]
mod sig_tokio {
    use std::io;

    use tokio::signal::unix::{signal, Signal, SignalKind};

    use super::Got;

    pub struct SigWatch {
        winch: Signal,
        int: Signal,
    }

    impl SigWatch {
        pub fn new() -> io::Result<Self> {
            Ok(Self {
                winch: signal(SignalKind::window_change())?,
                int: signal(SignalKind::interrupt())?,
            })
        }

        /// The next watched signal; `None` when a listener's stream ends.
        pub async fn recv(&mut self) -> Option<Got> {
            tokio::select! {
                r = self.winch.recv() => r.map(|()| Got { winch: true, int: false }),
                r = self.int.recv() => r.map(|()| Got { winch: false, int: true }),
            }
        }
    }
}

/// ITEM-151 / ITEM-213: wait for `child` and forward each `SIGWINCH` and
/// `SIGINT` this process gets to it meanwhile (`SIGWINCH` first when both
/// came). A failed forward is klogged, never fatal.
///
/// No `spawn_blocking` and no new thread (#79.17: a forked `sh` stays
/// single-threaded). A forked child awaits its per-command socket
/// (`wait_async`, cancel-safe: it only awaits readiness before its one
/// `recv`); any other child is reaped by a non-blocking
/// `wait_timeout(ZERO)` on a `REAP_POLL` tick, since its `wait_async`
/// falls back to a blocking `waitpid` that would never let the signal
/// branch run.
async fn wait_forwarding_signals(
    child: &mut process::Child,
    mut watch: Option<SigWatch>,
) -> io::Result<process::ExitStatus> {
    let mut tick = if child.is_forked() {
        None
    } else {
        let mut t = tokio::time::interval(REAP_POLL);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Some(t)
    };
    loop {
        tokio::select! {
            done = wait_step(child, tick.as_mut()) => {
                if let Some(st) = done? {
                    return Ok(st);
                }
            }
            got = next_signals(&mut watch) => {
                let Some(got) = got else {
                    // The watch ended: stop listening, keep waiting.
                    watch = None;
                    continue;
                };
                if got.winch {
                    forward(child, libc::SIGWINCH, "SIGWINCH");
                }
                if got.int {
                    forward(child, libc::SIGINT, "SIGINT");
                }
            }
        }
    }
}

/// Sends `sig` to `child`; a failure is klogged, never fatal.
fn forward(child: &mut process::Child, sig: libc::c_int, name: &str) {
    if let Err(e) = child.kill(sig) {
        crate::platform::klog(&format!(
            "sh: {name} forward to pid={} failed: {e}",
            child.pid()
        ));
    }
}

/// One step of `wait_forwarding_signals`'s wait: the forked child's whole
/// wait, or one tick plus one non-blocking reap.
async fn wait_step(
    child: &mut process::Child,
    tick: Option<&mut tokio::time::Interval>,
) -> io::Result<Option<process::ExitStatus>> {
    match tick {
        None => child.wait_async().await.map(Some),
        Some(t) => {
            t.tick().await;
            child.wait_timeout(std::time::Duration::ZERO)
        }
    }
}

/// The next watched signals, or never when there is no watch.
async fn next_signals(watch: &mut Option<SigWatch>) -> Option<Got> {
    match watch {
        Some(s) => s.recv().await,
        None => std::future::pending().await,
    }
}

impl ProcessLauncher for SpawnLauncher {
    fn spawn(&self, request: LaunchRequest) -> io::Result<ChildProcess> {
        // ITEM-151 / ITEM-213: listen before the child exists, so a
        // resize or a SIGINT that arrives while it starts is still
        // forwarded.
        let watch = sig_watch();
        let mut child = start(&request)?;
        drop(request);
        // ITEM-226: brush shows this pid for `$!` and `jobs -p` and signals it for
        // `kill %n`; it never waits on it (the future below does).
        let reported_pid = child.pid();
        // ITEM-079 #79.18 (forkd-test only): emit `Child`'s on-target
        // layout once per sh fork child; reserve this iteration's
        // counter + prior-iter future-child address OUTSIDE the async
        // block so the Drop guard tags the `iter-done` klog with the
        // matching iter number.
        #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
        log_79_18_layout_once();
        // ITEM-079 #79.20: emit the alloc-trace ring base on every spawn
        // call (cheap one-liner) so the core always carries a recent
        // base address in its klog slice.
        #[cfg(all(feature = "alloc-trace", target_vendor = "sie"))]
        log_79_20_ring();
        #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
        let iter_79_18 = ITER_79_18.fetch_add(1, Ordering::SeqCst);
        Ok(ChildProcess::from_future(async move {
            // ITEM-079 #79.18: klog `&child`'s address inside the
            // heap-allocated future on first poll. `ChildProcess::
            // from_future` does `Box::pin(future)`, so once the state
            // machine runs its first poll `&child as *const _ as u64`
            // is the stable heap address where `Child` lives. The
            // `future_pid_addr` = `future_child_addr + offset_of!
            // (Child, pid)` is the exact 8-byte slot that holds
            // `{pid, 0xffffffff}` (pid's low word next to
            // `Option<File>::None`'s -1 niche).
            //
            // Core-side cross-reference. `r14` at the crash holds the
            // 8 BYTES `{pid, 0xffffffff}` that panic_with_hook treats
            // as a vtable pointer; the vtable-slot *load* that put
            // those bytes into `r14` read them from some address X
            // (the stale holder's fat pointer target), NOT from
            // `r14 + 0x28` (which is only dereferenced AFTER r14 is
            // loaded, to fetch the hook function; its load merely
            // returned 0, yielding `rip=0`). Match X against this klog
            // slice two ways, in order:
            //
            //   (a) If the 79.17/79.14 repro holds, iter 0's own
            //       `future_pid_addr` == X -- the stale holder was
            //       pointing at the heap block iter 0's `Box::pin`
            //       landed in, allocated by pre-spawn brush/tokio
            //       setup. `prev_future_child_addr=0x0` at iter 0 is
            //       expected and is not evidence against reuse.
            //   (b) If the crash fires at iter N > 0, iter N-1's
            //       `future_pid_addr` == X confirms iteration-to-
            //       iteration heap reuse (routes to a Drop-order fix
            //       in SpawnLauncher / ChildProcess).
            //
            // If NEITHER matches, the stale holder lives in a long-
            // lived tokio/libc-internal structure (e.g. an `AsyncFd`
            // readiness waker or a Sony-libc heap object), and X will
            // not be in any logged `future_*_addr`.
            //
            // Single-threaded assumption. The fork child stays
            // single-threaded through brush (79.17 verified
            // `pthread_getthreadid_np()` stays at 101794 across
            // spawns), so the `fetch_add`/`swap` pair below has no
            // race with a sibling thread; SeqCst is overkill but
            // harmless. A check the klog reader can run: for every
            // N > 0, iter N's `prev_future_child_addr` MUST equal
            // iter N-1's `future_child_addr`.
            //
            // `IterDoneGuard` fires on normal drop (after
            // `wait_async().await` returns and brush consumes the
            // `ExecutionResult`); on a crashing iteration the fork-
            // child panic hook `_exit`s before any unwind, so the
            // absence of `iter-done iter=N` in the klog slice is
            // itself evidence that the crash fired inside iter N's
            // own future lifetime.
            #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
            let _iter_done_79_18 = {
                let future_child_addr = &child as *const _ as u64;
                let offsets = process::ChildCtor::field_offsets();
                let future_pid_addr = future_child_addr + offsets.pid as u64;
                let child_size = std::mem::size_of::<process::Child>() as u64;
                let prev = PREV_FUTURE_CHILD_ADDR_79_18
                    .swap(future_child_addr, Ordering::SeqCst);
                psshd::platform::klog(&format!(
                    "forkd: 79.18-iter iter={iter} pid={pid} future_child_addr=0x{future_child_addr:x} future_pid_addr=0x{future_pid_addr:x} child_size={child_size} prev_future_child_addr=0x{prev:x}",
                    iter = iter_79_18,
                    pid = child.pid(),
                ));
                IterDoneGuard { iter: iter_79_18 }
            };
            // ITEM-079 #79.17: await on the current-thread runtime
            // instead of `tokio::task::spawn_blocking(move ||
            // child.wait())`, which would create the blocking pool's
            // first worker thread on the first spawn-wait in the fork
            // child. 79.10/79.11/79.14 cores all showed `r14 =
            // 0xffffffff_000000XX` where XX = the just-spawned applet's
            // pid; the writer is Inferred to be Sony libc/libkernel
            // thread/libc state that is not reset across fork
            // (79.15/79.16), and CLAUDE.md "Child-process scheme" bans
            // thread-pool init in a forked command for the same class
            // of bite. `wait_async` drives `recvmsg` through tokio's
            // kqueue I/O driver without spawning any thread.
            // ITEM-151 / ITEM-213: the same wait, plus the SIGWINCH and
            // SIGINT forward.
            let st = wait_forwarding_signals(&mut child, watch).await?;
            // ITEM-079 #79.10: klog the external's exit status as
            // brush saw it. Pairs with the mid-brush frame below:
            // the frame's HOOK/ARGV/guard bytes answer "is libstd
            // state intact?", this line answers "what did brush see
            // as the external's exit?". 79.9's A-noredir forked sh
            // exited clean after one external with no `IT=1 end`;
            // that path is why the capture goes here.
            #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
            psshd::platform::klog(&format!(
                "forkd: spawner spawn-wait pid={} tid={} status={:?}",
                unsafe { libc::getpid() },
                // ITEM-079 #79.17: the calling thread's kernel id as
                // libthr caches it (6 digits on the console, not a small
                // counter; ITEM-248). If `wait_async` kept the wait on
                // the fork child's main thread, tid is the same across
                // every spawn-wait of one pid.
                unsafe { libc::pthread_getthreadid_np() },
                st,
            ));
            // ITEM-079 #79.9: fork-child mid-brush snapshot, emitted
            // after each external command the shell runs. A no-op in
            // production builds (the `forkd-test` feature cfg hides
            // the function body) and in any sh process whose fork-
            // child body did not call `set_probe_fd_in_child` (the
            // probe fd stays `-1`). On-change filtering happens
            // inside the snapshot: a snapshot whose hook/argv/guard
            // bytes match the last one is silently skipped, so a
            // clean 50-iteration loop produces at most a few frames.
            #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
            crate::foundation_probe::mid_brush_snapshot();
            Ok(ExecutionResult::new(launcher::shell_status(st)))
        })
        .with_reported_pid(reported_pid))
    }

    fn exec(&self, request: LaunchRequest) -> io::Error {
        let mut child = match start(&request) {
            Ok(c) => c,
            Err(e) => return e,
        };
        drop(request);
        let st = match child.wait() {
            Ok(s) => s,
            Err(e) => return e,
        };
        // ITEM-079 #79.10: exec path parity. If brush treats a given
        // command as the shell's final exec (and so calls this rather
        // than spawn), the forked sh exits via `std::process::exit`
        // below without ever reaching forkd.rs's `post-run-brush`
        // klog -- this line surfaces that path.
        #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
        psshd::platform::klog(&format!(
            "forkd: spawner exec-wait pid={} tid={} status={:?}",
            unsafe { libc::getpid() },
            // ITEM-079 #79.17: parity with spawn-wait above.
            unsafe { libc::pthread_getthreadid_np() },
            st,
        ));
        // Same mid-brush snapshot as the async path: a shell `exec cmd`
        // is semantically the shell's last external and the mid-brush
        // readback covers that too for parity.
        #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
        crate::foundation_probe::mid_brush_snapshot();
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        std::process::exit(i32::from(launcher::shell_status(st)))
    }
}

#[cfg(test)]
mod tests {
    use super::ambient_control_fd;

    // `ambient_control_fd` reads and mutates the process-wide
    // `PSSHD_PTY_FD` env var; these two tests run in the same binary
    // (possibly on parallel threads, cargo's default), so this keeps
    // them from interleaving -- the same reasoning
    // `exec_ambient_fds.rs`'s own `SERIAL` gives for its static.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn none_when_absent_or_unparsable() {
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        std::env::remove_var("PSSHD_PTY_FD");
        assert_eq!(ambient_control_fd(), None);
        std::env::set_var("PSSHD_PTY_FD", "not-a-number");
        assert_eq!(ambient_control_fd(), None);
        std::env::remove_var("PSSHD_PTY_FD");
    }

    #[test]
    fn some_for_a_live_socket_none_once_closed() {
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // A socketpair, not a pipe: the real control descriptor is a
        // `UnixStream` pair (`src/main.rs`'s own `socketpair_stream`),
        // and `ambient_control_fd` now checks the fd is really a socket
        // (`replaced_by_an_exec_redirect_is_not_forwarded` below).
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds has room for the two descriptors socketpair() writes.
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        std::env::set_var("PSSHD_PTY_FD", fds[0].to_string());
        assert_eq!(ambient_control_fd(), Some(fds[0]));
        // SAFETY: both fds were just opened by socketpair() above.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        assert_eq!(
            ambient_control_fd(),
            None,
            "a named but no-longer-open fd must not be forwarded"
        );
        std::env::remove_var("PSSHD_PTY_FD");
    }

    #[test]
    fn replaced_by_an_exec_redirect_is_not_forwarded() {
        // ask-claude.sh --diff review, 2026-12-06: a script that runs
        // `exec 10>f` closes the real control descriptor and reopens
        // the SAME fd number on its own regular file. The fd number
        // alone can't tell the two apart; the socket-type check must.
        let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let mut fds = [0 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) },
            0
        );
        let control_fd = fds[0];
        std::env::set_var("PSSHD_PTY_FD", control_fd.to_string());
        assert_eq!(ambient_control_fd(), Some(control_fd));

        // `exec 10>f`: close the socket end at that exact number and
        // reopen a regular file at the same OS fd number.
        // SAFETY: control_fd and fds[1] were just opened above.
        unsafe { libc::close(control_fd) };
        let path = std::ffi::CString::new(
            std::env::temp_dir().join("ambient-control-fd-134-test.tmp").to_str().unwrap(),
        )
        .unwrap();
        // SAFETY: path is a valid NUL-terminated C string for a path
        // this process can create; O_CREAT|O_WRONLY opens a regular file.
        let reopened = unsafe { libc::open(path.as_ptr(), libc::O_CREAT | libc::O_WRONLY, 0o600) };
        assert!(reopened >= 0, "open() failed: {}", std::io::Error::last_os_error());
        // Force it onto the exact same OS fd number the socket had, the
        // same way a real `exec 10>f` reuses the shell's own fd slot.
        // SAFETY: control_fd is free (just closed) and reopened is open.
        assert_eq!(unsafe { libc::dup2(reopened, control_fd) }, control_fd);
        if reopened != control_fd {
            // SAFETY: reopened was dup2'd into control_fd above; this
            // closes the now-redundant original descriptor.
            unsafe { libc::close(reopened) };
        }

        assert_eq!(
            ambient_control_fd(),
            None,
            "a regular file now sitting at the control fd's number must not be forwarded"
        );

        // SAFETY: both fds were opened by this test.
        unsafe {
            libc::close(control_fd);
            libc::close(fds[1]);
        }
        let _ = std::fs::remove_file(std::env::temp_dir().join("ambient-control-fd-134-test.tmp"));
        std::env::remove_var("PSSHD_PTY_FD");
    }
}
