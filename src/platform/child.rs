//! Child-process scheme: `rfork_thread(RFPROC | RFCFDG)` on a fixed
//! stack, child body as a bare `extern "C" fn` (CLAUDE.md "Child-process
//! scheme"; ITEM-004).
//!
//! Parent side: `spawn_builtin` starts a builtin in a child and returns once
//! the child has sent its ready byte; `reap` collects the status byte and
//! the child, both bounded in time. Child side: `child_entry` puts
//! SIGINT/SIGTERM/SIGPIPE back to default, resets the console budget,
//! pulls in its two descriptors with `rdup`, sends the ready byte, runs
//! the builtin, sends the status byte and `_exit`s.
//!
//! Pattern (not code) from zsshd `docs/rust.md` "Fork safety rules the
//! child side must obey" and "How the probe (#100.2) meets these rules".
//! Everything reachable from `child_entry` must:
//!   - allocate nothing (no `Box`, `Vec::push`, `format!`, `to_string`);
//!   - take no std lock (no `println!`, `std::env::*`,
//!     `std::process::exit`) and touch no `thread_local!`;
//!   - call only async-signal-safe libc (`signal`, `write`, `read`,
//!     `close`, `dup2`, `syscall`, `_exit`; `rdup` adds `fcntl`;
//!     `fill_stdio` adds `open`);
//!   - never panic, and end in `libc::_exit(status)`, with the status
//!     byte written to the parent first (a crashed console child is reaped
//!     as `exited 0`, so the byte is the only crash/success signal).
//!
//! The ready/status channel is one pipe: the child writes `READY_BYTE`,
//! then (after the builtin) one status byte. A first byte other than
//! `READY_BYTE` is a child-side error code.

use core::ffi::{c_int, c_void};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::budget;
use super::builtins::BuiltinFn;
use super::process::{checked_pipe, PipeError};
use super::rdup;

/// First byte the child writes on its ready/status fd: "I am running".
pub const READY_BYTE: u8 = b'R';
/// `_exit` code: `budget_set(0)` failed. The child has no descriptor yet
/// (budget comes before `rdup`), so the parent sees only the exit code.
pub const STATUS_BUDGET_FAILED: u8 = 101;
/// `_exit` code for a null `arg`: there is no fd to report it on.
pub const STATUS_NO_ARG: c_int = 102;
/// `_exit` code: `rdup` of the ready/status descriptor failed (no fd to
/// report it on).
pub const STATUS_RDUP_STATUS_FAILED: u8 = 103;
/// Status byte (in place of the ready byte) and `_exit` code: `rdup` of
/// the stdout descriptor failed.
pub const STATUS_RDUP_STDOUT_FAILED: u8 = 104;
/// `_exit` code: the ready byte could not be written (e.g. ENOMEM when
/// kernel pipe space is exhausted). The child exits before it runs the
/// builtin, so a command whose start the parent cannot see never makes
/// side effects (#41.5, audit F7).
pub const STATUS_READY_WRITE_FAILED: u8 = 105;
/// Status byte and `_exit` code: the builtin ran, but a write to its
/// stdout failed, so output was lost. Takes the place of the builtin's
/// own status (never 0). Builtins return 0 or 1, so 101..=107
/// stay psshd's own.
pub const STATUS_STDOUT_WRITE_FAILED: u8 = 106;
/// Status byte and `_exit` code: filling fds 0/1/2 with `/dev/null`
/// failed (#43). RFCFDG leaves the child's descriptor table empty; `rdup`
/// moves the status and stdout fds to >= 3, so without the fill a
/// builtin's first `open` lands on 0, 1 or 2 and any stray write to
/// stderr (a libc warning, a panic message) corrupts whatever file the
/// builtin opened.
pub const STATUS_STDIO_FILL_FAILED: u8 = 107;
/// Status byte and `_exit` code: a forked child's `dup2` of an extra fd
/// onto its validated target (or onto a scratch fd while breaking a
/// collision cycle) failed (ITEM-105 #105.5). Shared with
/// `contrib/sh/src/forkd.rs`'s fork-server child bodies, same as
/// `STATUS_BUDGET_FAILED` above.
pub const STATUS_EXTRA_DUP2_FAILED: u8 = 108;

/// How long `spawn_builtin` waits for the ready byte.
pub const READY_TIMEOUT_MS: u32 = 5000;
/// Poll step for the bounded waits. zsshd `docs/console-testing.md` "How
/// builtin children are made, and why": a blocking `waitpid` on a crashed
/// console child did not return for minutes, so every wait polls.
const POLL_STEP_MS: u64 = 10;
/// After a timeout `SIGKILL`, how long to try to reap before giving up.
const KILL_REAP_MS: u64 = 500;

/// Size of the child's stack. Builtins run on it too (no heap in the
/// child, so they stay small).
pub const CHILD_STACK_SIZE: usize = 64 * 1024;

// FreeBSD sys/unistd.h (checked in PS5 payload SDK v0.45
// target/include/sys/unistd.h:172,177): RFPROC (1<<4), RFCFDG (1<<12).
#[cfg(target_vendor = "sie")]
const RFPROC: c_int = 1 << 4;
#[cfg(target_vendor = "sie")]
const RFCFDG: c_int = 1 << 12;

/// Plain-Rust wrapper for the proven `rfork_thread(RFPROC | RFCFDG)`
/// child scheme (ITEM-065 row 65.15 instrument, 2026-11-22). Takes the
/// child entry's C function pointer and arg and spawns on the shared
/// `CHILD_STACK`. Caller MUST hold `SPAWN_LOCK` through this call (via
/// `try_spawn_guard`) -- the stack is a single static.
///
/// Exposed for the applet self-test's `--rfork <applet>` comparison
/// arm (contrib/sh/src/forkd.rs), which runs an applet N=10 through
/// this scheme in place of plain `libc::fork()`. The arm names only
/// this wrapper + `child_stack_top` + `rdup::rdup` -- no `ps5_rust`
/// usage outside `src/platform/`.
///
/// # Safety
///
/// `arg` must be valid for whatever `entry` does with it in the child
/// (a copy-on-write snapshot of this process's memory), and the caller
/// must hold `SPAWN_LOCK`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
pub unsafe fn rfork_thread_proc_cfdg(
    entry: unsafe extern "C" fn(*mut c_void) -> c_int,
    arg: *mut c_void,
) -> libc::pid_t {
    // SAFETY: CHILD_STACK is serialized by SPAWN_LOCK (the caller's
    // guard). `entry` is an extern "C" function pointer and `arg` is
    // the caller's responsibility; rfork_thread takes a copy-on-write
    // snapshot of this process's memory for the child.
    unsafe { rfork_thread(RFPROC | RFCFDG, child_stack_top(), entry, arg) }
}

/// What `child_entry` reads through its `arg` pointer. Built by the
/// parent on its own stack before the fork: without RFMEM the child gets
/// its own copy of the parent's memory, so the pointer, the `args` slice
/// and every `&str` it points at are valid in the child unchanged.
#[repr(C)]
pub struct ChildArgs {
    /// The parent's pid, for `rdup` (taken by the parent, so the child
    /// needs no `getppid`).
    pub ppid: libc::pid_t,
    /// Parent's descriptor (number in the parent's table) for the
    /// ready/status pipe's write end.
    pub status_fd: c_int,
    /// Parent's descriptor for the builtin's stdout.
    pub stdout_fd: c_int,
    /// The builtin to run.
    pub builtin: BuiltinFn,
    /// The builtin's arguments, as a raw slice (ptr + len).
    pub args_ptr: *const &'static str,
    pub args_len: usize,
}

/// The child's stack, 16-byte aligned as the x86-64 SysV ABI requires.
/// `#[repr(align)]` cannot sit on a `static` itself, so a wrapper struct
/// carries it.
#[repr(C, align(16))]
pub struct ChildStack(pub [u8; CHILD_STACK_SIZE]);

const _: () = assert!(core::mem::align_of::<ChildStack>() == 16);
const _: () = assert!(core::mem::size_of::<ChildStack>() == CHILD_STACK_SIZE);
const _: () = assert!(CHILD_STACK_SIZE % 16 == 0);

/// Fixed child stack in `.bss` (zero-initialised: no file-size cost).
/// One buffer serves every spawn: without RFMEM each child runs on its own
/// copy-on-write copy of it. Spawns are serialized by `SPAWN_LOCK`.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))] // host forks instead
static mut CHILD_STACK: ChildStack = ChildStack([0; CHILD_STACK_SIZE]);

/// Top of `CHILD_STACK` (stacks grow down), the address `rfork_thread`
/// takes. No reference to the `static mut` is formed.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
pub fn child_stack_top() -> *mut c_void {
    let base = core::ptr::addr_of_mut!(CHILD_STACK) as *mut u8;
    // SAFETY: one-past-the-end of the same allocation.
    unsafe { base.add(CHILD_STACK_SIZE) as *mut c_void }
}

/// The one shared spawn gate for the whole process (ITEM-042). Every
/// psshd path that forks a child -- `spawn_builtin` here (builtin children
/// on their own `CHILD_STACK`) and `process::spawn` (payload ELF children
/// via `procspawn::do_spawn`, and the host stand-in's `std::process`) --
/// takes this lock through `try_spawn_guard` below, and `with_children_blocked`
/// takes the same lock while it sets `SYSSVC_LOADED` and loads
/// `libSceSystemService`. Because every fork and the flag share one
/// lock, the race is closed by construction: no `reboot` can land between
/// the flag read and the fork.
///
/// Merge-not-nest (ITEM-042's open question (a) vs (b)): this is one
/// merged lock, not a nested pair. The alternative was keeping
/// `procspawn::do_spawn`'s own lock for its static child stack and
/// wrapping it with a second, outer flag-gate lock. The merge wins on
/// clarity -- one invariant ("any fork is under this lock, flag read under
/// it too") instead of two with a fixed order -- and on one lock's worth
/// of less footgun potential. The cost is that a builtin spawn (fast,
/// under `wait_ready`'s 5 s cap) and an ELF spawn (~300 ms of ptrace work
/// on 13.60) now wait for each other instead of running in parallel.
/// Acceptable: psshd has one ELF spawn per exec request and one builtin
/// spawn per builtin command, so the overlap is rare. If it becomes a
/// real bottleneck, option (b)'s nested design (outer gate around only
/// the `rfork`, inner lock around `CHILD_STACK`) is a strictly local
/// refinement from here.
///
/// Why the lock even exists (apart from the gate):
///   - `CHILD_STACK` is one static. Without RFMEM each child gets its own
///     copy, so concurrent children are safe if the parent never writes
///     it; that the SDK libc's `rfork_thread` leaves the new stack
///     untouched in the parent is Not checked (FreeBSD's amd64 version
///     only switches `%rsp` in the child; the SDK's build was not read).
///   - The child pulls its descriptors out of the parent's table by number
///     (`rdup`); one spawn at a time keeps that window (pipe, fork, ready)
///     from interleaving with another spawn's.
///   - On the host (`fork`), a concurrent spawn would copy this spawn's
///     status pipe write end into its child and delay this pipe's EOF.
///   - `procspawn::do_spawn` has its own static child stack and ptrace
///     state; serializing with this lock subsumes its old private lock.
///
/// Parent side only; the child never touches it (its copy may be locked).
pub(crate) static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Sticky: set once `libSceSystemService` may be in this process (the
/// `reboot` builtin, `builtins/reboot.rs`), and never cleared. A child
/// started after that library is loaded freezes the whole console when it
/// exits (zsshd 2026-11-01; CLAUDE.md "PS5 SDK rules"), so from then on
/// every spawn through `try_spawn_guard` is refused until psshd restarts,
/// as zsshd's `syssvc_loaded` does. Written only under `SPAWN_LOCK`.
static SYSSVC_LOADED: AtomicBool = AtomicBool::new(false);

/// Lock-free peek at `SYSSVC_LOADED` (best effort). The authoritative
/// read is `try_spawn_guard`'s under-lock check -- a true return here
/// before that call does not prove the flag was still true when the fork
/// ran, and a false return does not prove it stays false. Use only for
/// diagnostics (log lines, test assertions that the flag has not been
/// set yet); never for a gate.
pub fn system_service_loaded() -> bool {
    SYSSVC_LOADED.load(Ordering::SeqCst)
}

/// Why `try_spawn_guard` refused: `libSceSystemService` may be loaded in
/// this process (set by `with_children_blocked`), and a child started
/// after that load freezes the console when it exits. Lasts until psshd
/// restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemServiceLoadedError;

impl std::fmt::Display for SystemServiceLoadedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "refused: reboot loaded libSceSystemService; restart psshd")
    }
}

impl std::error::Error for SystemServiceLoadedError {}

/// RAII hold on `SPAWN_LOCK`: dropping it releases the lock. Carried by
/// the caller across the whole spawn (fork + setup), so no other spawn or
/// `with_children_blocked` runs in between.
pub struct SpawnGuard {
    _inner: MutexGuard<'static, ()>,
}

/// Take the shared spawn gate (ITEM-042). Returns a `SpawnGuard` that
/// holds `SPAWN_LOCK` for the whole spawn, or a `SystemServiceLoadedError`
/// when `libSceSystemService` may be loaded in this process -- read under
/// the lock, so there is no check-then-act race with `reboot`.
///
/// Every psshd fork path goes through this: `spawn_builtin` for builtin
/// children, and `process::spawn` for payload-ELF and host children. The
/// guard must be held through the fork at a minimum; holding it longer
/// (as `spawn_builtin`'s `wait_ready` does) is fine.
pub fn try_spawn_guard() -> Result<SpawnGuard, SystemServiceLoadedError> {
    let guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if SYSSVC_LOADED.load(Ordering::SeqCst) {
        return Err(SystemServiceLoadedError);
    }
    Ok(SpawnGuard { _inner: guard })
}

/// Does this `io::Error` carry the spawn gate's refusal? `process::spawn`
/// wraps `SystemServiceLoadedError` in an `io::Error`; callers that want
/// the specific user-facing message use this to recognize it.
pub fn is_system_service_loaded_err(e: &io::Error) -> bool {
    e.get_ref()
        .map(|inner| inner.is::<SystemServiceLoadedError>())
        .unwrap_or(false)
}

/// Run `f` (the `libSceSystemService` load and call) with child spawns
/// shut out for good: hold `SPAWN_LOCK`, so no child is mid-fork during
/// `f`, and set `SYSSVC_LOADED` first, since even a failed load may leave
/// the library mapped. zsshd `power_request`'s `syssvc_lock` write side.
/// Parent side only.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))] // console reboot only
pub fn with_children_blocked<R>(f: impl FnOnce() -> R) -> R {
    let _guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    SYSSVC_LOADED.store(true, Ordering::SeqCst);
    f()
}

// libc 0.2.191 binds `rfork` but not `rfork_thread` (zsshd docs/rust.md
// "What the `libc` crate exposes (FreeBSD)"); PS5 payload SDK v0.45's
// include/unistd.h declares
// `pid_t rfork_thread(int, void *, int (*)(void *), void *);`, resolved
// against the SDK libc at link time.
#[cfg(target_vendor = "sie")]
extern "C" {
    pub fn rfork_thread(
        flags: c_int,
        stack: *mut c_void,
        func: unsafe extern "C" fn(*mut c_void) -> c_int,
        arg: *mut c_void,
    ) -> libc::pid_t;
}

// ---- child side: no heap, no std lock, no TLS, no panic ---------------

#[inline(always)]
unsafe fn errno() -> c_int {
    // Linux (the CI host-test job) has no __error; FreeBSD, macOS and the
    // PS5 target keep it.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        *libc::__errno_location()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        *libc::__error()
    }
}

/// Write one byte to `fd`, retrying on EINTR. True when the byte went
/// out. Async-signal-safe: only `write(2)` and an errno read; no heap, no
/// lock, no panic.
#[inline(always)]
unsafe fn put_byte(fd: c_int, b: u8) -> bool {
    let buf = [b];
    loop {
        let n = libc::write(fd, buf.as_ptr() as *const c_void, 1);
        if n == 1 {
            return true;
        }
        if n >= 0 || errno() != libc::EINTR {
            return false;
        }
    }
}

/// The builtin's stdout in the child: a raw `libc::write` loop on one
/// descriptor. No buffer, no lock, no allocation; an error is
/// `io::Error::from_raw_os_error` (an inline errno, no heap). Remembers
/// whether any write failed (`failed`), so the child can report lost
/// output even when the builtin ignores the error (#41.5).
pub struct ChildStdout {
    fd: c_int,
    failed: bool,
}

impl ChildStdout {
    pub fn new(fd: c_int) -> Self {
        ChildStdout { fd, failed: false }
    }

    /// True once a write to the descriptor has failed.
    pub fn failed(&self) -> bool {
        self.failed
    }
}

impl io::Write for ChildStdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        loop {
            // SAFETY: `buf` is a live slice; write(2) reads at most its len.
            let n = unsafe { libc::write(self.fd, buf.as_ptr() as *const c_void, buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = unsafe { errno() };
            if e != libc::EINTR {
                self.failed = true;
                return Err(io::Error::from_raw_os_error(e));
            }
        }
    }

    /// Overrides the default `write_all` so the child path is this raw
    /// loop only (no slice index that could panic, no EOF error constant).
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut p = buf.as_ptr();
        let mut left = buf.len();
        while left > 0 {
            // SAFETY: `p..p+left` stays inside `buf`.
            let n = unsafe { libc::write(self.fd, p as *const c_void, left) };
            if n < 0 {
                let e = unsafe { errno() };
                if e == libc::EINTR {
                    continue;
                }
                self.failed = true;
                return Err(io::Error::from_raw_os_error(e));
            }
            if n == 0 {
                self.failed = true;
                return Err(io::Error::from_raw_os_error(libc::EPIPE));
            }
            let n = n as usize;
            p = unsafe { p.add(n) };
            left -= n;
        }
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A builtin's return value as a status byte: 0..=255 as is, anything else
/// 255.
#[inline(always)]
fn status_byte(code: i32) -> u8 {
    if (0..=255).contains(&code) {
        code as u8
    } else {
        255
    }
}

/// Occupy fds 0, 1 and 2 with `/dev/null` (#43): after RFCFDG the child's
/// descriptor table is empty, and `rdup` moves the two it pulls back to
/// fd 3 or above (see `rdup.rs`). Without this fill, a builtin's first
/// `open(2)` gets 0, 1 or 2 -- the kernel hands out the lowest free number -- and
/// any later stray write to stderr (a libc warning, a panic message) in
/// the child lands inside whatever file the builtin opened, e.g. `cp`'s
/// destination. `/dev/null` rather than dup2'ing stdout onto 0/1/2:
/// stdout is the user's SSH stream, and merging stderr into it means a
/// stray warning corrupts the command's output; `/dev/null` drops them.
///
/// Returns 0 on success, -1 on failure. Async-signal-safe: `open(2)`,
/// `dup2(2)` and `close(2)` only (signal-safety(7)); no heap, no lock, no
/// panic.
#[inline(always)]
unsafe fn fill_stdio() -> c_int {
    // A `c"..."` literal is a static NUL-terminated CStr: no heap, no
    // runtime check.
    let n = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
    if n < 0 {
        return -1;
    }
    // dup2(src, dst) is a no-op (returns dst) when src == dst, so an
    // open() that landed on 0 stays, and the two later dup2s build out
    // 1 and 2 from it.
    if libc::dup2(n, 0) < 0 || libc::dup2(n, 1) < 0 || libc::dup2(n, 2) < 0 {
        return -1;
    }
    if n > 2 {
        libc::close(n);
    }
    0
}

/// Put SIGINT, SIGTERM and SIGPIPE back to their default actions in the
/// child, as zsshd's `child_reset_signals` does (zsshd `src/app/shell.c`,
/// `docs/console-testing.md` "How builtin children are made, and why"):
///   - SIGINT/SIGTERM: a child carries the payload's process name, so a
///     deploy's process sweep SIGTERMs it; that must end it, not run a
///     handler the parent installed.
///   - SIGPIPE: Rust std's runtime sets SIG_IGN in the parent; a child
///     writing into a pipe whose reader is gone must end, not loop on
///     EPIPE.
///
/// SIGSEGV/SIGBUS are left alone, as in zsshd: on the console a crashed
/// child is killed by Syscore and a handler in it never runs (zsshd
/// console-testing.md, checked 2026-11-01).
///
/// Async-signal-safe: `signal(3)` only (signal-safety(7)); no heap, no
/// lock, no panic.
#[inline(always)]
unsafe fn child_reset_signals() {
    libc::signal(libc::SIGINT, libc::SIG_DFL);
    libc::signal(libc::SIGTERM, libc::SIG_DFL);
    libc::signal(libc::SIGPIPE, libc::SIG_DFL);
}

/// Child body run by `rfork_thread` on `CHILD_STACK`: reset signals,
/// `budget_set(0)`, `rdup` the status and stdout descriptors, then
/// `child_run`.
///
/// # Safety
/// Only for the child side of a fork: `arg` must be null or point to a
/// live `ChildArgs`. Never returns.
pub unsafe extern "C" fn child_entry(arg: *mut c_void) -> c_int {
    // First, as in zsshd's child_entry: before anything that could block
    // or write.
    child_reset_signals();

    if arg.is_null() {
        libc::_exit(STATUS_NO_ARG);
    }
    let a = &*(arg as *const ChildArgs);

    // Console per-process accounting: reset first (CLAUDE.md
    // "Child-process scheme"). A raw syscall, see budget.rs.
    if budget::budget_set(0).is_err() {
        libc::_exit(STATUS_BUDGET_FAILED as c_int);
    }

    // RFCFDG left the table empty: pull in the two descriptors the parent
    // chose. rdup.rs moves each to >= 3 (F_DUPFD) and closes the original.
    let st = rdup::rdup(a.ppid, a.status_fd);
    if st < 0 {
        libc::_exit(STATUS_RDUP_STATUS_FAILED as c_int);
    }
    let out = rdup::rdup(a.ppid, a.stdout_fd);
    if out < 0 {
        let _ = put_byte(st, STATUS_RDUP_STDOUT_FAILED);
        libc::_exit(STATUS_RDUP_STDOUT_FAILED as c_int);
    }

    // #43: pin fds 0/1/2 to /dev/null so a builtin's first open(2) never
    // lands on them and stray writes to stderr never corrupt a builtin's
    // output file.
    if fill_stdio() < 0 {
        let _ = put_byte(st, STATUS_STDIO_FILL_FAILED);
        libc::_exit(STATUS_STDIO_FILL_FAILED as c_int);
    }

    child_run(st, out, a.builtin, a.args_ptr, a.args_len)
}

/// Second half of the child body, split out so the host tests can run it
/// in a plain `fork` child with real descriptors: ready byte, builtin,
/// status byte, `_exit(status)`.
///
/// #41.5: when the ready byte cannot be written (pipe space exhausted:
/// the write fails with ENOMEM), the parent will report a failed start,
/// so the builtin must not run: `_exit(STATUS_READY_WRITE_FAILED)` first
/// (audit F7). When a write to stdout failed, output was lost: the
/// status is `STATUS_STDOUT_WRITE_FAILED`, never the builtin's 0. The
/// exit code carries the same value, for a parent that gets no status
/// byte.
///
/// # Safety
/// Child side only. `args_ptr`/`args_len` must describe a live slice
/// (`args_ptr` non-null and aligned even when `args_len` is 0).
unsafe fn child_run(
    st: c_int,
    out: c_int,
    builtin: BuiltinFn,
    args_ptr: *const &'static str,
    args_len: usize,
) -> ! {
    if !put_byte(st, READY_BYTE) {
        libc::_exit(STATUS_READY_WRITE_FAILED as c_int);
    }
    let args = core::slice::from_raw_parts(args_ptr, args_len);
    let mut w = ChildStdout::new(out);
    let code = builtin(&mut w, args);
    let b = if w.failed() { STATUS_STDOUT_WRITE_FAILED } else { status_byte(code) };
    let _ = put_byte(st, b);
    libc::_exit(b as c_int);
}

// ---- parent side (std is fine here) ----------------------------------

/// Why `spawn_builtin` failed.
#[derive(Debug, PartialEq, Eq)]
pub enum SpawnError {
    /// A pipe could not be made, or a fresh one could not carry a byte
    /// (`process::checked_pipe`; ENOMEM there is pipe space exhausted).
    Pipe(PipeError),
    /// `rfork_thread` / `fork` failed (errno).
    Fork(i32),
    /// The child reported an error before its ready byte: the byte it sent
    /// in place of `READY_BYTE`, or its exit code (`STATUS_*`).
    ChildFailed(i32),
    /// The child ended before its ready byte with no code (killed by a
    /// signal on the host; on the console a crash reads as exit 0).
    NoReady,
    /// No ready byte within `READY_TIMEOUT_MS`; the child was killed.
    ReadyTimeout,
    /// Refused, no fork made: `libSceSystemService` may be loaded in this
    /// process (`reboot` ran), so a child would freeze the console when it
    /// exits. Lasts until psshd restarts (`SYSSVC_LOADED`).
    SystemServiceLoaded,
    /// `run_builtin` only: the builtin ran, but a write to its stdout
    /// failed (`STATUS_STDOUT_WRITE_FAILED`), so output was lost (#41.5).
    OutputLost,
    /// `run_builtin` only: reading the child's stdout failed (errno), so
    /// output may be lost (#41.5).
    OutputRead(i32),
}

impl std::fmt::Display for SpawnError {
    /// One line for the client's stderr (#41.5): why the command did not
    /// run, or why its output is incomplete.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SpawnError::Pipe(p) => write!(f, "cannot start child: {}", p),
            SpawnError::Fork(e) => write!(
                f,
                "cannot start child: fork failed: {}",
                io::Error::from_raw_os_error(*e)
            ),
            SpawnError::ChildFailed(c) => match u8::try_from(*c) {
                Ok(STATUS_READY_WRITE_FAILED) => write!(
                    f,
                    "cannot start child: it could not send its ready byte \
                     (pipe write failed; pipe space exhausted?); the command did not run"
                ),
                Ok(STATUS_BUDGET_FAILED) => write!(f, "cannot start child: budget_set failed"),
                Ok(STATUS_RDUP_STATUS_FAILED) => {
                    write!(f, "cannot start child: rdup of its status descriptor failed")
                }
                Ok(STATUS_RDUP_STDOUT_FAILED) => {
                    write!(f, "cannot start child: rdup of its stdout descriptor failed")
                }
                Ok(STATUS_STDIO_FILL_FAILED) => {
                    write!(f, "cannot start child: /dev/null fill of fds 0/1/2 failed")
                }
                _ => write!(f, "cannot start child: child error {}", c),
            },
            SpawnError::NoReady => write!(f, "cannot start child: it ended before it was ready"),
            SpawnError::ReadyTimeout => write!(
                f,
                "cannot start child: not ready within {} ms",
                READY_TIMEOUT_MS
            ),
            SpawnError::SystemServiceLoaded => {
                write!(f, "refused: reboot loaded libSceSystemService; restart psshd")
            }
            SpawnError::OutputLost => write!(
                f,
                "output lost: the command could not write its stdout \
                 (pipe write failed; pipe space exhausted?)"
            ),
            SpawnError::OutputRead(e) => write!(
                f,
                "output lost: reading the command's stdout failed: {}",
                io::Error::from_raw_os_error(*e)
            ),
        }
    }
}

/// A started child: its pid and the parent's read end of its ready/status
/// pipe. Hand it to `reap`; dropping it un-reaped closes the pipe but
/// leaves the child to become a zombie.
#[derive(Debug)]
pub struct Child {
    pid: libc::pid_t,
    status_r: OwnedFd,
}

/// How a child ended, as `reap` saw it.
#[derive(Debug, PartialEq, Eq)]
pub enum Reaped {
    /// The child sent a status byte and was reaped: its exit status.
    Ok(i32),
    /// The child was reaped without sending a status byte: it crashed (on
    /// the console a crash reaches the parent as `exited 0`). Surface as
    /// exit 139.
    Crashed,
    /// The deadline passed first; the child was sent SIGKILL.
    Timeout,
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(-1)
}

/// `poll` `fd` for input for up to `ms`. True when readable (or at EOF).
fn readable_within(fd: c_int, ms: u64) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    let ms = ms.min(c_int::MAX as u64) as c_int;
    // SAFETY: one live pollfd.
    let r = unsafe { libc::poll(&mut p, 1, ms) };
    r > 0
}

/// Read one byte: `Some(Some(b))`, `Some(None)` at EOF, `None` on error.
fn read_byte(fd: c_int) -> Option<Option<u8>> {
    let mut b = [0u8; 1];
    loop {
        // SAFETY: one-byte live buffer.
        let n = unsafe { libc::read(fd, b.as_mut_ptr() as *mut c_void, 1) };
        if n == 1 {
            return Some(Some(b[0]));
        }
        if n == 0 {
            return Some(None);
        }
        if last_errno() != libc::EINTR {
            return None;
        }
    }
}

/// One `waitpid(WNOHANG)`: `Some(status)` once `pid` is reaped (or gone).
fn try_wait(pid: libc::pid_t) -> Option<Option<c_int>> {
    let mut status: c_int = 0;
    // Through `emul::waitpid`: under `ps5-emul` a fault death reads as the
    // console's `exited 0` (ITEM-215); otherwise plain `waitpid`.
    let w = super::emul::waitpid(pid, &mut status, libc::WNOHANG);
    if w == pid {
        return Some(Some(status));
    }
    if w < 0 && last_errno() != libc::EINTR {
        // ECHILD: nothing left to reap.
        return Some(None);
    }
    None
}

/// SIGKILL `pid` and try to reap it for `KILL_REAP_MS`, so a timed-out
/// child does not stay a zombie when the kernel lets it go.
fn kill_and_reap(pid: libc::pid_t) {
    // SAFETY: plain syscall.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let end = Instant::now() + Duration::from_millis(KILL_REAP_MS);
    while try_wait(pid).is_none() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(POLL_STEP_MS));
    }
}

/// Wait (bounded) for the child's first byte on `st_r`.
fn wait_ready(pid: libc::pid_t, st_r: c_int, timeout_ms: u32) -> Result<(), SpawnError> {
    let end = Instant::now() + Duration::from_millis(timeout_ms as u64);
    loop {
        if readable_within(st_r, POLL_STEP_MS) {
            match read_byte(st_r) {
                Some(Some(READY_BYTE)) => return Ok(()),
                Some(Some(code)) => {
                    kill_and_reap(pid);
                    return Err(SpawnError::ChildFailed(code as i32));
                }
                // EOF or a read error: no ready byte is coming.
                Some(None) | None => {
                    kill_and_reap(pid);
                    return Err(SpawnError::NoReady);
                }
            }
        }
        // The parent still holds the pipe's write end, so a child that died
        // before its ready byte gives no EOF: look for it with waitpid.
        match try_wait(pid) {
            Some(Some(s)) if libc::WIFEXITED(s) && libc::WEXITSTATUS(s) != 0 => {
                return Err(SpawnError::ChildFailed(libc::WEXITSTATUS(s)));
            }
            Some(_) => return Err(SpawnError::NoReady),
            None => {}
        }
        if Instant::now() >= end {
            kill_and_reap(pid);
            return Err(SpawnError::ReadyTimeout);
        }
    }
}

/// Start `builtin(args)` in a child whose stdout is `stdout_fd` (a
/// descriptor in this process's table, e.g. a pipe's write end). Returns
/// once the child has sent its ready byte, i.e. once it holds its own
/// copies of its descriptors: the caller may then close `stdout_fd`. Read
/// the output to EOF, then `reap` the child.
///
/// Every byte the child touches -- `args`, the strings it points at, the
/// `ChildArgs` -- is built here before the fork; the child's writes go
/// through `ChildStdout`'s raw `write` loop. Blocks up to
/// `READY_TIMEOUT_MS` (call it off the async runtime's worker threads).
/// Serialized by the shared `SPAWN_LOCK` through `try_spawn_guard` (see
/// there). Refused for good once `libSceSystemService` may be loaded
/// (`SYSSVC_LOADED`).
pub fn spawn_builtin(
    stdout_fd: c_int,
    builtin: BuiltinFn,
    args: &[&str],
) -> Result<Child, SpawnError> {
    // ITEM-042: the one shared gate reads the flag under `SPAWN_LOCK`
    // and holds that lock for the rest of the spawn.
    let _guard = try_spawn_guard().map_err(|_| SpawnError::SystemServiceLoaded)?;

    // Checked (#41.5): a pipe that cannot carry the ready byte is a
    // start error here, before any fork.
    let (r, w) = checked_pipe().map_err(SpawnError::Pipe)?;
    // SAFETY: checked_pipe just returned these two fresh descriptors.
    let (st_r, st_w) = unsafe { (OwnedFd::from_raw_fd(r), OwnedFd::from_raw_fd(w)) };

    // The child only reads these during this call (the parent's frame
    // outlives the child's use of its copy), so 'static is a formality.
    // The cast only erases the lifetime, which clippy cannot see.
    #[allow(clippy::unnecessary_cast)] // lifetime erasure to 'static; not a no-op
    let args_ptr = args.as_ptr() as *const &'static str;
    let mut a = ChildArgs {
        // SAFETY: plain syscall.
        ppid: unsafe { libc::getpid() },
        status_fd: st_w.as_raw_fd(),
        stdout_fd,
        builtin,
        args_ptr,
        args_len: args.len(),
    };
    let argp = &mut a as *mut ChildArgs as *mut c_void;

    let pid = fork_child(argp);
    if pid < 0 {
        return Err(SpawnError::Fork(last_errno()));
    }

    let r = wait_ready(pid, st_r.as_raw_fd(), READY_TIMEOUT_MS);
    // The child holds its own copy now (or is gone): drop the parent's
    // write end so the pipe EOFs when the child exits.
    drop(st_w);
    r.map(|()| Child { pid, status_r: st_r })
}

#[cfg(target_vendor = "sie")]
fn fork_child(argp: *mut c_void) -> libc::pid_t {
    // SAFETY: CHILD_STACK is serialized by SPAWN_LOCK; child_entry obeys
    // the fork-safety rules; argp points at a ChildArgs on our stack.
    unsafe { rfork_thread(RFPROC | RFCFDG, child_stack_top(), child_entry, argp) }
}

/// Host: a plain `fork` (as zsshd's host build does), then the same
/// `child_entry`. The host `budget_set` stub fails, so a host child always
/// exits `STATUS_BUDGET_FAILED` before its ready byte.
#[cfg(not(target_vendor = "sie"))]
fn fork_child(argp: *mut c_void) -> libc::pid_t {
    // SAFETY: the child calls only child_entry, which never returns.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe { child_entry(argp) };
    }
    pid
}

/// Collect `child`: its status byte, then the process, bounded by
/// `deadline_ms` overall (`WNOHANG` polling, never a blocking wait). Call
/// after the child's stdout reached EOF, so a child blocked on a full
/// stdout pipe is not mistaken for a hung one.
pub fn reap(child: Child, deadline_ms: u32) -> Reaped {
    let end = Instant::now() + Duration::from_millis(deadline_ms as u64);
    let fd = child.status_r.as_raw_fd();

    // 1. The status byte, or EOF (the child's end closes when it exits).
    let mut status: Option<u8> = None;
    loop {
        if readable_within(fd, POLL_STEP_MS) {
            if let Some(Some(b)) = read_byte(fd) {
                status = Some(b);
            }
            break;
        }
        if Instant::now() >= end {
            kill_and_reap(child.pid);
            return Reaped::Timeout;
        }
    }

    // 2. The process. With no status byte, a non-zero `_exit` code is
    //    still the child's own report (its status write failed too, e.g.
    //    `STATUS_STDOUT_WRITE_FAILED` with pipe space exhausted, #41.5);
    //    only a signal or an exit 0 (the console's crash shape) is a crash.
    loop {
        if let Some(w) = try_wait(child.pid) {
            return match (status, w) {
                (Some(b), _) => Reaped::Ok(b as i32),
                (None, Some(s)) if libc::WIFEXITED(s) && libc::WEXITSTATUS(s) != 0 => {
                    Reaped::Ok(libc::WEXITSTATUS(s))
                }
                (None, _) => Reaped::Crashed,
            };
        }
        if Instant::now() >= end {
            kill_and_reap(child.pid);
            return Reaped::Timeout;
        }
        std::thread::sleep(Duration::from_millis(POLL_STEP_MS));
    }
}

/// How long `run_builtin` reads a child's stdout before giving up on EOF
/// and handing the child to `reap` (which then times it out and kills it).
/// Keeps a builtin that never closes its stdout from pinning the caller's
/// thread.
pub const OUTPUT_TIMEOUT_MS: u64 = 10_000;
/// `reap` deadline once stdout reached EOF (#4.4).
pub const REAP_DEADLINE_MS: u32 = 5000;
/// Size of `run_builtin`'s read buffer, and so the largest chunk it hands to
/// `on_chunk`.
pub const READ_CHUNK: usize = 4096;

/// How long `run_builtin_limited` reads a child's stdout (ITEM-160).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputLimit {
    /// Until EOF or this long, then `reap` (which kills a child still
    /// running after `REAP_DEADLINE_MS`). `run_builtin` uses
    /// `OUTPUT_TIMEOUT_MS`.
    Capped(Duration),
    /// Until EOF, or until the caller says stop (`on_chunk` returns false,
    /// or `stop()` returns true); the child is then killed at once. For a
    /// source that never ends (`cat /dev/klog`), read as long as the
    /// client wants it.
    UntilStopped,
}

/// The console's kernel log device: `cat` of it never reaches EOF.
pub const KLOG_PATH: &str = "/dev/klog";

/// The output limit for builtin `cmd args` (ITEM-160): `UntilStopped` for
/// `cat` with `/dev/klog` among its arguments, `Capped(OUTPUT_TIMEOUT_MS)`
/// for everything else -- also for any word holding a `;`: a `;` line is a
/// sequence (#159, `builtins::split_sequence`), whose later commands an
/// endless `cat` would never let run, and whose `;` and later words it
/// would read as file names.
pub fn output_limit(cmd: &str, args: &[&str]) -> OutputLimit {
    let sequence = cmd.contains(';') || args.iter().any(|a| a.contains(';'));
    if cmd == "cat" && args.contains(&KLOG_PATH) && !sequence {
        OutputLimit::UntilStopped
    } else {
        OutputLimit::Capped(Duration::from_millis(OUTPUT_TIMEOUT_MS))
    }
}

/// Why `pump` stopped reading.
#[derive(Debug, PartialEq, Eq)]
enum Pumped {
    /// The child's stdout reached EOF.
    Eof,
    /// `OutputLimit::Capped`'s time ran out.
    Deadline,
    /// `OutputLimit::UntilStopped` and the caller said stop.
    Stopped,
    /// A read failed (errno): no more output is coming, and some may be
    /// lost.
    ReadErr(i32),
}

/// Read `fd` in chunks of up to `READ_CHUNK` bytes, each handed to
/// `on_chunk`, until EOF, a read error, or `limit` says to stop. Under
/// `Capped` the return of `on_chunk` is ignored (keep draining so the
/// child can be reaped, as before ITEM-160) and `stop` is not read.
/// Returns why it stopped and the byte count.
fn pump(
    fd: c_int,
    limit: OutputLimit,
    on_chunk: &mut dyn FnMut(&[u8]) -> bool,
    stop: &dyn Fn() -> bool,
) -> (Pumped, usize) {
    let end = match limit {
        OutputLimit::Capped(d) => Some(Instant::now() + d),
        OutputLimit::UntilStopped => None,
    };
    let mut buf = [0u8; READ_CHUNK];
    let mut total = 0usize;
    loop {
        match end {
            Some(end) if Instant::now() >= end => return (Pumped::Deadline, total),
            None if stop() => return (Pumped::Stopped, total),
            _ => {}
        }
        if !readable_within(fd, POLL_STEP_MS) {
            continue;
        }
        // SAFETY: `buf` is a live READ_CHUNK-byte buffer.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, READ_CHUNK) };
        if n > 0 {
            let n = n as usize;
            total += n;
            if !on_chunk(&buf[..n]) && end.is_none() {
                return (Pumped::Stopped, total);
            }
        } else if n == 0 {
            return (Pumped::Eof, total);
        } else {
            let e = last_errno();
            if e != libc::EINTR {
                return (Pumped::ReadErr(e), total);
            }
        }
    }
}

/// Run `builtin(args)` in a child and collect it: make the child's stdout
/// pipe, `spawn_builtin`, close the parent's write end, read the output in
/// chunks of up to `READ_CHUNK` bytes (each handed to `on_chunk` as it
/// arrives) until EOF or `OUTPUT_TIMEOUT_MS`, then `reap` with
/// `REAP_DEADLINE_MS`. Returns how the child ended and the stdout byte
/// count. Blocks (call it off the async runtime's worker threads). Both
/// stdout descriptors are closed on every path.
///
/// On the host the out pipe is not CLOEXEC and is made outside
/// `SPAWN_LOCK`, so a concurrent host spawn's `fork` child may hold a copy
/// of its write end until that child exits (delaying this EOF, never
/// losing data). On the console RFCFDG gives children an empty table.
pub fn run_builtin(
    builtin: BuiltinFn,
    args: &[&str],
    on_chunk: &mut dyn FnMut(&[u8]),
) -> Result<(Reaped, usize), SpawnError> {
    run_builtin_limited(
        builtin,
        args,
        OutputLimit::Capped(Duration::from_millis(OUTPUT_TIMEOUT_MS)),
        &mut |chunk: &[u8]| {
            on_chunk(chunk);
            true
        },
        &|| false,
    )
}

/// `run_builtin` with the read limit chosen by the caller (ITEM-160).
/// Under `UntilStopped`, a false from `on_chunk` or a true from `stop`
/// (polled every `POLL_STEP_MS`) ends the read; the child is then
/// SIGKILLed and reaped at once and the result is `Reaped::Timeout` (exit
/// 124, never a success). `stop` must be cheap (an atomic load).
pub fn run_builtin_limited(
    builtin: BuiltinFn,
    args: &[&str],
    limit: OutputLimit,
    on_chunk: &mut dyn FnMut(&[u8]) -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<(Reaped, usize), SpawnError> {
    // Checked (#41.5): a stdout pipe that cannot carry bytes (pipe space
    // exhausted) would turn the output into an empty success.
    let (r, w) = checked_pipe().map_err(SpawnError::Pipe)?;
    // SAFETY: checked_pipe just returned these two fresh descriptors.
    let (out_r, out_w) = unsafe { (OwnedFd::from_raw_fd(r), OwnedFd::from_raw_fd(w)) };

    let spawned = spawn_builtin(out_w.as_raw_fd(), builtin, args);
    // The child holds its own copy now (or is gone): without the parent's
    // write end, the pipe EOFs when the child exits.
    drop(out_w);
    let child = spawned?;
    collect(child, out_r, limit, on_chunk, stop)
}

/// `run_builtin_limited`'s second half, once the child runs: read its
/// stdout per `limit`, close it, then end the child -- killed and reaped
/// at once when the caller stopped the read, else `reap`ed.
fn collect(
    child: Child,
    out_r: OwnedFd,
    limit: OutputLimit,
    on_chunk: &mut dyn FnMut(&[u8]) -> bool,
    stop: &dyn Fn() -> bool,
) -> Result<(Reaped, usize), SpawnError> {
    let (how, total) = pump(out_r.as_raw_fd(), limit, on_chunk, stop);
    drop(out_r);

    match how {
        Pumped::Stopped => {
            kill_and_reap(child.pid);
            Ok((Reaped::Timeout, total))
        }
        Pumped::ReadErr(e) => output_outcome(reap(child, REAP_DEADLINE_MS), total, Some(e)),
        Pumped::Eof | Pumped::Deadline => {
            output_outcome(reap(child, REAP_DEADLINE_MS), total, None)
        }
    }
}

/// `run_builtin`'s result once the child is reaped (#41.5): lost output
/// is an error, never a success. The child's `STATUS_STDOUT_WRITE_FAILED`
/// becomes `OutputLost`, a failed read of its stdout `OutputRead`; every
/// other outcome passes through.
fn output_outcome(
    reaped: Reaped,
    total: usize,
    read_err: Option<i32>,
) -> Result<(Reaped, usize), SpawnError> {
    if reaped == Reaped::Ok(STATUS_STDOUT_WRITE_FAILED as i32) {
        return Err(SpawnError::OutputLost);
    }
    if let Some(e) = read_err {
        return Err(SpawnError::OutputRead(e));
    }
    Ok((reaped, total))
}

/// The exit status to report to an SSH client for a `run_builtin` result:
/// the builtin's own status, 139 for a crash (128 + SIGSEGV, as a shell
/// reports it), 124 for a timeout (as `timeout(1)` does), 126 when the
/// child could not be started or its output was lost (#41.5; the caller
/// sends the `SpawnError`'s text to the client's stderr).
pub fn exit_code(r: &Result<(Reaped, usize), SpawnError>) -> u32 {
    match r {
        Ok((Reaped::Ok(code), _)) => (*code).clamp(0, 255) as u32,
        Ok((Reaped::Crashed, _)) => 139,
        Ok((Reaped::Timeout, _)) => 124,
        Err(_) => 126,
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    // super::super is psshd's `platform` (or host-tests' crate root).
    use super::super::builtins::do_echo;
    // Not in the maintenance build (ITEM-161), so neither is its test.
    #[cfg(not(feature = "maint"))]
    use super::super::builtins::do_crash;
    use super::super::process::PipeStage;

    fn pipe() -> (c_int, c_int) {
        let mut fds = [0 as c_int; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        (fds[0], fds[1])
    }

    fn read_all(fd: c_int) -> Vec<u8> {
        let mut v = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            v.extend_from_slice(&buf[..n as usize]);
        }
        unsafe { libc::close(fd) };
        v
    }

    /// Fork a host child that runs `f` and then `_exit(code)` (if `f`
    /// returns).
    fn fork_with(f: impl FnOnce(), code: c_int) -> libc::pid_t {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            f();
            unsafe { libc::_exit(code) };
        }
        pid
    }

    fn child_from(pid: libc::pid_t, st_r: c_int) -> Child {
        Child { pid, status_r: unsafe { OwnedFd::from_raw_fd(st_r) } }
    }

    #[test]
    fn stack_layout() {
        let top = child_stack_top() as usize;
        assert_eq!(top % 16, 0);
        let base = core::ptr::addr_of!(CHILD_STACK) as usize;
        assert_eq!(top - base, CHILD_STACK_SIZE);
    }

    #[test]
    fn status_byte_clamps() {
        assert_eq!(status_byte(0), 0);
        assert_eq!(status_byte(255), 255);
        assert_eq!(status_byte(256), 255);
        assert_eq!(status_byte(-1), 255);
    }

    /// The second half of the real child body in a forked host child:
    /// ready byte, echo's output on the stdout pipe, status byte 0, exit 0;
    /// `reap` reads it as `Ok(0)`.
    #[test]
    fn child_run_echo_then_reap_ok() {
        let (st_r, st_w) = pipe();
        let (out_r, out_w) = pipe();
        let args: [&'static str; 2] = ["hello", "world"];
        let pid = fork_with(
            || unsafe { child_run(st_w, out_w, do_echo, args.as_ptr(), args.len()) },
            99,
        );
        unsafe {
            libc::close(st_w);
            libc::close(out_w);
        }
        assert_eq!(read_byte(st_r), Some(Some(READY_BYTE)));
        assert_eq!(read_all(out_r), b"hello world\n");
        assert_eq!(reap(child_from(pid, st_r), 5000), Reaped::Ok(0));
    }

    /// `do_crash` through the real child body in a forked host child: the
    /// child dies of SIGSEGV after its ready byte, with no status byte, and
    /// `reap` reports `Crashed` while the test process survives.
    #[cfg(not(feature = "maint"))]
    #[test]
    fn child_run_crash_then_reap_crashed() {
        let (st_r, st_w) = pipe();
        let (out_r, out_w) = pipe();
        let args: [&'static str; 0] = [];
        let pid = fork_with(
            || unsafe {
                // No core file / crash report for the intentional fault.
                let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                libc::setrlimit(libc::RLIMIT_CORE, &lim);
                child_run(st_w, out_w, do_crash, args.as_ptr(), 0)
            },
            99,
        );
        unsafe {
            libc::close(st_w);
            libc::close(out_w);
        }
        assert_eq!(read_byte(st_r), Some(Some(READY_BYTE)));
        assert_eq!(read_all(out_r), b"");
        assert_eq!(reap(child_from(pid, st_r), 5000), Reaped::Crashed);
    }

    /// ITEM-215 `ps5-emul`: a builtin that crashes through the real child
    /// body is reaped the console's way, as a clean `exited 0` (no
    /// WIFSIGNALED to lean on), so the parent can find the crash only from
    /// the missing status byte. Fails without the `emul::waitpid` mapping
    /// (the host then reports WIFSIGNALED/SIGSEGV).
    #[cfg(all(feature = "ps5-emul", not(feature = "maint")))]
    #[test]
    fn emul_crashed_builtin_reads_exit0_and_reap_finds_missing_status_byte() {
        let crash_child = || {
            let (st_r, st_w) = pipe();
            let (out_r, out_w) = pipe();
            let args: [&'static str; 0] = [];
            let pid = fork_with(
                || unsafe {
                    let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                    libc::setrlimit(libc::RLIMIT_CORE, &lim);
                    child_run(st_w, out_w, do_crash, args.as_ptr(), 0)
                },
                99,
            );
            unsafe {
                libc::close(st_w);
                libc::close(out_w);
            }
            assert_eq!(read_byte(st_r), Some(Some(READY_BYTE)));
            assert_eq!(read_all(out_r), b"");
            (pid, st_r)
        };

        // 1. What the shared wait decode hands the parent: the console's
        //    crash shape, indistinguishable from `_exit(0)`, and no status
        //    byte after the ready byte.
        let (pid, st_r) = crash_child();
        let end = Instant::now() + Duration::from_millis(5000);
        let raw = loop {
            if let Some(w) = try_wait(pid) {
                break w.expect("child reaped");
            }
            assert!(Instant::now() < end, "crashed child not reaped in 5 s");
            std::thread::sleep(Duration::from_millis(POLL_STEP_MS));
        };
        assert!(
            libc::WIFEXITED(raw) && libc::WEXITSTATUS(raw) == 0 && !libc::WIFSIGNALED(raw),
            "console shape expected (exited 0), got raw wait status {raw:#x}"
        );
        assert_eq!(read_byte(st_r), Some(None), "no status byte after the crash");
        unsafe { libc::close(st_r) };

        // 2. `reap` on the same shape: `Crashed`, from the missing byte.
        let (pid, st_r) = crash_child();
        assert_eq!(reap(child_from(pid, st_r), 5000), Reaped::Crashed);
    }

    /// A child that exits 0 without a status byte is the console's crash
    /// shape: `Crashed`.
    #[test]
    fn reap_without_status_byte_is_crashed() {
        let (st_r, st_w) = pipe();
        let pid = fork_with(|| {}, 0);
        unsafe { libc::close(st_w) };
        assert_eq!(reap(child_from(pid, st_r), 5000), Reaped::Crashed);
    }

    /// A child killed by a signal (the host's crash shape) is `Crashed` too.
    #[test]
    fn reap_signalled_child_is_crashed() {
        let (st_r, st_w) = pipe();
        let pid = fork_with(|| unsafe { libc::raise(libc::SIGKILL); }, 0);
        unsafe { libc::close(st_w) };
        assert_eq!(reap(child_from(pid, st_r), 5000), Reaped::Crashed);
    }

    /// A hung child: `reap` returns `Timeout` near its deadline (bounded,
    /// not a blocking wait) and kills the child.
    #[test]
    fn reap_hung_child_times_out() {
        let (st_r, st_w) = pipe();
        let pid = fork_with(|| loop { unsafe { libc::pause() }; }, 0);
        unsafe { libc::close(st_w) };
        let t = Instant::now();
        assert_eq!(reap(child_from(pid, st_r), 200), Reaped::Timeout);
        assert!(t.elapsed() < Duration::from_millis(2000));
        // kill_and_reap collected it: nothing left to wait for.
        let mut s: c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut s, libc::WNOHANG) }, -1);
    }

    /// The full host spawn path: fork + the real `child_entry`. The host
    /// `budget_set` stub fails, so the child exits 101 before its ready
    /// byte and `spawn_builtin` reports it without hanging.
    #[test]
    fn spawn_builtin_host_reports_budget_failure() {
        let (out_r, out_w) = pipe();
        let t = Instant::now();
        let r = spawn_builtin(out_w, do_echo, &["hello"]);
        assert_eq!(r.unwrap_err(), SpawnError::ChildFailed(STATUS_BUDGET_FAILED as i32));
        assert!(t.elapsed() < Duration::from_millis(READY_TIMEOUT_MS as u64));
        unsafe {
            libc::close(out_w);
            libc::close(out_r);
        }
    }

    /// `run_builtin` on the host: the child fails `budget_set` before its
    /// ready byte, so the run is a `SpawnError` (reported to the client as
    /// 126) with no output, and it returns promptly.
    #[test]
    fn run_builtin_host_reports_spawn_error_as_126() {
        let mut chunks = 0usize;
        let t = Instant::now();
        let r = run_builtin(do_echo, &["hello"], &mut |_c: &[u8]| chunks += 1);
        assert_eq!(
            r.as_ref().unwrap_err(),
            &SpawnError::ChildFailed(STATUS_BUDGET_FAILED as i32)
        );
        assert_eq!(chunks, 0);
        assert_eq!(exit_code(&r), 126);
        assert!(t.elapsed() < Duration::from_millis(READY_TIMEOUT_MS as u64));
    }

    /// #41.5 (d), audit F7: the ready byte cannot be written (here the
    /// child's status fd is a pipe's read end, so write(2) fails with
    /// EBADF; on an exhausted console ENOMEM). The builtin must not run:
    /// nothing reaches stdout, and the child exits
    /// `STATUS_READY_WRITE_FAILED`, which `wait_ready` reports as a start
    /// error (126 with a message), not a success.
    #[test]
    fn ready_write_failure_skips_builtin_and_fails_start() {
        let (st_r, st_w) = pipe();
        let (out_r, out_w) = pipe();
        let args: [&'static str; 1] = ["side-effect"];
        // The child gets the read end as its "status" fd.
        let pid = fork_with(
            || unsafe { child_run(st_r, out_w, do_echo, args.as_ptr(), args.len()) },
            99,
        );
        unsafe { libc::close(out_w) };
        // The parent keeps st_w open, as spawn_builtin does: no EOF, so
        // wait_ready learns of the failure from the exit code.
        let r = wait_ready(pid, st_r, READY_TIMEOUT_MS);
        let e = r.unwrap_err();
        assert_eq!(e, SpawnError::ChildFailed(STATUS_READY_WRITE_FAILED as i32));
        assert_eq!(read_all(out_r), b"", "builtin ran despite the failed ready byte");
        let msg = e.to_string();
        let res: Result<(Reaped, usize), SpawnError> = Err(e);
        assert_eq!(exit_code(&res), 126);
        assert!(msg.contains("ready byte") && msg.contains("did not run"), "{msg}");
        unsafe {
            libc::close(st_r);
            libc::close(st_w);
        }
    }

    /// #41.5 (c): a stdout write error in the child (stdout is a pipe's
    /// read end: EBADF) makes the child's status `STATUS_STDOUT_WRITE_FAILED`
    /// though echo itself would return 0; `run_builtin`'s outcome maps it to
    /// `OutputLost` -> 126 with a message.
    #[test]
    fn stdout_write_failure_is_non_zero_and_output_lost() {
        let (st_r, st_w) = pipe();
        let (out_r, out_w) = pipe();
        let args: [&'static str; 1] = ["lost"];
        let pid = fork_with(
            || unsafe { child_run(st_w, out_r, do_echo, args.as_ptr(), args.len()) },
            99,
        );
        unsafe {
            libc::close(st_w);
            libc::close(out_w);
        }
        assert_eq!(read_byte(st_r), Some(Some(READY_BYTE)));
        let reaped = reap(child_from(pid, st_r), 5000);
        assert_eq!(reaped, Reaped::Ok(STATUS_STDOUT_WRITE_FAILED as i32));
        let res = output_outcome(reaped, 0, None);
        assert_eq!(res, Err(SpawnError::OutputLost));
        assert_eq!(exit_code(&res), 126);
        assert!(res.unwrap_err().to_string().starts_with("output lost"));
        unsafe { libc::close(out_r) };
    }

    /// The exhaustion shape where the status byte is lost too: the child
    /// `_exit`s with a non-zero code and no status byte. `reap` reports
    /// the code, not `Crashed`, and the lost-output code stays an error.
    #[test]
    fn reap_without_status_byte_keeps_non_zero_exit_code() {
        let (st_r, st_w) = pipe();
        let pid = fork_with(|| {}, STATUS_STDOUT_WRITE_FAILED as c_int);
        unsafe { libc::close(st_w) };
        let reaped = reap(child_from(pid, st_r), 5000);
        assert_eq!(reaped, Reaped::Ok(STATUS_STDOUT_WRITE_FAILED as i32));
        assert_eq!(output_outcome(reaped, 0, None), Err(SpawnError::OutputLost));
    }

    /// A read error on the child's stdout is lost output, not a success;
    /// a clean run passes through unchanged.
    #[test]
    fn output_outcome_maps_read_error_and_passes_success() {
        assert_eq!(
            output_outcome(Reaped::Ok(0), 3, Some(libc::EIO)),
            Err(SpawnError::OutputRead(libc::EIO))
        );
        assert_eq!(output_outcome(Reaped::Ok(0), 3, None), Ok((Reaped::Ok(0), 3)));
        assert_eq!(output_outcome(Reaped::Ok(1), 0, None), Ok((Reaped::Ok(1), 0)));
    }

    /// #41.5 (a): a pipe that cannot be made, or cannot carry bytes, is a
    /// start error with a message naming the cause, and 126.
    #[test]
    fn pipe_failure_is_126_with_message() {
        let e = SpawnError::Pipe(PipeError { stage: PipeStage::Write, errno: libc::ENOMEM });
        assert_eq!(
            e.to_string(),
            "cannot start child: pipe space exhausted (ENOMEM on first write)"
        );
        assert_eq!(exit_code(&Err(e)), 126);
        let e = SpawnError::Pipe(PipeError { stage: PipeStage::Create, errno: libc::EMFILE });
        assert!(e.to_string().starts_with("cannot start child: pipe() failed: "), "{e}");
        assert_eq!(exit_code(&Err(e)), 126);
        let e = SpawnError::Pipe(PipeError { stage: PipeStage::Read, errno: 0 });
        assert!(e.to_string().contains("saw EOF"), "{e}");
    }

    #[test]
    fn exit_code_maps_each_outcome() {
        assert_eq!(exit_code(&Ok((Reaped::Ok(0), 6))), 0);
        assert_eq!(exit_code(&Ok((Reaped::Ok(1), 0))), 1);
        assert_eq!(exit_code(&Ok((Reaped::Ok(255), 0))), 255);
        assert_eq!(exit_code(&Ok((Reaped::Crashed, 0))), 139);
        assert_eq!(exit_code(&Ok((Reaped::Timeout, 0))), 124);
        assert_eq!(exit_code(&Err(SpawnError::NoReady)), 126);
        assert_eq!(
            exit_code(&Err(SpawnError::Pipe(PipeError { stage: PipeStage::Create, errno: libc::EMFILE }))),
            126
        );
        assert_eq!(exit_code(&Err(SpawnError::OutputLost)), 126);
        assert_eq!(exit_code(&Err(SpawnError::OutputRead(libc::EIO))), 126);
    }

    /// `child_reset_signals` in a forked host child: the test process
    /// inherits Rust std's SIGPIPE = SIG_IGN, and after the reset the child
    /// sees SIG_DFL for SIGPIPE, SIGINT and SIGTERM, and a write into a pipe
    /// with no reader kills it with SIGPIPE.
    #[test]
    fn child_reset_signals_restores_sigpipe_default() {
        unsafe fn handler(sig: c_int) -> libc::sighandler_t {
            let mut old: libc::sigaction = core::mem::zeroed();
            libc::sigaction(sig, core::ptr::null(), &mut old);
            old.sa_sigaction
        }
        // Precondition: the parent ignores SIGPIPE (std's runtime did it).
        assert_eq!(unsafe { handler(libc::SIGPIPE) }, libc::SIG_IGN);

        // Raise SIGPIPE directly (#100): a write to a pipe whose read end
        // was closed is not deterministic in a parallel test run, since a
        // sibling test's fork can inherit the read end before it is closed.
        let pid = fork_with(
            || unsafe {
                child_reset_signals();
                for (i, sig) in [libc::SIGPIPE, libc::SIGINT, libc::SIGTERM].iter().enumerate() {
                    if handler(*sig) != libc::SIG_DFL {
                        libc::_exit(10 + i as c_int);
                    }
                }
                libc::raise(libc::SIGPIPE);
                // Still alive: SIGPIPE did not end the child.
                libc::_exit(20);
            },
            21,
        );
        let mut status: c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGPIPE,
            "child status {status:#x}: exited={} code={}",
            libc::WIFEXITED(status),
            libc::WEXITSTATUS(status)
        );
        // The parent's own disposition is untouched.
        assert_eq!(unsafe { handler(libc::SIGPIPE) }, libc::SIG_IGN);
    }

    #[test]
    fn child_with_null_arg_exits_102() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            unsafe { child_entry(core::ptr::null_mut()) };
        }
        let mut status: c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), STATUS_NO_ARG);
    }

    /// #43: `fill_stdio` pins fds 0/1/2 to `/dev/null` from an empty
    /// low-slot table, so a builtin's first `open(2)` cannot land on 0,
    /// 1 or 2 and a stray write to fd 2 cannot reach a file the builtin
    /// opens. Forked host child simulates RFCFDG's empty low slots by
    /// closing 0/1/2 (host `fork` inherits the parent's whole table, so
    /// without the closes fd 2 already points at the test runner's
    /// stderr and the fill's effect is invisible).
    #[test]
    fn fill_stdio_pins_dev_null_on_lowest_three() {
        let (r, w) = pipe();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            // Move the status write end above the three slots fill_stdio
            // will claim, then free 0/1/2.
            let hi = unsafe { libc::fcntl(w, libc::F_DUPFD, 10) };
            if hi < 10 {
                unsafe { libc::_exit(10) };
            }
            unsafe {
                libc::close(w);
                libc::close(0);
                libc::close(1);
                libc::close(2);
            }
            if unsafe { fill_stdio() } != 0 {
                let b = *b"!";
                unsafe { libc::write(hi, b.as_ptr() as *const c_void, 1) };
                unsafe { libc::_exit(1) };
            }
            // The first open in the child must now land on fd >= 3.
            let fd = unsafe {
                libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY)
            };
            let b = [if fd >= 3 { b'Y' } else { b'N' }];
            unsafe { libc::write(hi, b.as_ptr() as *const c_void, 1) };
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            // Writes to fds 0/1/2 must succeed (they are /dev/null,
            // O_RDWR), and never reach the test runner's real stderr.
            let x = *b"x";
            for fd in 0..=2 {
                let n = unsafe { libc::write(fd, x.as_ptr() as *const c_void, 1) };
                let b = [if n == 1 { b'y' } else { b'n' }];
                unsafe { libc::write(hi, b.as_ptr() as *const c_void, 1) };
            }
            unsafe { libc::_exit(0) };
        }
        unsafe { libc::close(w) };
        assert_eq!(read_all(r), b"Yyyy");
        let mut status: c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    // --- The shared spawn gate (ITEM-042) ---

    /// `try_spawn_guard` hands out a guard while the flag is clear; the
    /// parent process never has `SYSSVC_LOADED` set, so this is safe here.
    #[test]
    fn try_spawn_guard_succeeds_with_clear_flag() {
        let g = try_spawn_guard().expect("gate open");
        drop(g);
    }

    /// `is_system_service_loaded_err` recognizes a wrapped
    /// `SystemServiceLoadedError` and ignores other errors.
    #[test]
    fn system_service_loaded_err_detection() {
        let e: io::Error = io::Error::other(SystemServiceLoadedError);
        assert!(is_system_service_loaded_err(&e));
        let e = io::Error::from_raw_os_error(libc::ENOENT);
        assert!(!is_system_service_loaded_err(&e));
    }

    /// Once the sticky flag is set (as `with_children_blocked` does),
    /// `try_spawn_guard` refuses with `SystemServiceLoadedError` and
    /// `spawn_builtin` returns `SpawnError::SystemServiceLoaded`. The
    /// flag is sticky process-wide, so the test re-invokes this binary
    /// as a subprocess (single-threaded, this test only) instead of
    /// `libc::fork`-ing: `std::sync::Mutex` is not fork-safe when the
    /// parent test runner has other threads holding `SPAWN_LOCK`, and
    /// cargo test runs threads in parallel.
    #[test]
    fn with_children_blocked_shuts_out_every_later_spawn() {
        const CHILD_ENV: &str = "ITEM_042_GATE_CHILD";
        if std::env::var(CHILD_ENV).is_ok() {
            // In the subprocess: single-threaded test runner, only this
            // one test in flight, so `SPAWN_LOCK` and `SYSSVC_LOADED`
            // belong to us.
            assert!(!system_service_loaded());
            drop(try_spawn_guard().expect("gate open before the load"));

            with_children_blocked(|| ());

            assert!(system_service_loaded());
            assert!(matches!(try_spawn_guard(), Err(SystemServiceLoadedError)));

            // The in-process spawn path also refuses, promptly (no fork).
            let (out_r, out_w) = pipe();
            let before = std::time::Instant::now();
            let r = spawn_builtin(out_w, do_echo, &["hello"]);
            match r {
                Err(SpawnError::SystemServiceLoaded) => {}
                Err(e) => panic!("spawn_builtin: wrong error {:?}", e),
                Ok(_) => panic!("spawn_builtin: unexpected success"),
            }
            assert!(
                before.elapsed() < Duration::from_millis(100),
                "spawn_builtin should refuse before any fork; took {:?}",
                before.elapsed()
            );
            unsafe { libc::close(out_r) };

            // The error's `Display` carries the user-facing message.
            assert!(
                SystemServiceLoadedError
                    .to_string()
                    .contains("reboot loaded libSceSystemService"),
                "Display: {}",
                SystemServiceLoadedError
            );
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let out = std::process::Command::new(&exe)
            .args(["--test-threads=1", "--exact"])
            .arg("child::tests::with_children_blocked_shuts_out_every_later_spawn")
            .env(CHILD_ENV, "1")
            .output()
            .expect("spawn child test binary");
        assert!(
            out.status.success(),
            "child test binary failed: status={:?}\nstdout={}\nstderr={}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // The parent's own flag stays clear: every other test keeps
        // spawning.
        assert!(!system_service_loaded());
        drop(try_spawn_guard().expect("parent flag still clear"));
    }

    // ITEM-160: only `cat` of /dev/klog reads without the 10 s cap.
    #[test]
    fn output_limit_lifts_the_cap_for_klog_only() {
        let capped = OutputLimit::Capped(Duration::from_millis(OUTPUT_TIMEOUT_MS));
        assert_eq!(output_limit("cat", &["/dev/klog"]), OutputLimit::UntilStopped);
        assert_eq!(output_limit("cat", &["/etc/x", "/dev/klog"]), OutputLimit::UntilStopped);
        assert_eq!(output_limit("cat", &["/etc/x"]), capped);
        assert_eq!(output_limit("cat", &[]), capped);
        assert_eq!(output_limit("ls", &["/dev/klog"]), capped);
        assert_eq!(output_limit("cat", &["/dev/klog2"]), capped);
        // #159 sequences stay capped, however the `;` is spaced.
        assert_eq!(output_limit("cat", &["/dev/klog", ";", "echo", "x"]), capped);
        assert_eq!(output_limit("cat", &["/dev/klog;", "echo", "x"]), capped);
        assert_eq!(output_limit("cat", &["/x", ";", "rm", "-f", "/y", "/dev/klog"]), capped);
        assert_eq!(output_limit("cat;", &["/dev/klog"]), capped);
    }

    // A writer that sends one byte every 20 ms until `capped` is set, then
    // `after` more bytes (still 20 ms apart), then closes; returns how many
    // bytes it wrote in all.
    fn slow_writer(
        w: c_int,
        capped: std::sync::Arc<AtomicBool>,
        after: usize,
    ) -> std::thread::JoinHandle<usize> {
        std::thread::spawn(move || {
            let mut sent = 0usize;
            let mut left = after;
            // bounded (10 s), so a failed assert before `capped` is set
            // cannot leave this thread looping
            for _ in 0..500 {
                if left == 0 {
                    break;
                }
                // read the flag BEFORE the write: a byte counted in `after`
                // was written once the capped pump had returned
                let past_cap = capped.load(Ordering::SeqCst);
                if unsafe { libc::write(w, b"k".as_ptr() as *const c_void, 1) } == 1 {
                    sent += 1;
                }
                if past_cap {
                    left -= 1;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            unsafe { libc::close(w) };
            sent
        })
    }

    // ITEM-160: UntilStopped reads a source past where Capped gives up,
    // through to EOF. Counted against what the writer really wrote, not
    // against wall time: on a loaded CI host (2026-12-15, mba-m1-2020-host)
    // the old 400 ms writer got only 8 bytes out, so "more after the cap
    // than before it" failed for no code reason.
    #[test]
    fn pump_until_stopped_reads_past_the_cap() {
        let (r, w) = pipe();
        let capped = std::sync::Arc::new(AtomicBool::new(false));
        let t = slow_writer(w, capped.clone(), 5);
        let (how, n) = pump(
            r,
            OutputLimit::Capped(Duration::from_millis(100)),
            &mut |_| true,
            &|| false,
        );
        capped.store(true, Ordering::SeqCst);
        assert_eq!(how, Pumped::Deadline);
        let early = n;
        let (how, n) = pump(r, OutputLimit::UntilStopped, &mut |_| true, &|| false);
        let sent = t.join().unwrap();
        unsafe { libc::close(r) };
        assert_eq!(how, Pumped::Eof);
        assert!(n >= 5, "capped {} bytes, uncapped then only {} more", early, n);
        assert_eq!(early + n, sent, "every byte written is read by one of the two pumps");
    }

    // ITEM-160: a silent, never-ending source stops promptly once `stop`
    // says so; Capped ignores `stop` and on_chunk's answer.
    #[test]
    fn pump_stops_on_stop_and_on_a_false_chunk() {
        let (r, w) = pipe();
        let flag = std::sync::Arc::new(AtomicBool::new(false));
        let f = flag.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            f.store(true, Ordering::SeqCst);
        });
        let start = Instant::now();
        let (how, _) = pump(r, OutputLimit::UntilStopped, &mut |_| true, &|| {
            flag.load(Ordering::SeqCst)
        });
        t.join().unwrap();
        assert_eq!(how, Pumped::Stopped);
        assert!(start.elapsed() < Duration::from_millis(1000));

        unsafe { libc::write(w, b"ab".as_ptr() as *const c_void, 2) };
        let (how, n) = pump(r, OutputLimit::UntilStopped, &mut |_| false, &|| false);
        assert_eq!((how, n), (Pumped::Stopped, 2));

        unsafe { libc::write(w, b"cd".as_ptr() as *const c_void, 2) };
        let (how, n) = pump(
            r,
            OutputLimit::Capped(Duration::from_millis(100)),
            &mut |_| false,
            &|| true,
        );
        assert_eq!((how, n), (Pumped::Deadline, 2));
        unsafe { libc::close(r) };
        unsafe { libc::close(w) };
    }

    // ITEM-160: the second half of run_builtin_limited on a forked host
    // child that writes "hi\n" and then never ends (as `cat /dev/klog`
    // does; the host cannot run the real spawn, whose budget_set stub
    // fails): the read stops when the caller says so, the child is killed
    // and reaped at once, and the result is a timeout (exit 124), never a
    // success.
    #[test]
    fn collect_until_stopped_kills_an_endless_child_at_once() {
        let (st_r, st_w) = pipe();
        let (out_r, out_w) = pipe();
        let pid = fork_with(
            || unsafe {
                libc::close(st_r);
                libc::close(out_r);
                libc::write(out_w, b"hi\n".as_ptr() as *const c_void, 3);
                loop {
                    libc::pause();
                }
            },
            0,
        );
        unsafe {
            libc::close(st_w);
            libc::close(out_w);
        }
        let mut got = Vec::new();
        let start = Instant::now();
        let r = collect(
            child_from(pid, st_r),
            unsafe { OwnedFd::from_raw_fd(out_r) },
            OutputLimit::UntilStopped,
            &mut |chunk: &[u8]| {
                got.extend_from_slice(chunk);
                got.len() < 3
            },
            &|| start.elapsed() > Duration::from_secs(5),
        );
        let took = start.elapsed();
        assert_eq!(got, b"hi\n", "r={:?} took={:?}", r, took);
        assert_eq!(r.as_ref().unwrap(), &(Reaped::Timeout, 3));
        assert_eq!(exit_code(&r), 124);
        assert!(took < Duration::from_secs(2), "took {:?}", took);
        // kill_and_reap collected it: nothing left to wait for.
        let mut st: c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) }, -1);
    }
}
