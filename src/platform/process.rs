// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Spawn library: Command/Stdio/Child/ExitStatus (ITEM-023 sub-item 23.2).
//!
//! The portable "spawn library" layer of `docs/pseudobsd.md`'s "psshd's
//! command environment: layers": a `Command` of path + argv + env +
//! cwd plus a `Stdio` triple yields a `Child`; the caller then
//! `wait_timeout`s, `wait`s or `kill`s it. On the PS5 target
//! (`target_vendor = "sie"`) it drives the clean-room loader at
//! `super::procspawn`; on the host it drives `std::process::Command`
//! so the portable surface stays testable without a console.
//!
//! The exit-status contract is 23.1's live-measured decode table (see
//! `docs/exit-status.md` "Exit-status contract
//! (ITEM-023 sub-item 23.1, 2026-11-19)") rendered as the pure
//! `decode(raw, echild)` function below, with one `#[test]` per row.
//!
//! Provenance: written fresh from 23.1's measurement table and the
//! bounded-wait pattern of `tools/spawn-accept/src/main.rs`
//! `wait_child_raw` (both MIT OR Apache-2.0). Does NOT read or reuse
//! the GPL-3 `src/platform/proc_glue.rs` or `src/platform/spawn/`
//! that #29.7 deleted from origin/main.
//!
//! Imports are confined to `std`, `libc` and `crate::platform::procspawn`
//! -- the ps5-rust boundary (CLAUDE.md "The ps5-rust boundary") is
//! satisfied because every PS5-only symbol reached from here lives
//! under `src/platform/`.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use std::os::fd::FromRawFd;
#[cfg(not(target_vendor = "sie"))]
use std::os::fd::IntoRawFd;

use libc::c_int;

use std::os::unix::ffi::OsStrExt;

use crate::platform::child::try_spawn_guard;
use crate::platform::forkd;
use crate::platform::forkd::client::Client as ForkdClient;
use crate::platform::forkd::proto;
#[cfg(target_vendor = "sie")]
use crate::platform::procspawn;

// -------------------------------------------------------------------
// Public types
// -------------------------------------------------------------------

/// A pending command: what to run, with what arguments, environment and
/// working directory. The `path` is the on-disk payload ELF on the
/// console and a host executable on the dev Mac.
#[derive(Debug, Clone)]
pub struct Command {
    pub path: PathBuf,
    pub argv: Vec<CString>,
    pub env: Vec<CString>,
    pub cwd: Option<PathBuf>,
    /// A fixed-size set of extra descriptor pairs to hand to the child
    /// in addition to the stdio triple (ITEM-048 #48.2). Each pair is
    /// `(child_fd, parent_fd)`: `parent_fd` is a descriptor the caller
    /// already owns; `child_fd` is the slot the child must see it on.
    ///
    /// Rules on the type:
    /// - each `child_fd` must be `>= 3` (slots 0/1/2 are the `Stdio`
    ///   triple);
    /// - `child_fd` values must be unique within the set;
    /// - `parent_fd` is duplicated in the parent at spawn time, exactly
    ///   as `StdioFd::Fd` is duplicated (host: `F_DUPFD_CLOEXEC`;
    ///   PS5: not supported yet, see `spawn` below);
    /// - the caller keeps its own `parent_fd` across the `spawn` call
    ///   and closes it whenever it likes.
    ///
    /// Fixed array, no allocation anywhere. `None` entries are
    /// ignored; order does not matter.
    pub extra_fds: [Option<(c_int, c_int)>; 8],
}

impl Command {
    /// Fresh command with empty argv/env and no cwd override.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            argv: Vec::new(),
            env: Vec::new(),
            cwd: None,
            extra_fds: [None; 8],
        }
    }
}

/// How one standard descriptor is wired for the child.
///
/// - `Pipe`  -- parent gets a `File` for the opposite end on the
///   returned `Child` (read for stdout/stderr, write for stdin).
/// - `Inherit` -- the child shares the parent's descriptor.
/// - `Null` -- the child's end goes to `/dev/null` (read or write as
///   appropriate for the slot).
/// - `Fd(fd)` -- the child gets a descriptor the caller already owns
///   (e.g. one end of a shell pipeline's pipe, ITEM-027 #27.3). `spawn`
///   duplicates `fd` in the parent before the child starts, exactly as
///   `Inherit` duplicates the parent's own 0/1, so the caller keeps `fd`
///   and closes it whenever it likes; the child side is unchanged (it
///   `rdup`s the duplicate like any other slot). An invalid `fd` fails
///   the spawn with `EBADF` before any child exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioFd {
    Pipe,
    Inherit,
    Null,
    Fd(c_int),
}

/// The three-descriptor stdio triple for a spawn.
#[derive(Debug, Clone, Copy)]
pub struct Stdio {
    pub stdin: StdioFd,
    pub stdout: StdioFd,
    pub stderr: StdioFd,
}

impl Stdio {
    /// All three inherited from the parent.
    pub fn inherit() -> Self {
        Self {
            stdin: StdioFd::Inherit,
            stdout: StdioFd::Inherit,
            stderr: StdioFd::Inherit,
        }
    }

    /// All three piped (parent reads/writes through the returned `Child`).
    pub fn piped() -> Self {
        Self {
            stdin: StdioFd::Pipe,
            stdout: StdioFd::Pipe,
            stderr: StdioFd::Pipe,
        }
    }

    /// All three wired to `/dev/null`.
    pub fn null() -> Self {
        Self {
            stdin: StdioFd::Null,
            stdout: StdioFd::Null,
            stderr: StdioFd::Null,
        }
    }
}

/// A live or reaped child. The `stdin`/`stdout`/`stderr` handles
/// are populated only for `StdioFd::Pipe` slots. `waited` is `Some`
/// after the first successful `wait` or `wait_timeout` return of
/// `Some`.
pub struct Child {
    pid: libc::pid_t,
    pub stdin: Option<File>,
    pub stdout: Option<File>,
    pub stderr: Option<File>,
    waited: Option<ExitStatus>,
    // A command running on the fork server (routed by `spawn`), instead
    // of a direct loader/host child. Its `wait`/`wait_timeout`/`kill` go
    // through the per-command socket; `pid` is the server-reported pid.
    forked: Option<forkd::client::ForkedChild>,
    // #213: `kill` sent SIGTERM in place of this signal (0: none; today
    // only SIGINT) to this loader-spawned child (`loader_forward_signal`),
    // so a SIGTERM death reads back as it (`loader_forwarded_status`).
    #[cfg(target_vendor = "sie")]
    forwarded: c_int,
    // #224: a console stop already seen (`PT_KILL` tried once): its stop
    // signal and whether `PT_KILL` was accepted; `None` before any.
    #[cfg(target_vendor = "sie")]
    stop_seen: Option<(c_int, bool)>,
    // Host stand-in: `std::process::Child` handles reaping and exit
    // decoding on the dev Mac so the portable surface stays testable
    // without a PS5. On the PS5 target this field is absent via cfg so
    // the struct stays a thin pid wrapper.
    #[cfg(not(target_vendor = "sie"))]
    host_child: Option<std::process::Child>,
}

/// Result of waiting on a child.
///
/// Encodes 23.1's live decode table:
/// - `Exited(code)`   -- WIFEXITED was true (console: `raw & 0x7F == 0`).
/// - `Signaled(sig)`  -- WIFSIGNALED was true (console: `raw & 0x7F`
///   is the signal, not 0 and not 0x7F).
/// - `Crashed`        -- either the Syscore coredump-and-reap case
///   (raw `0x00`), or an ECHILD return (zombie already reaped).
/// - `Stopped(sig)`   -- WIFSTOPPED (`raw & 0x7F == 0x7F`), `sig` =
///   WSTOPSIG. Not a reap: the process is still there. On the console only
///   the #213 console stop of a loader-spawned program reaches a `waitpid`
///   without `WUNTRACED` this way (#224, `Child::try_reap`); `sh` reports
///   128 + `sig` for it, as for a stopped job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    Exited(u8),
    Signaled(i32),
    Crashed,
    Stopped(i32),
}

impl ExitStatus {
    /// `true` iff the child reached a clean `exit(0)`.
    pub fn success(self) -> bool {
        matches!(self, ExitStatus::Exited(0))
    }
}

// -------------------------------------------------------------------
// Exit-status decode (23.1's live table)
// -------------------------------------------------------------------

/// Decode a `waitpid` result into an `ExitStatus`.
///
/// Pure function; the table is from 23.1's live run on the PS5 console
/// 2026-11-19 (`docs/exit-status.md` "Exit-status
/// contract (ITEM-023 sub-item 23.1, 2026-11-19)"). The host build
/// never produces raw values of these shapes directly -- it decodes
/// through `std::process` -- but the function stays portable so the
/// host test suite covers every row:
///
/// | input                                                    | output        |
/// |----------------------------------------------------------|---------------|
/// | `echild = true`                                          | `Crashed`     |
/// | `raw == 0` (Syscore coredump+reap)                       | `Crashed`     |
/// | `raw == 0x80`                                            | `Exited(0)`   |
/// | `raw & 0x7F == 0, raw != 0, raw != 0x80`                 | `Exited(raw >> 8)` |
/// | `raw & 0x7F != 0 && raw & 0x7F != 0x7F` (termsig)        | `Signaled(raw & 0x7F)` |
/// | `raw & 0x7F == 0x7F` (stopped/traced, #224)               | `Stopped((raw >> 8) & 0xFF)` |
pub fn decode(raw: c_int, echild: bool) -> ExitStatus {
    if echild {
        // Syscore reaped the zombie before we got there; treat as a
        // crash since it is not a clean exit path (spec section 11).
        return ExitStatus::Crashed;
    }
    if raw == 0 {
        // Uncaught SIGSEGV surfaces as WIFEXITED with status 0 after
        // the Syscore coredump interception (23.1: 20/20 trials).
        return ExitStatus::Crashed;
    }
    if raw == 0x80 {
        // Clean `exit(0)` returns raw 0x80 on the console (23.1: 20/20).
        return ExitStatus::Exited(0);
    }
    let low = raw & 0x7F;
    if low == 0 {
        // WIFEXITED(raw) && WEXITSTATUS(raw) == (raw >> 8) & 0xFF.
        return ExitStatus::Exited(((raw >> 8) & 0xFF) as u8);
    }
    if low != 0x7F {
        // WIFSIGNALED(raw); WTERMSIG(raw) == low.
        return ExitStatus::Signaled(low);
    }
    // low == 0x7F means WIFSTOPPED. Callers do not request WUNTRACED, so
    // this is a traced stop: the #213 console stop (#224). Not a death.
    ExitStatus::Stopped((raw >> 8) & 0xFF)
}

/// The signal `Child::kill` sends in place of `sig` to its LOADER-spawned
/// child: SIGTERM for SIGINT, whatever the child's disposition (#213; the
/// cost, that a child catching SIGINT gets SIGTERM, was kept by #225,
/// 2026-12-10, `docs/terminal.md`). A signal sent by hand (`kill`, `pkill`,
/// `killall`, sh's `kill`) is sent unchanged (#246).
pub fn loader_forward_signal(sig: c_int) -> c_int {
    if sig == libc::SIGINT {
        libc::SIGTERM
    } else {
        sig
    }
}

/// A loader child's status after `Child::kill` sent SIGTERM in place of
/// `forwarded` (`loader_forward_signal`; 0 = nothing translated): a SIGTERM
/// death is the forwarded signal's (`sh` then gives 128 + it, as for any
/// death by that signal).
pub fn loader_forwarded_status(st: ExitStatus, forwarded: c_int) -> ExitStatus {
    if forwarded != 0 && st == ExitStatus::Signaled(libc::SIGTERM) {
        ExitStatus::Signaled(forwarded)
    } else {
        st
    }
}

/// The #213 console stop of a loader-spawned child (#224): STAT `T`, wait
/// status `0x117f` without `WUNTRACED`, and neither SIGCONT nor SIGKILL
/// from `kill(2)` ends it (`docs/records/sh-sigint-213.md`). On the first
/// report try `PT_KILL` once and klog its real errno. Returns true when
/// `PT_KILL` was accepted (the death is reaped by a later `waitpid`),
/// false when the stop stands (reported as `Stopped`). A repeated report
/// of the same stop neither retries nor klogs.
#[cfg(target_vendor = "sie")]
fn end_console_stop(pid: libc::pid_t, raw: c_int, stop_seen: &mut Option<(c_int, bool)>) -> bool {
    if stop_seen.is_some() {
        return false;
    }
    let (r, errno) = crate::platform::procspawn::tracer::kill_traced(pid);
    crate::platform::klog(&format!(
        "process: child pid={} stopped (raw={:#x}): console stop; PT_KILL rc={} errno={}{}",
        pid,
        raw,
        r,
        errno,
        if r == 0 { ", reaping its death" } else { ", reported Stopped, kept" }
    ));
    *stop_seen = Some(((raw >> 8) & 0xFF, r == 0));
    r == 0
}

// -------------------------------------------------------------------
// Checked pipes (#41.5)
// -------------------------------------------------------------------

/// Which step of `checked_pipe` failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeStage {
    /// `pipe(2)` itself returned an error.
    Create,
    /// The probe byte could not be written into the fresh pipe.
    Write,
    /// The probe byte did not come back out (`errno` 0: EOF).
    Read,
}

/// Why `checked_pipe` could not hand out a working pipe: the stage and
/// its errno (0 for a read that saw EOF).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PipeError {
    pub stage: PipeStage,
    pub errno: i32,
}

impl std::fmt::Display for PipeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let step = match self.stage {
            PipeStage::Create => "pipe()",
            PipeStage::Write => "first write",
            PipeStage::Read => "read-back",
        };
        if self.errno == libc::ENOMEM {
            return write!(f, "pipe space exhausted (ENOMEM on {})", step);
        }
        match self.stage {
            PipeStage::Create => {
                write!(f, "pipe() failed: {}", io::Error::from_raw_os_error(self.errno))
            }
            PipeStage::Read if self.errno == 0 => {
                write!(f, "new pipe cannot carry bytes: read-back saw EOF")
            }
            _ => write!(
                f,
                "new pipe cannot carry bytes: {} failed: {}",
                step,
                io::Error::from_raw_os_error(self.errno)
            ),
        }
    }
}

impl std::error::Error for PipeError {}

impl From<PipeError> for io::Error {
    fn from(e: PipeError) -> io::Error {
        let kind = if e.errno == libc::ENOMEM {
            io::ErrorKind::OutOfMemory
        } else if e.errno == 0 {
            io::ErrorKind::UnexpectedEof
        } else {
            io::Error::from_raw_os_error(e.errno).kind()
        };
        io::Error::new(kind, e)
    }
}

fn errno_now() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

/// Make a pipe and prove it can carry a byte before anyone hands it to
/// a child (#41.5 part b). When kernel pipe space is exhausted, `pipe()`
/// still returns 0 and the first `write()` fails with ENOMEM while the
/// reader sees EOF (#41's live reproduction), so an unchecked pipe turns
/// lost output into an empty success. The probe writes one byte into
/// the write end and reads it back from the read end; the pipe comes
/// back empty. Returns `(read_end, write_end)`, not CLOEXEC (as before).
/// On any failure both ends are closed. Parent side only (allocates on
/// the error path).
pub fn checked_pipe() -> Result<(c_int, c_int), PipeError> {
    let mut fds: [c_int; 2] = [-1, -1];
    // SAFETY: two-int out-array.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(PipeError { stage: PipeStage::Create, errno: errno_now() });
    }
    if let Err(e) = probe_pipe(fds[0], fds[1]) {
        // SAFETY: pipe() just returned both; nobody else holds them.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(e);
    }
    Ok((fds[0], fds[1]))
}

/// The probe of `checked_pipe`: one byte through `w`, back out of `r`.
/// Both must be blocking ends of an empty pipe (a fresh one), so neither
/// call can block: the write fits, and the read finds the byte.
pub fn probe_pipe(r: c_int, w: c_int) -> Result<(), PipeError> {
    const PROBE: u8 = 0x5a;
    let b = [PROBE];
    loop {
        // SAFETY: one-byte live buffer.
        let n = unsafe { libc::write(w, b.as_ptr() as *const libc::c_void, 1) };
        if n == 1 {
            break;
        }
        let e = if n < 0 { errno_now() } else { libc::EIO };
        if e != libc::EINTR {
            return Err(PipeError { stage: PipeStage::Write, errno: e });
        }
    }
    let mut rb = [0u8; 1];
    loop {
        // SAFETY: one-byte live buffer.
        let n = unsafe { libc::read(r, rb.as_mut_ptr() as *mut libc::c_void, 1) };
        if n == 1 {
            if rb[0] == PROBE {
                return Ok(());
            }
            return Err(PipeError { stage: PipeStage::Read, errno: libc::EIO });
        }
        if n == 0 {
            return Err(PipeError { stage: PipeStage::Read, errno: 0 });
        }
        let e = errno_now();
        if e != libc::EINTR {
            return Err(PipeError { stage: PipeStage::Read, errno: e });
        }
    }
}

// -------------------------------------------------------------------
// spawn()
// -------------------------------------------------------------------

/// Start a child running `cmd` with the given stdio wiring.
///
/// On the PS5 target this reads the payload ELF with `std::fs::read`,
/// opens the three parent/child pipe pairs the caller asked for, and
/// hands `procspawn::spawn` the child-side fds. On the host it drives
/// `std::process::Command` with the equivalent stdio choices.
///
/// Every fork here runs under the shared spawn gate
/// (`crate::platform::child::try_spawn_guard`, ITEM-042): the sticky
/// `SYSSVC_LOADED` flag is read under `SPAWN_LOCK`, and the fork runs
/// while the same lock is held. The fast-path refusal (once `reboot` has
/// loaded `libSceSystemService`) returns an `io::Error` whose source is
/// `SystemServiceLoadedError`; callers that want the exact user-facing
/// wording recognize it with `child::is_system_service_loaded_err`.
///
/// `cmd.extra_fds` (ITEM-048 #48.2) is validated here before any child
/// exists: a `child_fd <= 2` or a duplicate `child_fd` fails with
/// `InvalidInput`. On the PS5 target a non-empty list is installed at
/// the loader via `procspawn::spawn_with_extra_fds` (#48.3); which
/// `child_fd` numbers actually survive to the payload is #48.4's live
/// question, not guaranteed by a successful `spawn()` return (spec
/// section 9.1.B). A non-empty list routes exactly like an empty one
/// (ITEM-164, reversing #48.5b / #105 design call 1): an `sh` goes to
/// this process's fork server, which carries the extra fds through by
/// SCM_RIGHTS into the forked `sh`; any other program, and any start
/// while the server is down or disabled, goes to the loader with the
/// extras. Before #164 a non-forked caller sent every extras-carrying
/// command to the loader, so a pty session (which always carries its
/// control descriptor, fd 10) loader-spawned its `sh` and every child of
/// it, paying the loader's single-stepped `setenv` cost (~4.6 s) each
/// time. When this process is itself a forked `sh` child
/// (`forkd::external_client()` is `Some`) the command, extras included,
/// goes through its external channel back to the server, which forks it
/// or does the loader-spawn on this process's behalf (ITEM-105 #105.6,
/// `spawn_forkd` / `extra_fds_for_run`) --
/// avoiding the `DynlibResolveFailed` crash a forked child would hit
/// calling the loader directly for itself (Checked, docs/records/fork-server-61-64.md
/// "Fork server (#64): loader-spawn externals probe"). On the host the
/// pairs are duplicated with `F_DUPFD_CLOEXEC` and dup2'd into place in a
/// `pre_exec` hook so host tests can exercise them end-to-end.
pub fn spawn(cmd: &Command, stdio: Stdio) -> io::Result<Child> {
    // Fork server ON (#64.15): on the console, route `sh` to the caller's
    // private fork server (started lazily by the spawn library on the
    // first `sh` spawn); everything else -- externals, the disabled case,
    // and the server-down/backoff/given-up case -- goes to the loader. A
    // forked `sh` (a child of the server) routes EVERY command through its
    // external channel back to the server, which forks `sh` or loader-spawns
    // externals on its behalf (a fork child cannot do the loader's
    // `kernel_dynlib_resolve` itself -- #64.13). On the host the server is
    // never started (no console loader), so `spawn` stays on the loader and
    // the routing is host-tested through `spawn_routed` / `route_decision`.
    // ITEM-164: a command carrying extra fds (a pty session's `sh`, with
    // its control descriptor) takes the same server lookup as any other;
    // the server carries the extras through (#105).
    #[cfg(target_vendor = "sie")]
    let server = crate::platform::forkd::lifecycle::server_handle_for(cmd);
    #[cfg(not(target_vendor = "sie"))]
    let server: Option<ForkdClient> = None;
    spawn_routed(cmd, stdio, server.as_ref())
}

/// `spawn` with the routing decision made explicit: `server` is this
/// process's fork-server handle (None when the server is down, which
/// routes `sh` to the loader). Host-testable without a real server.
fn spawn_routed(
    cmd: &Command,
    stdio: Stdio,
    server: Option<&ForkdClient>,
) -> io::Result<Child> {
    let _gate = match try_spawn_guard() {
        Ok(g) => g,
        Err(e) => {
            return Err(io::Error::other(e));
        }
    };
    let (extras, extra_count) = validate_extra_fds(&cmd.extra_fds)?;
    // A forked `sh` (child of the fork server) cannot do the loader's
    // `kernel_dynlib_resolve` itself (#64.13), so it routes EVERY command
    // through its external channel back to the server, which forks `sh` or
    // loader-spawns externals on its behalf (#64.15).
    if let Some(client) = forkd::external_client() {
        // ITEM-105 #105.6: a forked `sh` child routes EVERY command,
        // extras included, through its external channel back to the
        // server -- the server (not itself a forked child) does the
        // loader-spawn on this process's behalf, carrying the extra fds
        // through by SCM_RIGHTS (`extra_fds_for_run`, `spawn_forkd`). A
        // forked child calling the loader directly for itself would hit
        // the same `DynlibResolveFailed` the external-channel design
        // exists to avoid (Checked, docs/records/fork-server-61-64.md
        // "Fork server (#64): loader-spawn externals probe" -- a forked
        // `sh` could not loader-spawn externals; the server, not itself
        // a forked child, could), but this site no longer needs to
        // refuse to avoid it: the server does the loader-spawn instead.
        // `extras`/`extra_count` (this process's own loader-arg encoding)
        // go unused on this branch -- `spawn_forkd` re-derives the extras
        // it needs straight from `cmd` via `extra_fds_for_run`.
        return spawn_forkd(cmd, stdio, client);
    }
    // This process is NOT itself a forked child -- it is the original
    // caller (e.g. psshd's own process, or a `sh --forkd` server
    // dispatching a non-external request). Extras or not, `route_decision`
    // picks the route (ITEM-164): `Forkd` carries the extras through by
    // SCM_RIGHTS (`spawn_forkd`), `Loader` installs them itself (48.4
    // proved extra fds survive a loader_spawn live).
    match route_decision(cmd, server, forkd::is_disabled()) {
        Route::Forkd(client) => match spawn_forkd(cmd, stdio, client) {
            // ITEM-164 (Fable review): the server refuses an extra whose
            // target collides with a descriptor it holds itself (ENOTSUP,
            // `extra_child_fds_collide_with`, #105.5), before it forks. Now
            // that every pty login sends its control descriptor this way,
            // that refusal must not fail the session: nothing ran, so the
            // loader (which installs extras itself) takes the command.
            Err(e) if extra_count > 0 && e.raw_os_error() == Some(libc::ENOTSUP) => {
                crate::platform::klog(&format!(
                    "process: fork server refused extra fds ({}); loader spawn instead",
                    e
                ));
                loader_spawn(cmd, stdio, &extras, extra_count)
            }
            r => r,
        },
        Route::Loader => loader_spawn(cmd, stdio, &extras, extra_count),
    }
}

/// Start `cmd` through the loader, taking the shared spawn gate. This is
/// the loader arm of `spawn_routed`, factored out so the fork-server
/// lifecycle can start the server itself: a `sh --forkd` start must go
/// through the loader, never route back into the fork server.
pub(crate) fn spawn_loader(cmd: &Command, stdio: Stdio) -> io::Result<Child> {
    let _gate = match try_spawn_guard() {
        Ok(g) => g,
        Err(e) => {
            return Err(io::Error::other(e));
        }
    };
    let (extras, extra_count) = validate_extra_fds(&cmd.extra_fds)?;
    loader_spawn(cmd, stdio, &extras, extra_count)
}

/// The loader arm shared by `spawn_routed` and `spawn_loader` (the gate
/// is already held).
fn loader_spawn(
    cmd: &Command,
    stdio: Stdio,
    extras: &[(c_int, c_int); 8],
    extra_count: usize,
) -> io::Result<Child> {
    #[cfg(target_vendor = "sie")]
    {
        spawn_ps5(cmd, stdio, extras, extra_count)
    }
    #[cfg(not(target_vendor = "sie"))]
    {
        spawn_host(cmd, stdio, extras, extra_count)
    }
}

/// Where `spawn` routes a command.
enum Route<'a> {
    /// To the caller's fork server.
    Forkd(&'a ForkdClient),
    /// To the loader (as today).
    Loader,
}

/// The routing rule (Decision D5, sh-only cut): a command whose program
/// basename is `sh` goes to the fork server when this process's server is
/// up and forkd is not disabled; everything else, and every start while
/// the server is down or disabled, goes to the loader.
fn route_decision<'a>(
    cmd: &Command,
    server: Option<&'a ForkdClient>,
    disabled: bool,
) -> Route<'a> {
    if disabled {
        return Route::Loader;
    }
    let basename = cmd
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if basename != "sh" {
        return Route::Loader;
    }
    match server {
        Some(c) => Route::Forkd(c),
        None => Route::Loader,
    }
}

/// Gather `Some` entries of `extra_fds` into a fixed-size stack array
/// and reject the two shape errors (ITEM-048 #48.2): a `child_fd`
/// below 3 (would shadow the `Stdio` triple), and two entries sharing
/// one `child_fd`. `parent_fd` validity (EBADF) is checked at the dup
/// step on the host path and up front on the PS5 path.
fn validate_extra_fds(
    extra: &[Option<(c_int, c_int)>; 8],
) -> io::Result<([(c_int, c_int); 8], usize)> {
    let mut out: [(c_int, c_int); 8] = [(-1, -1); 8];
    let mut count: usize = 0;
    for slot in extra.iter() {
        if let Some((child_fd, parent_fd)) = *slot {
            if child_fd <= 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "extra_fd child_fd must be >= 3",
                ));
            }
            let mut i = 0usize;
            while i < count {
                if out[i].0 == child_fd {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "extra_fd child_fd duplicated",
                    ));
                }
                i += 1;
            }
            out[count] = (child_fd, parent_fd);
            count += 1;
        }
    }
    Ok((out, count))
}

// --- PS5 path ------------------------------------------------------

#[cfg(target_vendor = "sie")]
fn spawn_ps5(
    cmd: &Command,
    stdio: Stdio,
    extras: &[(c_int, c_int); 8],
    extra_count: usize,
) -> io::Result<Child> {
    // 1. Map the payload ELF read-only (the loader takes bytes, not a
    //    path). `MmapElf` keeps the 3+ MiB ELF off the libc heap, so a
    //    parent whose libc ceiling stayed at the SDK default (3 MiB)
    //    can still spawn a `>3 MiB` child. Drops at every exit path
    //    (including panic) via RAII. See ITEM-057 Decisions (3c).
    //    A multicall alias file (`#!pseudobsd-multicall <name>`, ITEM-176)
    //    maps `<its dir>/<name>` instead; argv stays as typed, so the
    //    multicall dispatches on the invoked name.
    let elf_map = procspawn::alias::open_program(&cmd.path)?;
    let elf: &[u8] = elf_map.as_bytes();

    // 2. Open each requested pipe pair / /dev/null fd. Each entry is
    //    (child_fd, parent_fd_opt) where parent_fd_opt is Some only for
    //    StdioFd::Pipe slots.
    //    Each `Slot` closes its fds on drop, so an early return here
    //    (a later open failing, e.g. pipe space exhausted, #41.3) closes
    //    every slot already opened.
    let [s0, s1, s2] = open_slots(&stdio, open_slot)?;

    // 3. Translate the owned CStrings into &str the loader API wants.
    //    The loader copies them into the child's args page; after
    //    procspawn::spawn returns the originals can be dropped.
    let argv_s: Vec<&str> = cmd
        .argv
        .iter()
        .map(|c| c.to_str().unwrap_or(""))
        .collect();
    let env_s: Vec<&str> = cmd.env.iter().map(|c| c.to_str().unwrap_or("")).collect();
    let cwd_s: String = match &cmd.cwd {
        Some(p) => p.to_string_lossy().into_owned(),
        None => "/".to_string(),
    };
    let proc_name = cmd
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "psshd-child".to_string());

    let child_stdio = [s0.child_fd, s1.child_fd, s2.child_fd];

    // ITEM-048 #48.3: install any extra (child_fd, parent_fd) pairs the
    // caller asked for (ITEM-048 #48.2's Command::extra_fds, already
    // validated by validate_extra_fds before loader_spawn was reached).
    // Whether a given child_fd number actually survives to the payload's
    // main() is #48.4's live question, not guaranteed by this call
    // succeeding (spec section 9.1.B: fd 3 installs cleanly here and
    // still SIGILLs the child later).
    let pid = match procspawn::spawn_with_extra_fds(
        elf, &argv_s, &env_s, &cwd_s, &proc_name, child_stdio, &extras[..extra_count],
    ) {
        Ok(pid) => pid,
        Err(e) => {
            // Close every fd (child AND parent) on failure: the loader
            // tears the child down itself before returning Err, so
            // these are the only live descriptors to clean up.
            drop((s0, s1, s2));
            return Err(io::Error::other(
                format!("procspawn::spawn failed: {:?}", e),
            ));
        }
    };

    // 4. Parent closes each child-side fd; the parent-side fds (for
    //    Pipe slots) become File handles on the returned Child.
    let stdin_f = s0.into_parent_file_close_child();
    let stdout_f = s1.into_parent_file_close_child();
    let stderr_f = s2.into_parent_file_close_child();

    Ok(Child {
        pid,
        stdin: stdin_f,
        stdout: stdout_f,
        stderr: stderr_f,
        waited: None,
        forked: None,
        forwarded: 0,
        stop_seen: None,
    })
}

/// Start `cmd` on the fork server: open the stdio slots exactly as the
/// loader path does, send the `Run` plus the far ends of those slots, and
/// keep the near ends as the returned `Child`'s `File` handles. Portable
/// (host tests run it against a fake server).
fn spawn_forkd(
    cmd: &Command,
    stdio: Stdio,
    client: &ForkdClient,
) -> io::Result<Child> {
    let [s0, s1, s2] = open_slots(&stdio, open_slot)?;
    let child_stdio = [s0.child_fd, s1.child_fd, s2.child_fd];

    let (extra_fds, extra_parent_fds) = extra_fds_for_run(cmd);
    let run = run_from_command(cmd, extra_fds);

    let forked = match client.spawn(&run, child_stdio, &extra_parent_fds) {
        Ok(f) => f,
        Err(e) => {
            // Close every fd (child AND parent) on failure.
            drop((s0, s1, s2));
            return Err(e);
        }
    };

    let pid = forked.pid();
    let stdin_f = s0.into_parent_file_close_child();
    let stdout_f = s1.into_parent_file_close_child();
    let stderr_f = s2.into_parent_file_close_child();

    Ok(Child {
        pid,
        stdin: stdin_f,
        stdout: stdout_f,
        stderr: stderr_f,
        waited: None,
        forked: Some(forked),
        #[cfg(target_vendor = "sie")]
        forwarded: 0,
        #[cfg(target_vendor = "sie")]
        stop_seen: None,
        #[cfg(not(target_vendor = "sie"))]
        host_child: None,
    })
}

/// The `proto::Run` for a `Command`: argv/env as raw bytes, cwd as the
/// path's raw bytes. `extra_fds` is the `Run.extra_fds` child-fd list
/// (ITEM-105 #105.3), gathered by `extra_fds_for_run` from the same
/// `Command` and passed in here so the two stay in lockstep with the
/// parent-fd list `spawn_forkd` sends by SCM_RIGHTS.
fn run_from_command(cmd: &Command, extra_fds: Vec<c_int>) -> proto::Run {
    proto::Run {
        path: cmd.path.as_os_str().as_bytes().to_vec(),
        argv: cmd.argv.iter().map(|c| c.as_bytes().to_vec()).collect(),
        env: cmd.env.iter().map(|c| c.as_bytes().to_vec()).collect(),
        cwd: cmd.cwd.as_ref().map(|p| p.as_os_str().as_bytes().to_vec()),
        extra_fds,
    }
}

/// Gather `cmd.extra_fds`'s `Some` entries, in the array's own order, into
/// the parallel lists `spawn_forkd` needs: child-fd numbers for
/// `Run.extra_fds` and the matching parent fds to send by SCM_RIGHTS
/// (ITEM-105 #105.3). Reuses `validate_extra_fds`'s same dense gathering
/// so the two call sites never drift out of order with each other.
fn extra_fds_for_run(cmd: &Command) -> (Vec<c_int>, Vec<c_int>) {
    // `spawn_forkd` is only reached once `spawn_routed` has already
    // validated `cmd.extra_fds` (`validate_extra_fds` already ran
    // before `route_decision`, and since #105.6 a forked-child caller's
    // extras reach this point instead of being refused); gathering
    // again here cannot fail in a way that call site has not already
    // rejected. Handled as
    // "no extras" rather than panicking (a forked child must never panic),
    // but the debug_assert makes a violated invariant loud in tests/host
    // builds instead of silently sending a command that is missing the
    // extra fds a caller asked for (ask-claude.sh review, #105.3).
    let validated = validate_extra_fds(&cmd.extra_fds);
    debug_assert!(validated.is_ok(), "extra_fds_for_run: {:?}", validated.as_ref().err());
    let (pairs, count) = validated.unwrap_or(([(-1, -1); 8], 0));
    let mut child_fds = Vec::with_capacity(count);
    let mut parent_fds = Vec::with_capacity(count);
    for &(child_fd, parent_fd) in pairs.iter().take(count) {
        child_fds.push(child_fd);
        parent_fds.push(parent_fd);
    }
    (child_fds, parent_fds)
}

/// Open the stdin/stdout/stderr slots in order with `open`. A failure
/// returns early; the `Slot`s already opened close on drop, so nothing
/// leaks on the 2nd or 3rd failure (#41.3). `open` is a parameter so the
/// host tests can inject a failure.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
fn open_slots(
    stdio: &Stdio,
    mut open: impl FnMut(StdioFd, Dir) -> io::Result<Slot>,
) -> io::Result<[Slot; 3]> {
    let s0 = open(stdio.stdin, Dir::ChildReads)?;
    let s1 = open(stdio.stdout, Dir::ChildWrites)?;
    let s2 = open(stdio.stderr, Dir::ChildWrites)?;
    Ok([s0, s1, s2])
}

#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
#[derive(Clone, Copy)]
enum Dir {
    ChildReads,
    ChildWrites,
}

/// One stdio slot's descriptors. Owns them: dropping closes whatever
/// is still held (`-1` / `None` mean already handed over).
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
struct Slot {
    child_fd: c_int,
    parent_fd: Option<c_int>,
}

#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
impl Slot {
    /// Close the child-side fd; the parent-side fd (Pipe slots) becomes
    /// a `File`.
    fn into_parent_file_close_child(mut self) -> Option<File> {
        unsafe { libc::close(self.child_fd) };
        self.child_fd = -1;
        self.parent_fd
            .take()
            .map(|fd| unsafe { File::from_raw_fd(fd) })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if self.child_fd >= 0 {
            unsafe { libc::close(self.child_fd) };
        }
        if let Some(p) = self.parent_fd.take() {
            unsafe { libc::close(p) };
        }
    }
}

#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
fn open_slot(kind: StdioFd, dir: Dir) -> io::Result<Slot> {
    match kind {
        StdioFd::Inherit => {
            // Hand the parent's fd through. Dup first so the Child's
            // close of its child_fd does not take out the parent's own
            // stdio.
            let src = match dir {
                Dir::ChildReads => 0,
                Dir::ChildWrites => 1, // stderr Inherit still duplicates stdout; most callers want Stdio::inherit() wholesale.
            };
            let dup = unsafe { libc::dup(src) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Slot { child_fd: dup, parent_fd: None })
        }
        StdioFd::Fd(fd) => {
            // A descriptor the caller owns: hand the child a duplicate,
            // so the Child's close of child_fd leaves the caller's fd
            // alone (same reasoning as Inherit). Parent side only.
            let dup = unsafe { libc::dup(fd) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Slot { child_fd: dup, parent_fd: None })
        }
        StdioFd::Null => {
            let flags = match dir {
                Dir::ChildReads => libc::O_RDONLY,
                Dir::ChildWrites => libc::O_WRONLY,
            };
            let devnull = b"/dev/null\0" as *const u8 as *const libc::c_char;
            let fd = unsafe { libc::open(devnull, flags) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Slot { child_fd: fd, parent_fd: None })
        }
        StdioFd::Pipe => {
            // A pipe that cannot carry bytes (pipe space exhausted) is
            // an error here, not a child whose output silently vanishes
            // (#41.5); the error text names the cause for the client.
            let (rd, wr) = checked_pipe()?;
            let (child_fd, parent_fd) = match dir {
                // Parent writes to the child's stdin: parent keeps the write end, child gets the read end.
                Dir::ChildReads => (rd, wr),
                // Parent reads the child's stdout/stderr: parent keeps the read end, child gets the write end.
                Dir::ChildWrites => (wr, rd),
            };
            Ok(Slot { child_fd, parent_fd: Some(parent_fd) })
        }
    }
}

// --- Host path -----------------------------------------------------

#[cfg(not(target_vendor = "sie"))]
fn spawn_host(
    cmd: &Command,
    stdio: Stdio,
    extras: &[(c_int, c_int); 8],
    extra_count: usize,
) -> io::Result<Child> {
    let mut c = std::process::Command::new(&cmd.path);

    // argv[0] is passed via arg0 if provided; the remaining items go
    // through .args().
    if !cmd.argv.is_empty() {
        // std::process::Command already sets argv[0] from the program
        // path. Pass the rest as explicit arguments.
        let rest: Vec<String> = cmd.argv[1..]
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        c.args(rest);
    }
    c.env_clear();
    for e in &cmd.env {
        let s = e.to_string_lossy();
        if let Some(eq) = s.find('=') {
            c.env(&s[..eq], &s[eq + 1..]);
        }
    }
    if let Some(d) = &cmd.cwd {
        c.current_dir(d);
    }
    c.stdin(host_stdio(stdio.stdin)?);
    c.stdout(host_stdio(stdio.stdout)?);
    c.stderr(host_stdio(stdio.stderr)?);

    // ITEM-048 #48.2: install extra (child_fd, parent_fd) pairs on the
    // host. For each pair, duplicate parent_fd in the parent with
    // F_DUPFD_CLOEXEC (so no other racing fork leaks it), then in the
    // pre_exec hook (which runs in the fresh child between fork and
    // exec) dup2 that duplicate onto the target child_fd, which also
    // clears FD_CLOEXEC on the target per dup2(2). After the dup2s the
    // child closes the duplicates it does not need. The parent closes
    // its own copies of the duplicates after `c.spawn()` returns on
    // either success or error (on success the fork has handed the
    // child its own copies; closing the parent's cannot affect those).
    //
    // The duplicate is allocated with `F_DUPFD_CLOEXEC`'s third arg set
    // to `max(child_fd) + 1` so every duplicate fd is strictly greater
    // than every target fd (#59, 2026-11-22). Without that minimum a
    // parallel thread freeing a low descriptor between the two dup
    // calls could hand pair i a `dup_fd` equal to pair j's `target`;
    // the child-side `dup2` loop below then reads a source an earlier
    // iteration had already overwritten, and the following close loop
    // closes BOTH target slots -- the shell execs with fd 3 and fd 5
    // both closed and exits non-zero. With every `dup_fd > max_target`
    // the aliasing is structurally impossible: each source is in a slot
    // no `dup2(_, target)` touches, so the dup2s and the close of
    // `dup_fd` (always `!= target`) stay independent.
    let mut dup_pairs: [(c_int, c_int); 8] = [(-1, -1); 8];
    let mut guard = CloexecDups { fds: [-1; 8], count: 0 };
    let mut max_child_fd: c_int = 2;
    for extra in extras.iter().take(extra_count) {
        if extra.0 > max_child_fd {
            max_child_fd = extra.0;
        }
    }
    let dup_min = max_child_fd + 1;
    for (i, &(child_fd, parent_fd)) in extras.iter().enumerate().take(extra_count) {
        let d = unsafe { libc::fcntl(parent_fd, libc::F_DUPFD_CLOEXEC, dup_min) };
        if d < 0 {
            // EBADF when parent_fd is not open; the guard closes any
            // earlier dups we took as it goes out of scope.
            return Err(io::Error::last_os_error());
        }
        dup_pairs[i] = (d, child_fd);
        guard.fds[i] = d;
        guard.count += 1;
    }

    if extra_count > 0 {
        let pairs = dup_pairs;
        let n = extra_count;
        // SAFETY: the pre_exec closure runs between fork and exec in
        // the child. It allocates nothing, holds no std lock, and calls
        // only async-signal-safe libc (dup2, close). Each captured
        // (c_int, c_int) is Copy; the array is bounded.
        unsafe {
            use std::os::unix::process::CommandExt;
            c.pre_exec(move || {
                let mut i = 0usize;
                while i < n {
                    let (dup_fd, target) = pairs[i];
                    if libc::dup2(dup_fd, target) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    i += 1;
                }
                // Close every duplicate that is not already sitting on
                // its target slot (dup2(x, x) does not close x).
                let mut j = 0usize;
                while j < n {
                    let (dup_fd, target) = pairs[j];
                    if dup_fd != target {
                        libc::close(dup_fd);
                    }
                    j += 1;
                }
                Ok(())
            });
        }
    }

    // ITEM-213 #213.3: `SIG_IGN` survives fork and exec, and `sh`
    // ignores SIGINT (contrib/sh `run()`), so its children would ignore
    // the SIGINT it forwards. Reset it to `SIG_DFL` in the child, only
    // when this process ignores it right now: any other parent keeps
    // std's `posix_spawn` fast path (a `pre_exec` hook disables it).
    if host_ignores_sigint() {
        // SAFETY: runs between fork and exec in the child; `signal` is
        // async-signal-safe (POSIX), allocates nothing, and is what std's
        // own child side calls to reset SIGPIPE.
        unsafe {
            use std::os::unix::process::CommandExt;
            c.pre_exec(|| {
                if libc::signal(libc::SIGINT, libc::SIG_DFL) == libc::SIG_ERR {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }

    let spawn_result = c.spawn();
    // Close every parent-side duplicate, whether spawn() succeeded or
    // failed: on success the child already has its own copies from the
    // clone (and pre_exec dup2'd them into place); on failure the dups
    // are the only live descriptors to clean up.
    drop(guard);
    let mut child = spawn_result?;
    let pid = child.id() as libc::pid_t;

    let stdin_f = child.stdin.take().map(child_fd_to_file);
    let stdout_f = child.stdout.take().map(child_fd_to_file);
    let stderr_f = child.stderr.take().map(child_fd_to_file);

    Ok(Child {
        pid,
        stdin: stdin_f,
        stdout: stdout_f,
        stderr: stderr_f,
        waited: None,
        forked: None,
        host_child: Some(child),
    })
}

/// ITEM-213 #213.3: whether this process's SIGINT disposition is
/// `SIG_IGN` right now (a read: a null new action changes nothing).
#[cfg(not(target_vendor = "sie"))]
fn host_ignores_sigint() -> bool {
    // SAFETY: an all-zero `sigaction` is valid; `sigaction` with a null
    // new action only writes `old`.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGINT, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// RAII guard for the parent-side duplicates made by `spawn_host` for
/// ITEM-048 #48.2's `extra_fds`. Each duplicate is a descriptor the
/// parent allocated with `F_DUPFD_CLOEXEC` solely to carry over the
/// `std::process::Command::spawn()` clone; after spawn returns the
/// parent never needs it again (the child has its own copy from the
/// clone, and pre_exec has already dup2'd it onto the target).
/// Closing on drop covers both the pre-spawn error path (an earlier
/// dup succeeded, a later one failed) and the post-spawn cleanup.
#[cfg(not(target_vendor = "sie"))]
struct CloexecDups {
    fds: [c_int; 8],
    count: usize,
}

#[cfg(not(target_vendor = "sie"))]
impl Drop for CloexecDups {
    fn drop(&mut self) {
        let mut i = 0usize;
        while i < self.count {
            if self.fds[i] >= 0 {
                unsafe { libc::close(self.fds[i]) };
                self.fds[i] = -1;
            }
            i += 1;
        }
    }
}

#[cfg(not(target_vendor = "sie"))]
fn host_stdio(k: StdioFd) -> io::Result<std::process::Stdio> {
    Ok(match k {
        StdioFd::Pipe => std::process::Stdio::piped(),
        StdioFd::Inherit => std::process::Stdio::inherit(),
        StdioFd::Null => std::process::Stdio::null(),
        StdioFd::Fd(fd) => {
            // Duplicate, as the PS5 path does: the caller keeps fd. The
            // duplicate is close-on-exec: std's spawn dup2s it onto the
            // child's 0/1/2 (which clears the flag there), and a plain
            // dup would leak into any other child forked meanwhile from
            // another thread -- e.g. a shell pipeline's next stage, which
            // then holds its own stdin pipe's write end and never sees
            // EOF. (The PS5 path needs no flag: an RFCFDG child starts
            // with an empty table and rdups only its three slots.)
            let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
            if dup < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: dup just returned a fresh descriptor nobody else owns.
            std::process::Stdio::from(unsafe { std::os::fd::OwnedFd::from_raw_fd(dup) })
        }
    })
}

#[cfg(not(target_vendor = "sie"))]
fn child_fd_to_file<T: IntoRawFd>(t: T) -> File {
    let fd = t.into_raw_fd();
    unsafe { File::from_raw_fd(fd) }
}

// -------------------------------------------------------------------
// Child API
// -------------------------------------------------------------------

/// Test-only constructor + offset reporter for `Child`, used by
/// `host-tests/tests/forked_child_layout.rs` (ITEM-079 #79.17 desk) to
/// inspect in-memory layout. Not part of the public API; the struct
/// itself keeps private fields in production use.
#[doc(hidden)]
pub struct ChildCtor;

impl ChildCtor {
    /// Build a `Child { pid, forked: Some(ForkedChild{sock, pid, None}),
    /// waited: None, std streams: None, host_child: None }` without
    /// going through `spawn_forkd`. Not for production code.
    #[doc(hidden)]
    pub fn new_for_test(pid: libc::pid_t, sock: c_int) -> Child {
        Child {
            pid,
            stdin: None,
            stdout: None,
            stderr: None,
            waited: None,
            forked: Some(crate::platform::forkd::client::ForkedChildCtor::new_for_test(
                sock, pid,
            )),
            #[cfg(target_vendor = "sie")]
            forwarded: 0,
            #[cfg(target_vendor = "sie")]
            stop_seen: None,
            #[cfg(not(target_vendor = "sie"))]
            host_child: None,
        }
    }

    /// Byte offsets of the fields that exist on every target.
    #[doc(hidden)]
    pub fn field_offsets() -> ChildFieldOffsets {
        ChildFieldOffsets {
            pid: std::mem::offset_of!(Child, pid),
            stdin: std::mem::offset_of!(Child, stdin),
            stdout: std::mem::offset_of!(Child, stdout),
            stderr: std::mem::offset_of!(Child, stderr),
            waited: std::mem::offset_of!(Child, waited),
            forked: std::mem::offset_of!(Child, forked),
            #[cfg(not(target_vendor = "sie"))]
            host_child: std::mem::offset_of!(Child, host_child),
        }
    }
}

/// Byte offsets of `Child`'s fields, for the layout probe.
#[doc(hidden)]
pub struct ChildFieldOffsets {
    pub pid: usize,
    pub stdin: usize,
    pub stdout: usize,
    pub stderr: usize,
    pub waited: usize,
    pub forked: usize,
    #[cfg(not(target_vendor = "sie"))]
    pub host_child: usize,
}

impl Child {
    /// This child's pid.
    pub fn pid(&self) -> libc::pid_t {
        match &self.forked {
            Some(f) => f.pid(),
            None => self.pid,
        }
    }

    /// True when this command runs on the fork server: its wait, `kill`
    /// and `wait_async` go through the per-command socket (ITEM-151:
    /// `sh`'s spawner picks its yielding wait by this).
    pub fn is_forked(&self) -> bool {
        self.forked.is_some()
    }

    /// Non-blocking poll: returns `Ok(Some(status))` once the child
    /// has been reaped, `Ok(None)` while `timeout` has not elapsed
    /// and the child is still running, and propagates I/O errors
    /// otherwise.
    ///
    /// The loop lifts the shape (not the code) of
    /// `tools/spawn-accept/src/main.rs` `wait_child_raw`: poll
    /// `waitpid(.., WNOHANG)` on a 10 ms tick; translate ECHILD into
    /// `ExitStatus::Crashed` per 23.1's decode table.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<Option<ExitStatus>> {
        if let Some(s) = self.waited {
            return Ok(Some(s));
        }
        if let Some(f) = self.forked.as_mut() {
            let r = f.wait_timeout(timeout)?;
            if let Some(st) = r {
                self.waited = Some(st);
            }
            return Ok(r);
        }
        let poll = Duration::from_millis(10);
        let start = Instant::now();
        loop {
            match self.try_reap()? {
                Some(status) => {
                    // A stop is not a reap (#224): a later poll may still
                    // reap the real death.
                    if !matches!(status, ExitStatus::Stopped(_)) {
                        self.waited = Some(status);
                    }
                    return Ok(Some(status));
                }
                None => {
                    if start.elapsed() >= timeout {
                        return Ok(None);
                    }
                    std::thread::sleep(poll);
                }
            }
        }
    }

    /// Blocking wait. On the host this delegates to
    /// `std::process::Child::wait`; on the PS5 target it drives
    /// `waitpid` until the kernel reaps the child or returns ECHILD.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        if let Some(s) = self.waited {
            return Ok(s);
        }
        if let Some(f) = self.forked.as_mut() {
            let st = f.wait()?;
            self.waited = Some(st);
            return Ok(st);
        }
        #[cfg(not(target_vendor = "sie"))]
        {
            if let Some(mut h) = self.host_child.take() {
                let st = h.wait()?;
                let out = exit_status_from_std(st);
                self.waited = Some(out);
                return Ok(out);
            }
        }
        // #224: a stop already reported stays reported. Its `waitpid` will
        // not report it again, so a second blocking wait would hang: take a
        // death if one is there, else give the stop back.
        #[cfg(target_vendor = "sie")]
        if let Some((sig, false)) = self.stop_seen {
            return match self.try_reap()? {
                Some(st) if !matches!(st, ExitStatus::Stopped(_)) => {
                    self.waited = Some(st);
                    Ok(st)
                }
                _ => Ok(ExitStatus::Stopped(sig)),
            };
        }
        // PS5 or no std-child: block on waitpid.
        // `continue` exists only under `target_vendor = "sie"` (#224), so the host build never loops.
        #[cfg_attr(not(target_vendor = "sie"), allow(clippy::never_loop))]
        loop {
            let mut raw: c_int = 0;
            // `emul::waitpid`: the console's crash shape under `ps5-emul` (#215).
            let r = crate::platform::emul::waitpid(self.pid, &mut raw, 0);
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ECHILD) {
                    let out = decode(0, true);
                    self.waited = Some(out);
                    return Ok(out);
                }
                return Err(e);
            }
            let out = decode(raw, false);
            if let ExitStatus::Stopped(_) = out {
                // #224: `PT_KILL` accepted -> wait for the death; else the
                // stop stands and is reported, not cached (not a reap).
                #[cfg(target_vendor = "sie")]
                if end_console_stop(self.pid, raw, &mut self.stop_seen) {
                    continue;
                }
                return Ok(out);
            }
            #[cfg(target_vendor = "sie")]
            let out = loader_forwarded_status(out, self.forwarded);
            self.waited = Some(out);
            return Ok(out);
        }
    }

    /// Async blocking wait: on a forked-sh child (`forked.is_some()`),
    /// await the `Exited` reply on the per-command socket through
    /// tokio's current-thread I/O driver without spawning any OS thread.
    /// Elsewhere (direct loader child, host std::process child) this
    /// falls back to the blocking `wait`.
    ///
    /// ITEM-079 #79.17: the fork-child's first `spawn_blocking(move ||
    /// child.wait())` created the current-thread runtime's first worker
    /// thread; the `{applet pid, -1}` writer in 79.14 fits Sony thread/
    /// libc state not reset across fork (CLAUDE.md "Child-process
    /// scheme" already bans thread-pool init in a forked command). The
    /// fork child routes `process::spawn` through `external_client()`,
    /// so `self.forked` is always `Some` on PS5 and the single-threaded
    /// path applies.
    pub async fn wait_async(&mut self) -> io::Result<ExitStatus> {
        if let Some(s) = self.waited {
            return Ok(s);
        }
        if let Some(f) = self.forked.as_mut() {
            let st = f.wait_async().await?;
            self.waited = Some(st);
            return Ok(st);
        }
        // Non-forkd paths (host tests with std::process::Child; direct
        // loader children on PS5) stay on the blocking wait. These are
        // not invoked from the fork child's SpawnLauncher, so no fork-
        // child thread is created here.
        self.wait()
    }

    /// Signal the child with `sig` (e.g. `libc::SIGKILL`).
    pub fn kill(&mut self, sig: c_int) -> io::Result<()> {
        if let Some(f) = self.forked.as_mut() {
            return f.kill(sig);
        }
        // A direct child on the console is loader-spawned: SIGINT goes as
        // SIGTERM whatever its disposition (`loader_forward_signal`, #213;
        // #225 kept it unconditional, 2026-12-10).
        #[cfg(target_vendor = "sie")]
        let sig = {
            let s = loader_forward_signal(sig);
            if s != sig {
                self.forwarded = sig;
            }
            s
        };
        let r = unsafe { libc::kill(self.pid, sig) };
        if r != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Non-blocking single-shot reap. Returns `Ok(Some(status))` once
    /// the child has been reaped, `Ok(None)` if it is still running.
    fn try_reap(&mut self) -> io::Result<Option<ExitStatus>> {
        #[cfg(not(target_vendor = "sie"))]
        {
            if let Some(h) = self.host_child.as_mut() {
                return match h.try_wait()? {
                    Some(st) => {
                        // std::process::Child's own reap: drop it so
                        // wait() does not try to reap again.
                        let _ = self.host_child.take();
                        Ok(Some(exit_status_from_std(st)))
                    }
                    None => Ok(None),
                };
            }
        }
        let mut raw: c_int = 0;
        let r = crate::platform::emul::waitpid(self.pid, &mut raw, libc::WNOHANG);
        if r == 0 {
            return Ok(None);
        }
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ECHILD) {
                return Ok(Some(decode(0, true)));
            }
            return Err(e);
        }
        // r == pid: child reaped, or (#224) reported stopped.
        let out = decode(raw, false);
        #[cfg(target_vendor = "sie")]
        {
            if let ExitStatus::Stopped(_) = out {
                // `PT_KILL` accepted: still running until a later poll
                // reaps the death; else report the stop (kept, not reaped).
                if end_console_stop(self.pid, raw, &mut self.stop_seen) {
                    return Ok(None);
                }
                return Ok(Some(out));
            }
            Ok(Some(loader_forwarded_status(out, self.forwarded)))
        }
        #[cfg(not(target_vendor = "sie"))]
        Ok(Some(out))
    }
}

#[cfg(not(target_vendor = "sie"))]
fn exit_status_from_std(st: std::process::ExitStatus) -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = st.code() {
        // code is i32; clamp to u8 (shell exit codes are 0..=255).
        return ExitStatus::Exited((code & 0xFF) as u8);
    }
    if let Some(sig) = st.signal() {
        // Under `ps5-emul` a fault death is the console's raw 0, which
        // `decode` reads as `Crashed` (#215); otherwise the identity.
        if crate::platform::emul::console_wait_status(st.into_raw()) == 0 {
            return ExitStatus::Crashed;
        }
        return ExitStatus::Signaled(sig);
    }
    ExitStatus::Crashed
}

// -------------------------------------------------------------------
// Bounded pipe drain (#41.6, findings F3 and F9)
// -------------------------------------------------------------------

/// How `drain_until` ended.
#[derive(Debug)]
pub enum DrainEnd {
    /// The pipe reached EOF: every write end is closed.
    Eof,
    /// `stop` returned true first; the pipe may still have writers (a
    /// grandchild holding the child's stdout/stderr, or a hung child).
    Stopped,
    /// A read or poll error ended the drain; output may be lost.
    Failed(io::Error),
}

/// Read `fd` until EOF, handing each chunk to `on_chunk`, but give up as
/// soon as `stop()` returns true. `stop` is asked before every read and
/// at least once per `tick` while the pipe is idle, so the drain ends
/// within one `tick` of `stop` turning true even while some other
/// process keeps the write end open (or keeps writing). A plain blocking
/// `read` loop never returns in that case and pins the read end, its
/// thread and whatever waits on it (41.2's F3 and F9). Does not close
/// `fd`; the caller owns it.
pub fn drain_until(
    fd: c_int,
    tick: Duration,
    mut stop: impl FnMut() -> bool,
    mut on_chunk: impl FnMut(&[u8]),
) -> DrainEnd {
    let mut buf = [0u8; 16 * 1024];
    let ms = tick.as_millis().min(c_int::MAX as u128) as c_int;
    loop {
        if stop() {
            return DrainEnd::Stopped;
        }
        let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // SAFETY: one live pollfd.
        let r = unsafe { libc::poll(&mut p, 1, ms) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return DrainEnd::Failed(e);
        }
        if r == 0 {
            continue;
        }
        if p.revents & libc::POLLNVAL != 0 {
            return DrainEnd::Failed(io::Error::from_raw_os_error(libc::EBADF));
        }
        // POLLIN, POLLHUP or POLLERR: read says which (data, EOF, error).
        // SAFETY: `buf` is live and writable for its full length.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n == 0 {
            return DrainEnd::Eof;
        }
        if n < 0 {
            let e = io::Error::last_os_error();
            if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) {
                continue;
            }
            return DrainEnd::Failed(e);
        }
        on_chunk(&buf[..n as usize]);
    }
}

// -------------------------------------------------------------------
// Tests
// -------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::forkd::client::Client as ForkdClient;
    use crate::platform::forkd::proto;

    // ----- ps5-emul (ITEM-215): the host std path reads a fault as the console does -----

    #[cfg(feature = "ps5-emul")]
    #[test]
    fn emul_std_fault_death_is_crashed_and_a_kill_stays_signaled() {
        use std::os::unix::process::ExitStatusExt;
        let st = |raw| exit_status_from_std(std::process::ExitStatus::from_raw(raw));
        assert_eq!(st(libc::SIGSEGV), ExitStatus::Crashed);
        assert_eq!(st(libc::SIGABRT | 0x80), ExitStatus::Crashed);
        assert_eq!(st(libc::SIGKILL), ExitStatus::Signaled(libc::SIGKILL));
        assert_eq!(st(libc::SIGTERM), ExitStatus::Signaled(libc::SIGTERM));
        assert_eq!(st(3 << 8), ExitStatus::Exited(3));
    }

    // ----- decode() table (23.1 live-measured, 2026-11-19 PST) -----

    #[test]
    fn decode_raw_80_is_exit_zero() {
        // 20/20 trials of clean exit(0) returned raw 0x80.
        assert_eq!(decode(0x80, false), ExitStatus::Exited(0));
    }

    #[test]
    fn decode_raw_780_is_exit_seven() {
        // 20/20 trials of exit(7) returned raw 0x780 (WEXITSTATUS 7).
        assert_eq!(decode(0x780, false), ExitStatus::Exited(7));
    }

    #[test]
    fn decode_raw_zero_is_crashed() {
        // 20/20 trials of uncaught SIGSEGV returned raw 0x00 after a
        // Syscore coredump interception. Crash and clean exit(0) stay
        // distinguishable because raw != 0x80.
        assert_eq!(decode(0x00, false), ExitStatus::Crashed);
    }

    #[test]
    fn decode_raw_09_is_signaled_nine() {
        // 20/20 trials of kill -9 on a sleeping child returned raw 0x09.
        assert_eq!(decode(0x09, false), ExitStatus::Signaled(9));
    }

    #[test]
    fn decode_raw_0f_is_signaled_fifteen() {
        // 20/20 trials of kill -15 returned raw 0x0f.
        assert_eq!(decode(0x0f, false), ExitStatus::Signaled(15));
    }

    #[test]
    fn decode_echild_is_crashed() {
        // Not observed in 23.1's run but spec section 11 names it:
        // Syscore already reaped the zombie; treat as crash.
        assert_eq!(decode(0, true), ExitStatus::Crashed);
    }

    #[test]
    fn decode_echild_overrides_raw() {
        // echild=true wins over any raw value: the raw is stale.
        assert_eq!(decode(0x80, true), ExitStatus::Crashed);
        assert_eq!(decode(0x780, true), ExitStatus::Crashed);
    }

    #[test]
    fn decode_stopped_is_stopped_224() {
        // low == 0x7F means WIFSTOPPED; WSTOPSIG in bits 8-15. The #213
        // console stop is raw 0x117f (SIGSTOP); it is not a death (#224).
        assert_eq!(decode(0x117F, false), ExitStatus::Stopped(libc::SIGSTOP));
        assert_eq!(decode(0x7F, false), ExitStatus::Stopped(0));
        assert!(!ExitStatus::Stopped(17).success());
    }

    #[test]
    fn exit_status_success_only_on_zero_exit() {
        assert!(ExitStatus::Exited(0).success());
        assert!(!ExitStatus::Exited(7).success());
        assert!(!ExitStatus::Signaled(9).success());
        assert!(!ExitStatus::Crashed.success());
    }

    #[test]
    fn loader_forward_signal_213() {
        // #213/#225: SIGINT to a loader child goes as SIGTERM; nothing else changes.
        assert_eq!(loader_forward_signal(libc::SIGINT), libc::SIGTERM);
        for sig in [libc::SIGWINCH, libc::SIGTERM, libc::SIGKILL, libc::SIGHUP, 0] {
            assert_eq!(loader_forward_signal(sig), sig);
        }
    }

    #[test]
    fn loader_forwarded_status_223() {
        // A SIGTERM death after a translated signal reads back as that signal.
        let term = ExitStatus::Signaled(libc::SIGTERM);
        for sig in [libc::SIGINT, libc::SIGHUP, libc::SIGQUIT, libc::SIGUSR1] {
            assert_eq!(loader_forwarded_status(term, sig), ExitStatus::Signaled(sig));
        }
        // Untranslated, or any other status: unchanged.
        assert_eq!(loader_forwarded_status(term, 0), term);
        for st in [ExitStatus::Exited(0), ExitStatus::Exited(3), ExitStatus::Signaled(9), ExitStatus::Crashed] {
            assert_eq!(loader_forwarded_status(st, libc::SIGINT), st);
        }
    }

    // ----- Real host spawn/wait/kill through the same interface -----

    #[cfg(not(target_vendor = "sie"))]
    fn cmd_sh(script: &str) -> Command {
        use std::ffi::CString;
        Command {
            path: PathBuf::from("/bin/sh"),
            argv: vec![
                CString::new("sh").unwrap(),
                CString::new("-c").unwrap(),
                CString::new(script).unwrap(),
            ],
            env: Vec::new(),
            cwd: None,
            extra_fds: [None; 8],
        }
    }

    /// ITEM-215: a real host child that dies of SIGSEGV, through `spawn`
    /// and `Child::wait` (the std path), reads as the console's crash.
    #[cfg(all(feature = "ps5-emul", not(target_vendor = "sie")))]
    #[test]
    fn emul_host_spawn_segv_child_waits_as_crashed() {
        let cmd = cmd_sh("kill -SEGV $$");
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn /bin/sh kill -SEGV");
        assert_eq!(child.wait().expect("wait"), ExitStatus::Crashed);
    }

    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_exit_seven() {
        let cmd = cmd_sh("exit 7");
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn /bin/sh exit 7");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(7));
    }

    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_exit_zero() {
        let cmd = cmd_sh("exit 0");
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn /bin/sh exit 0");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        assert!(st.success());
    }

    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_kill_signaled_nine() {
        // Sleep long enough that the test can send SIGKILL before the
        // child would exit naturally.
        let cmd = cmd_sh("sleep 30");
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn /bin/sh sleep");
        child.kill(libc::SIGKILL).expect("kill -9");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Signaled(9));
    }

    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_wait_timeout_returns_none_then_some() {
        // A short-lived sleep: wait_timeout with a very short budget
        // first returns None, then after the sleep ends it returns Some.
        let cmd = cmd_sh("sleep 0.2");
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn /bin/sh short sleep");
        let first = child.wait_timeout(Duration::from_millis(20)).expect("poll 1");
        // The 20 ms budget is well under the 200 ms sleep, so we expect
        // None here on any reasonable host. If the host is extremely
        // slow we allow Some(Exited(0)) as a fallback.
        if first.is_some() {
            assert_eq!(first, Some(ExitStatus::Exited(0)));
            return;
        }
        // Give the child enough time to finish, then poll again.
        let second = child
            .wait_timeout(Duration::from_secs(5))
            .expect("poll 2");
        assert_eq!(second, Some(ExitStatus::Exited(0)));
    }

    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_pipes_stdout() {
        // Prove the Pipe wiring: /bin/sh prints "hello" to stdout and
        // the parent reads it off the returned File handle.
        use std::io::Read;
        let cmd = cmd_sh("printf hello");
        let mut child = spawn(
            &cmd,
            Stdio {
                stdin: StdioFd::Null,
                stdout: StdioFd::Pipe,
                stderr: StdioFd::Null,
            },
        )
        .expect("spawn /bin/sh printf");
        let mut out = String::new();
        child
            .stdout
            .as_mut()
            .expect("stdout pipe present")
            .read_to_string(&mut out)
            .expect("read stdout");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        assert_eq!(out, "hello");
    }

    // --- StdioFd::Fd: a caller-owned descriptor (#27.3) ---

    /// The child writes into a pipe the caller made; the caller reads it
    /// back after closing its own write end. Exercises the host spawn
    /// path's Fd wiring the way a shell pipeline stage uses it.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_stdout_to_caller_fd() {
        use std::io::Read;
        let (r, w) = checked_pipe().expect("pipe");
        let cmd = cmd_sh("printf piped");
        let mut child = spawn(
            &cmd,
            Stdio { stdin: StdioFd::Null, stdout: StdioFd::Fd(w), stderr: StdioFd::Null },
        )
        .expect("spawn with Fd stdout");
        assert!(child.stdout.is_none(), "Fd slot must not hand back a parent File");
        // The caller still owns w (spawn used a duplicate): close it so
        // the read below sees EOF once the child exits.
        assert!(fd_open(w));
        unsafe { libc::close(w) };
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        let mut out = String::new();
        unsafe { File::from_raw_fd(r) }.read_to_string(&mut out).expect("read");
        assert_eq!(out, "piped");
    }

    /// The child reads stdin from a caller-owned pipe read end.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_stdin_from_caller_fd() {
        use std::io::Read;
        let (r, w) = checked_pipe().expect("pipe");
        let msg = b"abc\n";
        assert_eq!(unsafe { libc::write(w, msg.as_ptr() as *const _, msg.len()) }, 4);
        unsafe { libc::close(w) };
        let cmd = cmd_sh("read x; printf \"%s\" \"$x\"");
        let mut child = spawn(
            &cmd,
            Stdio { stdin: StdioFd::Fd(r), stdout: StdioFd::Pipe, stderr: StdioFd::Null },
        )
        .expect("spawn with Fd stdin");
        unsafe { libc::close(r) };
        let mut out = String::new();
        child.stdout.as_mut().unwrap().read_to_string(&mut out).expect("read");
        assert_eq!(child.wait().expect("wait"), ExitStatus::Exited(0));
        assert_eq!(out, "abc");
    }

    /// open_slot(Fd) hands the child a duplicate and owns only that:
    /// dropping the slot leaves the caller's descriptor open.
    #[test]
    fn open_slot_fd_dups_and_leaves_caller_fd_open() {
        let (r, w) = checked_pipe().expect("pipe");
        let slot = open_slot(StdioFd::Fd(w), Dir::ChildWrites).expect("open_slot");
        assert_ne!(slot.child_fd, w);
        assert!(slot.parent_fd.is_none());
        // The duplicate reaches the same pipe.
        let b = [7u8];
        assert_eq!(unsafe { libc::write(slot.child_fd, b.as_ptr() as *const _, 1) }, 1);
        let mut rb = [0u8];
        assert_eq!(unsafe { libc::read(r, rb.as_mut_ptr() as *mut _, 1) }, 1);
        assert_eq!(rb, b);
        drop(slot);
        assert!(fd_open(w), "caller's fd must survive the slot");
        unsafe {
            libc::close(r);
            libc::close(w);
        }
    }

    /// A bad caller fd fails before any child exists, on both paths.
    #[test]
    fn fd_slot_with_bad_descriptor_is_ebadf() {
        let e = open_slot(StdioFd::Fd(-1), Dir::ChildReads).err().expect("EBADF");
        assert_eq!(e.raw_os_error(), Some(libc::EBADF));
        #[cfg(not(target_vendor = "sie"))]
        {
            let cmd = cmd_sh("exit 0");
            let e = spawn(
                &cmd,
                Stdio { stdin: StdioFd::Fd(-1), stdout: StdioFd::Null, stderr: StdioFd::Null },
            )
            .err()
            .expect("spawn must fail");
            assert_eq!(e.raw_os_error(), Some(libc::EBADF));
        }
    }

    // --- open_slots: early-return cleanup (#41.3) ---

    fn fd_open(fd: c_int) -> bool {
        // SAFETY: F_GETFD only queries the descriptor.
        unsafe { libc::fcntl(fd, libc::F_GETFD) != -1 }
    }

    /// Run `open_slots` with the opener failing on call number `fail_at`
    /// (0-based); earlier calls make real pipe slots. Returns every fd
    /// the opener handed out.
    fn run_failing_at(fail_at: usize) -> Vec<c_int> {
        let mut handed = Vec::new();
        let mut n = 0usize;
        let stdio = Stdio {
            stdin: StdioFd::Pipe,
            stdout: StdioFd::Pipe,
            stderr: StdioFd::Pipe,
        };
        let r = open_slots(&stdio, |k, d| {
            let i = n;
            n += 1;
            if i == fail_at {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
            let s = open_slot(k, d)?;
            handed.push(s.child_fd);
            handed.extend(s.parent_fd);
            Ok(s)
        });
        assert!(r.is_err());
        handed
    }

    // Other tests open/close fds on parallel threads and can reuse a
    // freed number, so a pass needs one attempt where every handed-out fd
    // reads closed; a leak is never seen closed in any attempt.
    fn assert_closed_after_failure(fail_at: usize) {
        for _ in 0..50 {
            let handed = run_failing_at(fail_at);
            assert_eq!(handed.len(), 2 * fail_at);
            if handed.iter().all(|&fd| !fd_open(fd)) {
                return;
            }
        }
        panic!("slots opened before failure {} stayed open", fail_at);
    }

    #[test]
    fn open_slots_closes_first_slot_when_second_fails() {
        assert_closed_after_failure(1);
    }

    #[test]
    fn open_slots_closes_two_slots_when_third_fails() {
        assert_closed_after_failure(2);
    }

    // --- checked_pipe / probe_pipe (#41.5) ---

    fn raw_pipe() -> (c_int, c_int) {
        let mut p = [0 as c_int; 2];
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        (p[0], p[1])
    }

    /// A good pipe passes the probe and comes back empty: nothing is
    /// readable on its read end afterwards.
    #[test]
    fn checked_pipe_returns_an_empty_working_pipe() {
        let (r, w) = checked_pipe().expect("checked_pipe");
        let mut p = libc::pollfd { fd: r, events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut p, 1, 0) }, 0, "probe byte left behind");
        unsafe {
            libc::close(r);
            libc::close(w);
        }
    }

    /// A pipe whose first write fails (here EPIPE: the read end is gone;
    /// on an exhausted console ENOMEM) is an error at the Write stage.
    /// The test process ignores SIGPIPE (Rust std), so write returns -1.
    #[test]
    fn probe_pipe_write_failure_is_an_error() {
        let (r, w) = raw_pipe();
        unsafe { libc::close(r) };
        let (r2, w2) = raw_pipe();
        let e = probe_pipe(r2, w).unwrap_err();
        assert_eq!(e, PipeError { stage: PipeStage::Write, errno: libc::EPIPE });
        assert!(e.to_string().contains("cannot carry bytes"), "{e}");
        unsafe {
            libc::close(w);
            libc::close(r2);
            libc::close(w2);
        }
    }

    /// The exhaustion shape's reader side: the write "succeeds" somewhere
    /// else and the read end sees EOF. Simulated with the write going to
    /// a second pipe and the read end's own writer closed.
    #[test]
    fn probe_pipe_read_eof_is_an_error() {
        let (r, w) = raw_pipe();
        unsafe { libc::close(w) };
        let (r2, w2) = raw_pipe();
        let e = probe_pipe(r, w2).unwrap_err();
        assert_eq!(e, PipeError { stage: PipeStage::Read, errno: 0 });
        assert!(e.to_string().contains("EOF"), "{e}");
        let io: io::Error = e.into();
        assert_eq!(io.kind(), io::ErrorKind::UnexpectedEof);
        unsafe {
            libc::close(r);
            libc::close(r2);
            libc::close(w2);
        }
    }

    /// ENOMEM at any stage names the cause the client sees.
    #[test]
    fn enomem_reads_as_pipe_space_exhausted() {
        for stage in [PipeStage::Create, PipeStage::Write, PipeStage::Read] {
            let e = PipeError { stage, errno: libc::ENOMEM };
            assert!(e.to_string().starts_with("pipe space exhausted"), "{e}");
            let io: io::Error = e.into();
            assert_eq!(io.kind(), io::ErrorKind::OutOfMemory);
            assert!(io.to_string().starts_with("pipe space exhausted"), "{io}");
        }
        let e = PipeError { stage: PipeStage::Create, errno: libc::EMFILE };
        assert!(e.to_string().starts_with("pipe() failed: "), "{e}");
    }

    #[test]
    fn open_slots_success_keeps_all_slots_open() {
        let stdio = Stdio {
            stdin: StdioFd::Pipe,
            stdout: StdioFd::Pipe,
            stderr: StdioFd::Null,
        };
        let slots = open_slots(&stdio, open_slot).expect("open");
        let fds: Vec<c_int> = slots
            .iter()
            .flat_map(|s| std::iter::once(s.child_fd).chain(s.parent_fd))
            .collect();
        assert_eq!(fds.len(), 5);
        assert!(fds.iter().all(|&fd| fd_open(fd)));
    }

    // ----- drain_until (#41.6 F3/F9) -----

    /// A write end that stays open must not pin the drain once `stop`
    /// turns true.
    #[test]
    fn drain_until_stops_while_a_writer_holds_the_pipe() {
        let (r, w) = checked_pipe().expect("pipe");
        let msg = b"hello";
        assert_eq!(unsafe { libc::write(w, msg.as_ptr() as *const _, msg.len()) }, 5);
        let start = Instant::now();
        let mut got = Vec::new();
        let end = drain_until(
            r,
            Duration::from_millis(10),
            || start.elapsed() >= Duration::from_millis(200),
            |c| got.extend_from_slice(c),
        );
        assert!(matches!(end, DrainEnd::Stopped), "{end:?}");
        assert_eq!(got, msg);
        assert!(start.elapsed() < Duration::from_secs(5));
        unsafe {
            libc::close(r);
            libc::close(w);
        }
    }

    /// With every writer gone the drain ends at EOF with all the data.
    #[test]
    fn drain_until_reads_to_eof() {
        let (r, w) = checked_pipe().expect("pipe");
        let msg = b"all of it";
        assert_eq!(unsafe { libc::write(w, msg.as_ptr() as *const _, msg.len()) }, 9);
        unsafe { libc::close(w) };
        let mut got = Vec::new();
        let end = drain_until(r, Duration::from_millis(10), || false, |c| got.extend_from_slice(c));
        assert!(matches!(end, DrainEnd::Eof), "{end:?}");
        assert_eq!(got, msg);
        unsafe { libc::close(r) };
    }

    // --- ITEM-048 #48.2: Command::extra_fds (host-mapped) -------------

    /// The child writes to fd 3 and fd 5 the caller handed it through
    /// `Command::extra_fds`; the caller reads both back after closing
    /// its own write ends. Exercises the host spawn path's pre_exec
    /// dup2 hook end-to-end.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn host_spawn_writes_to_extra_fds_3_and_5() {
        use std::io::Read;
        let (r3, w3) = checked_pipe().expect("pipe 3");
        let (r5, w5) = checked_pipe().expect("pipe 5");
        let mut cmd = cmd_sh("printf three >&3; printf five >&5");
        cmd.extra_fds[0] = Some((3, w3));
        cmd.extra_fds[1] = Some((5, w5));
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn with extra_fds");
        // Caller still owns w3 and w5: spawn used duplicates.
        assert!(fd_open(w3), "caller's w3 must survive the spawn");
        assert!(fd_open(w5), "caller's w5 must survive the spawn");
        // Close so the reads below see EOF once the child exits.
        unsafe {
            libc::close(w3);
            libc::close(w5);
        }
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        let mut out3 = String::new();
        unsafe { File::from_raw_fd(r3) }
            .read_to_string(&mut out3)
            .expect("read r3");
        assert_eq!(out3, "three");
        let mut out5 = String::new();
        unsafe { File::from_raw_fd(r5) }
            .read_to_string(&mut out5)
            .expect("read r5");
        assert_eq!(out5, "five");
    }

    /// A `child_fd <= 2` collides with the stdio triple and is rejected
    /// before any child exists.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn extra_fd_child_fd_le_2_rejected() {
        let mut cmd = cmd_sh("exit 0");
        cmd.extra_fds[0] = Some((2, 0));
        let e = spawn(&cmd, Stdio::null()).err().expect("InvalidInput");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// Two entries sharing one `child_fd` are rejected before any
    /// child exists (the child could only have one copy).
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn extra_fd_duplicate_child_fd_rejected() {
        let mut cmd = cmd_sh("exit 0");
        cmd.extra_fds[0] = Some((3, 0));
        cmd.extra_fds[1] = Some((3, 1));
        let e = spawn(&cmd, Stdio::null()).err().expect("InvalidInput");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// A bad `parent_fd` fails the spawn with EBADF at the dup step,
    /// before any child exists.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn extra_fd_bad_parent_fd_is_ebadf() {
        let mut cmd = cmd_sh("exit 0");
        cmd.extra_fds[0] = Some((3, -1));
        let e = spawn(&cmd, Stdio::null()).err().expect("EBADF");
        assert_eq!(e.raw_os_error(), Some(libc::EBADF));
    }

    /// The caller keeps its own `parent_fd` across the spawn call; the
    /// parent-side duplicate is closed internally, but the original
    /// stays open for the caller to use after.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn extra_fd_caller_fd_stays_open_after_spawn() {
        let (r, w) = checked_pipe().expect("pipe");
        let mut cmd = cmd_sh("exit 0");
        cmd.extra_fds[0] = Some((3, w));
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn");
        assert!(fd_open(w), "caller's w must survive the spawn");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        unsafe {
            libc::close(w);
            libc::close(r);
        }
    }

    /// An empty `extra_fds` must take the same path as before #48.2/#48.3
    /// existed (no extra install). The host test here only reaches the
    /// host arm, so it exercises just the dispatch: `validate_extra_fds`
    /// returns `extra_count == 0`, `install_extra_fds`'s PS5-side
    /// `!extra_fds.is_empty()` guard (ITEM-048 #48.3, `loader.rs`
    /// `finish_spawn`) is never taken on that target, and the spawn
    /// succeeds exactly as it did before either row.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn extra_fd_empty_keeps_existing_ps5_arm_compiling() {
        let cmd = cmd_sh("exit 0");
        // The default Command::new sets extra_fds to [None; 8]; cmd_sh
        // builds a struct literal that matches it.
        let mut child = spawn(&cmd, Stdio::null()).expect("spawn empty extras");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
    }

    // --- validate_extra_fds unit shape (no spawn) ---------------------

    #[test]
    fn validate_extra_fds_empty_is_count_zero() {
        let arr: [Option<(c_int, c_int)>; 8] = [None; 8];
        let (_out, count) = validate_extra_fds(&arr).expect("ok");
        assert_eq!(count, 0);
    }

    #[test]
    fn validate_extra_fds_rejects_low_child_fd() {
        let mut arr: [Option<(c_int, c_int)>; 8] = [None; 8];
        arr[0] = Some((1, 10));
        let e = validate_extra_fds(&arr).expect_err("InvalidInput");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_extra_fds_rejects_duplicate_child_fd() {
        let mut arr: [Option<(c_int, c_int)>; 8] = [None; 8];
        arr[0] = Some((4, 10));
        arr[3] = Some((4, 11));
        let e = validate_extra_fds(&arr).expect_err("InvalidInput");
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    /// A real grandchild keeps the pipe's write end after its parent
    /// exits: the shape of F3 (`sh -c 'sleep 5 &'`). The drain still
    /// ends once `stop` turns true after the direct child is reaped.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn drain_until_ends_with_a_grandchild_holding_stdout() {
        let cmd = cmd_sh("echo out; sleep 5 & exit 0");
        let mut child = spawn(&cmd, Stdio::piped()).expect("spawn");
        let out = child.stdout.take().expect("stdout");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        let reaped_at = Instant::now();
        let mut got = Vec::new();
        let end = drain_until(
            std::os::fd::AsRawFd::as_raw_fd(&out),
            Duration::from_millis(10),
            || reaped_at.elapsed() >= Duration::from_millis(300),
            |c| got.extend_from_slice(c),
        );
        assert!(matches!(end, DrainEnd::Stopped), "{end:?}");
        assert_eq!(got, b"out\n");
        assert!(reaped_at.elapsed() < Duration::from_secs(5));
    }

    // ----- fork-server routing (64.9) -----

    /// The routing rule: `sh` with a server up and not disabled -> the
    /// fork server; any other program, no server, or disabled -> loader.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn route_decision_rules() {
        let sh_cmd = cmd_sh("exit 0");
        let ls_cmd = Command {
            path: PathBuf::from("/bin/ls"),
            argv: vec![],
            env: vec![],
            cwd: None,
            extra_fds: [None; 8],
        };
        // The routing only reads presence, never the fd, so -1 is fine.
        let dummy = ForkdClient::new(-1);

        assert!(matches!(route_decision(&sh_cmd, Some(&dummy), false), Route::Forkd(_)));
        assert!(matches!(route_decision(&ls_cmd, Some(&dummy), false), Route::Loader));
        assert!(matches!(route_decision(&sh_cmd, None, false), Route::Loader));
        assert!(matches!(route_decision(&sh_cmd, Some(&dummy), true), Route::Loader));
    }

    /// `spawn_routed` against a host fake server: `sh` goes to the fork
    /// server, the client sends the `Run` and reads `Started`/`Exited`,
    /// and the returned `Child` reports the same `ExitStatus` the loader
    /// path would give.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn spawn_routed_to_forkd_runs_a_command() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = ForkdClient::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let body = proto::recv_frame(b, &mut fds).expect("recv Run");
            let run = proto::decode_run(&body).expect("decode Run");
            assert_eq!(run.argv[0], b"sh");
            assert_eq!(fds.len(), proto::RUN_FD_COUNT);
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(7));
            proto::send_frame(cmd_sock, &body, &[]).expect("Started");
            let body = proto::encode_server_msg(&proto::ServerMsg::Exited {
                raw: 0x80,
                byte: Some(0),
            });
            proto::send_frame(cmd_sock, &body, &[]).expect("Exited");
            unsafe { libc::close(cmd_sock) };
        });

        let cmd = cmd_sh("true");
        let mut child = spawn_routed(&cmd, Stdio::piped(), Some(&client)).expect("spawn via forkd");
        assert_eq!(child.pid(), 7);
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        server.join().unwrap();
    }

    /// `spawn_routed` with no server routes `sh` to the loader (the 64.9
    /// default until 64.11 supplies a handle).
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn spawn_routed_without_server_uses_loader() {
        let cmd = cmd_sh("exit 0");
        let mut child = spawn_routed(&cmd, Stdio::null(), None).expect("spawn via loader");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
    }

    /// ITEM-164 (reverses #48.5b): a non-forked caller's `sh` carrying
    /// extra fds (a pty session's `sh` with its control descriptor, fd
    /// 10) goes to the fork server like any other `sh`: the fake server
    /// receives the `Run` naming child fd 10 plus the extra's copy by
    /// SCM_RIGHTS, and a byte written through that copy reaches the
    /// caller's pipe.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn spawn_routed_with_extra_fds_sends_sh_to_forkd() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = ForkdClient::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let body = proto::recv_frame(b, &mut fds).expect("recv Run");
            let run = proto::decode_run(&body).expect("decode Run");
            assert_eq!(run.argv[0], b"sh");
            assert_eq!(run.extra_fds, vec![10]);
            assert_eq!(fds.len(), proto::RUN_FD_COUNT + 1);
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            let extra = fds[proto::RUN_FD_COUNT];
            assert_eq!(unsafe { libc::write(extra, b"X".as_ptr() as *const _, 1) }, 1);
            unsafe { libc::close(extra) };
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let body = proto::encode_server_msg(&proto::ServerMsg::Started(7));
            proto::send_frame(cmd_sock, &body, &[]).expect("Started");
            let body = proto::encode_server_msg(&proto::ServerMsg::Exited {
                raw: 0x80,
                byte: Some(0),
            });
            proto::send_frame(cmd_sock, &body, &[]).expect("Exited");
            unsafe { libc::close(cmd_sock) };
            unsafe { libc::close(b) };
        });

        let mut cmd = cmd_sh("true");
        let (r, w) = checked_pipe().unwrap();
        cmd.extra_fds[0] = Some((10, w));
        let mut child =
            spawn_routed(&cmd, Stdio::null(), Some(&client)).expect("spawn via forkd");
        assert_eq!(child.pid(), 7, "must come from the fork server, not the loader");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        server.join().unwrap();

        unsafe { libc::close(w) };
        let mut buf = [0u8; 4];
        let n = unsafe { libc::read(r, buf.as_mut_ptr() as *mut _, buf.len()) };
        assert_eq!(n, 1, "extra fd never reached the server");
        assert_eq!(&buf[..1], b"X");
        unsafe { libc::close(r) };
    }

    /// ITEM-164 (Fable review): when the server refuses the extras
    /// (`SpawnFailed(ENOTSUP)`, a target colliding with one of its own
    /// descriptors), nothing ran, so the loader takes the command and
    /// installs the extra itself.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn spawn_routed_with_extra_fds_falls_back_to_loader_on_enotsup() {
        let (a, b) = proto::socketpair_stream().unwrap();
        let client = ForkdClient::new(a);
        let server = std::thread::spawn(move || {
            let mut fds = Vec::new();
            let body = proto::recv_frame(b, &mut fds).expect("recv Run");
            proto::decode_run(&body).expect("decode Run");
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            let body = proto::encode_server_msg(&proto::ServerMsg::SpawnFailed(libc::ENOTSUP));
            proto::send_frame(cmd_sock, &body, &[]).expect("SpawnFailed");
            for fd in fds {
                unsafe { libc::close(fd) };
            }
            unsafe { libc::close(b) };
        });

        let mut cmd = cmd_sh("echo hi >&3");
        let (r, w) = checked_pipe().unwrap();
        cmd.extra_fds[0] = Some((3, w));
        let mut child =
            spawn_routed(&cmd, Stdio::null(), Some(&client)).expect("loader fallback");
        assert_ne!(child.pid(), 7);
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));
        server.join().unwrap();

        unsafe { libc::close(w) };
        let mut buf = [0u8; 16];
        let n = unsafe { libc::read(r, buf.as_mut_ptr() as *mut _, buf.len()) };
        assert!(n > 0, "loader child never wrote to its extra fd");
        assert_eq!(&buf[..n as usize], b"hi\n");
        unsafe { libc::close(r) };
    }

    /// With no server (down, or not started), an extras-carrying `sh`
    /// still goes to the loader, which installs the extra itself.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn spawn_routed_with_extra_fds_and_no_server_uses_loader() {
        let mut cmd = cmd_sh("echo hi >&3");
        let (r, w) = checked_pipe().unwrap();
        cmd.extra_fds[0] = Some((3, w));

        let mut child = spawn_routed(&cmd, Stdio::null(), None).expect("spawn via loader");
        let st = child.wait().expect("wait");
        assert_eq!(st, ExitStatus::Exited(0));

        unsafe { libc::close(w) };
        let mut buf = [0u8; 16];
        let n = unsafe { libc::read(r, buf.as_mut_ptr() as *mut _, buf.len()) };
        assert!(n > 0, "child never wrote to its extra fd");
        assert_eq!(&buf[..n as usize], b"hi\n");
        unsafe { libc::close(r) };
    }

    // Note: the OTHER branch -- `forkd::external_client()` is `Some`
    // (this process IS itself a forked `sh` child) -- is not
    // host-testable in THIS binary: `EXTERNAL` is a process-wide
    // `OnceLock` with no test-reset hook, so setting it would leak into
    // every other test here. Since #105.6 that branch no longer
    // refuses extras; it is covered by its own test in the separate
    // `host-tests/tests/spawn_external_client_extra_fds.rs` binary
    // (one process, one `OnceLock` set, one test).

    // ----- ITEM-073: pipe reader unblock when wait errors ------------
    //
    // Mirrors `relay_exec`'s coordination in `src/main.rs`: a waiter
    // thread calls `Child::wait`, a reader thread runs `drain_until`
    // on the child's stdout pipe, and the two share two atomics
    // (`kill`, `reaped`). The reader stops on `kill && reaped`.
    //
    // Live scenario (65.5 Run 1 step 6, 2026-11-23): on fork-server
    // death mid-command the forked `sh`'s per-command socket sees EOF
    // promptly, so `Child::wait` returns an error immediately -- but
    // the orphaned `sh`'s own forked `wc` (held through the server's
    // dup2 at applet-fork time) still holds the stdout/stderr pipe
    // write ends. Without the fix (`reaped` only), `drain_until`
    // blocks until ssh keepalive fires ~30 s later. The fix is to set
    // `kill` from the waiter on a wait error, so the reader's
    // existing `kill && reaped` stop fires within one `KILL_POLL`
    // tick.

    /// Fake forkd server side of a socketpair: receive one `Run`,
    /// send `Started`, close the four fds the Run carried (including
    /// the per-command socket), then wait for the test to flip
    /// `die_now` and exit -- which closes the server's end of the
    /// control channel and the per-command socket, matching a
    /// SIGKILLed fork server.
    #[cfg(not(target_vendor = "sie"))]
    fn dying_fake_forkd(
        server_end: c_int,
        die_now: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> std::thread::JoinHandle<()> {
        use std::sync::atomic::Ordering as AtomicOrdering;
        std::thread::spawn(move || {
            let mut fds = Vec::new();
            let _body = proto::recv_frame(server_end, &mut fds).expect("recv Run");
            assert!(fds.len() >= proto::RUN_FD_COUNT);
            let cmd_sock = fds[proto::FD_CMD_SOCK];
            // Close the stdio-triple copies so the server does not hold
            // them live: the test owns those ends through its own dup.
            for fd in fds.iter().take(3) {
                unsafe { libc::close(*fd) };
            }
            let msg = proto::encode_server_msg(&proto::ServerMsg::Started(1));
            proto::send_frame(cmd_sock, &msg, &[]).expect("send Started");
            // Spin until the test says "die". Kernel then closes both
            // `cmd_sock` and `server_end` (the control fd), which is
            // what the client sees as server death.
            while !die_now.load(AtomicOrdering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            unsafe {
                libc::close(cmd_sock);
                libc::close(server_end);
            }
        })
    }

    /// Simulate the relay_exec coordination: one waiter calling
    /// `forked.wait()` and setting the flags the fix dictates, one
    /// reader running `drain_until`. Returns (waiter_result,
    /// reader_result, elapsed_from_server_death). `set_kill_on_err`
    /// toggles the fix: true = waiter sets `kill` when wait errors
    /// (post-073), false = waiter only sets `reaped` (pre-073, the
    /// hang).
    #[cfg(not(target_vendor = "sie"))]
    fn run_item_073_scenario(
        set_kill_on_err: bool,
        test_deadline: Duration,
    ) -> (io::Result<ExitStatus>, DrainEnd, Duration, bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let (client_ctl, server_ctl) = proto::socketpair_stream().unwrap();
        let client = ForkdClient::new(client_ctl);
        let die_now = Arc::new(AtomicBool::new(false));
        let server = dying_fake_forkd(server_ctl, Arc::clone(&die_now));

        // Child-side pipe set by the test: `holder_w` stands in for
        // the orphaned grandchild that still holds the write end of
        // the stdout pipe after the server dies. Three pipes so the
        // forkd client is handed a full stdio triple.
        let (stdin_r, stdin_w) = checked_pipe().unwrap();
        let (stdout_r, stdout_w) = checked_pipe().unwrap();
        let (_stderr_r, stderr_w) = checked_pipe().unwrap();
        let mut forked = client
            .spawn(
                &proto::Run {
                    path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
                    argv: vec![b"sh".to_vec(), b"-c".to_vec(), b"wc".to_vec()],
                    env: vec![],
                    cwd: None,
                    extra_fds: Vec::new(),
                },
                [stdin_r, stdout_w, stderr_w],
                &[],
            )
            .expect("spawn");

        // The caller holds `stdout_r` (would be the child's stdout
        // pipe parent end in relay_exec). Keep `stdout_w` alive here
        // too -- that stands in for the orphaned grandchild that
        // never let go. `stdin_w` is psshd's write end of stdin;
        // keep it alive so the test's close policy is explicit.
        //
        // The waiter closes its copy of `stdout_w` only via the
        // forked spawn's dup chain (the fake server closed its
        // fds[0..3]); keep `stdout_w` in the test's scope so the
        // reader sees a live writer throughout.
        let kill = Arc::new(AtomicBool::new(false));
        let reaped = Arc::new(AtomicBool::new(false));

        let waiter_kill = Arc::clone(&kill);
        let waiter_reaped = Arc::clone(&reaped);
        let waiter = std::thread::spawn(move || {
            let r = forked.wait();
            waiter_reaped.store(true, Ordering::SeqCst);
            if set_kill_on_err && r.is_err() {
                waiter_kill.store(true, Ordering::SeqCst);
            }
            r
        });

        let reader_kill = Arc::clone(&kill);
        let reader_reaped = Arc::clone(&reaped);
        let reader = std::thread::spawn(move || {
            drain_until(
                stdout_r,
                Duration::from_millis(100),
                || reader_kill.load(Ordering::SeqCst) && reader_reaped.load(Ordering::SeqCst),
                |_| {},
            )
        });

        // Both threads are now running. "Kill the server": flip the
        // flag and the fake-server thread closes its fds.
        let server_dies_at = Instant::now();
        die_now.store(true, Ordering::SeqCst);

        // Join with the test deadline so a hang does not stall CI.
        let waiter_r = join_within(waiter, test_deadline);
        let reader_r = match waiter_r.as_ref() {
            Ok(_) => join_within(reader, test_deadline.saturating_sub(server_dies_at.elapsed())),
            Err(_) => Err(()),
        };
        let elapsed = server_dies_at.elapsed();

        // Clean up: close everything we still own. Dropping
        // `stdout_w` here makes any still-blocked reader see EOF,
        // so a test that already asserted "hung" can finish.
        unsafe {
            libc::close(stdin_w);
            libc::close(stdout_w);
        }
        let _ = server.join();
        let ok_timing = waiter_r.is_ok() && reader_r.is_ok();
        let waiter_out = waiter_r.unwrap_or_else(|_| Err(io::Error::other("waiter timed out")));
        let reader_out = reader_r.unwrap_or(DrainEnd::Failed(io::Error::other("reader timed out")));
        (waiter_out, reader_out, elapsed, ok_timing)
    }

    #[cfg(not(target_vendor = "sie"))]
    fn join_within<T: Send + 'static>(
        h: std::thread::JoinHandle<T>,
        deadline: Duration,
    ) -> Result<T, ()> {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(h.join());
        });
        match rx.recv_timeout(deadline) {
            Ok(Ok(v)) => Ok(v),
            _ => Err(()),
        }
    }

    /// Fix (post-073): waiter sets `kill` on wait error, so the
    /// reader's `kill && reaped` stop fires within one tick. Both
    /// threads complete within the 5 s DoD bound.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn item_073_waiter_sets_kill_unblocks_reader_within_bound() {
        let (waiter, reader, elapsed, ok_timing) =
            run_item_073_scenario(true, Duration::from_secs(5));
        assert!(ok_timing, "waiter+reader must complete within the deadline");
        let err = waiter.expect_err("server death is an error");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert!(matches!(reader, DrainEnd::Stopped), "reader must end via stop(): {reader:?}");
        // One KILL_POLL tick is 100 ms; give the whole chain 2 s.
        assert!(
            elapsed < Duration::from_secs(2),
            "fix must unblock within 2 s; took {elapsed:?}",
        );
    }

    /// Repro (pre-073): waiter only sets `reaped`, leaves `kill`
    /// false. The reader's stop condition `kill && reaped` never
    /// fires and `drain_until` is pinned by the test's held
    /// `stdout_w`. The reader thread does not complete within the
    /// scenario's deadline. Documents the exact 65.5 Run 1 step 6
    /// shape the fix addresses.
    #[cfg(not(target_vendor = "sie"))]
    #[test]
    fn item_073_without_fix_reader_hangs_past_the_bound() {
        // 1500 ms is well under the live 30 s symptom but long enough
        // to distinguish "the reader stopped on the flags" from "the
        // reader is still spinning". The `>= 1400 ms` margin keeps
        // the wall-clock assertion from flaking under CI load while
        // still failing fast if the fix is removed (the pre-073
        // shape spins for >>30 s in production).
        let (_waiter, _reader, elapsed, ok_timing) =
            run_item_073_scenario(false, Duration::from_millis(1500));
        // The waiter DID complete (its own EOF path is already
        // prompt); the reader timed out because `kill` stayed false.
        assert!(
            !ok_timing,
            "pre-073 shape must time out; elapsed={elapsed:?}",
        );
        assert!(
            elapsed >= Duration::from_millis(1400),
            "reader should still be running near the deadline; elapsed={elapsed:?}",
        );
    }
}
