// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fork server: run `sh --forkd` once per calling process and execute
//! `sh` commands by forking it, instead of loading a fresh `sh.elf`
//! through the loader for every command (ITEM-064).
//!
//! Layering (option C, Decision D4): the whole mechanism hides inside the
//! spawn library, `src/platform/forkd/` beside `src/platform/process.rs`.
//! Callers (psshd, later `init`, later `sh` in #65) never see it -- they
//! call `process::spawn` as before and the routing happens underneath.
//! No SSH, russh, tokio or `$SHELL` knowledge lives here.
//!
//! Module layout:
//!
//! - `proto`       -- the wire format shared by the client and the server:
//!   length-prefixed frames; `Run { argv, env, cwd,
//!   extra_fds }` (ITEM-105) plus four stdio/cmd-sock
//!   fds, and up to `MAX_EXTRA_FDS` more, by SCM_RIGHTS
//!   on the control channel;
//!   `Started` / `SpawnFailed` / `Exited` / `Kill` on
//!   the per-command socket. Portable, host-tested.
//! - `plan`        -- the pure half of the server: the child's fd plan and
//!   close list, and request validation. Host-tested.
//! - `client`      -- the client half: send `Run` over the caller's control
//!   channel and back `wait` / `wait_timeout` / `kill`
//!   with the per-command socket.
//! - `lifecycle`   -- lazy start, restart-on-death, backoff and fallback
//!   inside the spawn library (D4 option C).
//!
//! The fork server process is single-threaded at every fork point; each
//! forked child builds its own current-thread tokio runtime (for `sh`)
//! after the fork, and otherwise runs normal Rust std.
//!
//! External routing (ITEM-065 #65.3, D2(a) + D7). A forked `sh`'s own
//! `process::spawn` comes back to the server over its external channel
//! (#64.15). The server then routes each request through
//! `plan::external_route(path, argv0, bin_dir)`:
//!
//! - `ExternalRoute::ForkSh` -- argv0 names `sh`: fork a fresh `sh` child
//!   in the server that runs brush in-process. The nested `sh` builds a
//!   current-thread tokio runtime after the fork.
//! - `ExternalRoute::ForkApplet` -- path's parent is the server's own bin
//!   dir AND basename is in `plan::FORK_SAFE_APPLETS` (default:
//!   `echo`/`false`/`true` always; `ls`/`wc`/`cat`/`pwd`/`head`/`uniq`/
//!   `mkdir`/`rmdir`/`rm`/`cp`/`mv` unless the process-wide
//!   `fallback::applet_fork_disabled()` is set; `pipecount` under
//!   `forkd-test`) or is literally `coreutils`: fork the applet in the
//!   server and run `coreutils::dispatch` in-process (no brush, no
//!   tokio, no external channel of its own -- applets do not spawn
//!   further children).
//! - `ExternalRoute::Loader` -- everything else: loader-spawn through
//!   the server (the server itself is forkd-disabled, so
//!   `process::spawn` from inside it goes through the loader). Covers
//!   applets with a thread-pool or runtime-with-workers init (`sort`
//!   via rayon, `tail -f`'s notify watcher; D7), applets whose exec of
//!   a payload ELF is not routed through the spawn library in a fork
//!   child (`env`; D7), applet copies outside the server's bin dir (a
//!   third-party `ls` on `PATH` must not silently become uutils; D2(a)),
//!   and all unrecognised paths.
//!
//! The server learns its bin dir from `argv[2]` (the spawn library
//! starts it as `sh --forkd <sh_path>`; see `lifecycle::
//! build_server_command`). With no bin dir, every external is Loader
//! -- matching pre-65.4 behaviour for non-`sh` commands.

pub mod client;
pub mod fallback;
pub mod lifecycle;
pub mod plan;
pub mod proto;
pub mod self_check;

use std::ffi::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

use crate::platform::forkd::client::Client;

/// Process-wide "no fork server here" switch. The fork server itself calls
/// [`disable_in_this_process`] first thing, so a command run inside a
/// forked child (a nested `sh`) goes through the loader as today instead
/// of starting a server of its own (#65 revisits). The spawn library's
/// routing also consults it: a disabled process routes `sh` to the loader.
static DISABLED: AtomicBool = AtomicBool::new(false);

/// Mark this process as "no fork server": a nested `sh` spawned here goes
/// through the loader, not through a private server. Sticky once set.
pub fn disable_in_this_process() {
    DISABLED.store(true, Ordering::SeqCst);
}

/// Whether this process opted out of the fork server.
pub fn is_disabled() -> bool {
    DISABLED.load(Ordering::SeqCst)
}

/// Host-tests only: clear the sticky disable flag between cases. Not
/// called in production -- `disable_in_this_process` is sticky by
/// design and a process that disabled the fork server stays that way.
#[cfg(test)]
pub(crate) fn clear_disabled_for_test() {
    DISABLED.store(false, Ordering::SeqCst);
}

/// The forked `sh`'s channel back to its fork server, set once in the
/// child (before it runs brush). When present, `process::spawn` routes
/// every command through this client instead of the loader, because a
/// fork() child of a loader-spawned process cannot do the loader's
/// `kernel_dynlib_resolve` itself (#64.13); the server forks `sh` or
/// loader-spawns externals on the child's behalf (#64.15).
static EXTERNAL: OnceLock<Client> = OnceLock::new();

/// Mark this process as a forked `sh` child with `fd` as its channel back
/// to the fork server. Called once, in the child, before it runs brush.
pub fn set_external_channel(fd: c_int) {
    let _ = EXTERNAL.set(Client::new(fd));
}

/// The process's external channel client, if it is a forked `sh` child.
pub fn external_client() -> Option<&'static Client> {
    EXTERNAL.get()
}
