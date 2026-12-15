//! Host-side harness for psshd's portable modules (ITEM-007).
//!
//! Each module below is psshd's own source file, compiled here for the
//! host so its `#[cfg(test)]` tests run. A module that needs something
//! from its parent in psshd gets a host stand-in at this crate root.

// The PS5 target_vendor = "sie" cfgs in the included modules are unknown to
// the host rustc's check-cfg; they are intentionally false here.
#![allow(unexpected_cfgs)]

/// Host stand-in for psshd's platform `klog`: stderr instead of the
/// console's kernel log.
pub fn klog(msg: &str) {
    eprintln!("{msg}");
}

#[path = "../../src/platform/host_key.rs"]
pub mod host_key;

#[path = "../../src/platform/credentials.rs"]
pub mod credentials;

// SSH public-key authorization (ITEM-022).
#[path = "../../src/platform/authorized_keys.rs"]
pub mod authorized_keys;

// Host-only: real russh client/server publickey auth over loopback,
// deciding with authorized_keys::authorize (ITEM-022).
mod pubkey_e2e;

// Instance handover: pid file + loopback stand-down (ITEM-019).
#[path = "../../src/platform/instance.rs"]
pub mod instance;

// ITEM-086 86.8: crash-signal handler closes psshd's listening fds so a
// dying process's listen socket stops absorbing connections.
#[path = "../../src/platform/crash_close.rs"]
pub mod crash_close;

#[path = "../../src/platform/budget.rs"]
pub mod budget;

#[path = "../../src/platform/rdup.rs"]
pub mod rdup;

// The PS5-only callers of builtins/sys.rs helpers are not #[path]-included here.
#[allow(dead_code)]
#[path = "../../src/platform/builtins/mod.rs"]
pub mod builtins;

#[path = "../../src/platform/child.rs"]
pub mod child;

// The fork server's thread-id correction (ITEM-248); its tests run on FreeBSD only.
#[path = "../../src/platform/fork.rs"]
pub mod fork;

// ITEM-215: `ps5-emul` -- the console's crash-as-exit-0 wait status (always
// compiled, the identity without the feature) and, with the feature, the
// Sony-style immediate-reuse allocator, installed below as this crate's (and
// so every test and bin's) global allocator.
#[path = "../../src/platform/emul.rs"]
pub mod emul;

#[cfg(feature = "ps5-emul")]
#[global_allocator]
static PS5_EMUL_ALLOC: emul::ImmediateReuse = emul::ImmediateReuse;

#[path = "../../src/platform/fds.rs"]
pub mod fds;

// ITEM-258: the firmware check at start (the version-to-warning decision is
// pure; the read itself is PS5-only).
#[path = "../../src/platform/firmware.rs"]
pub mod firmware;

// ITEM-257 #257.4: console notification request layout and the host stub.
#[path = "../../src/platform/notify.rs"]
pub mod notify;

// Spawn library: Command/Stdio/Child/ExitStatus (ITEM-023 #23.2). Host
// stand-in uses std::process::Command; the PS5-only spawn_ps5 path is
// cfg-gated out of the host build.
#[path = "../../src/platform/process.rs"]
pub mod process;

// Fork server (ITEM-064): protocol, plan, client and lifecycle, beside
// the spawn library. The protocol is portable (libc only); the client
// and lifecycle are exercised against host fake servers in their tests.
// The module re-exports the same path psshd uses (`crate::platform::
// forkd`).
#[path = "../../src/platform/forkd/mod.rs"]
pub mod forkd;

// procspawn's host-testable pieces (ITEM-029 #29.3). The PS5-only
// submodules (child.rs, tracer.rs, authid.rs, loader.rs) are not
// #[path]-included here; they are gated behind target_vendor = "sie"
// in the live module and have no host-side meaning.
#[path = "../../src/platform/procspawn/constants.rs"]
pub mod constants;

#[path = "../../src/platform/procspawn/elf.rs"]
pub mod elf;

#[path = "../../src/platform/procspawn/args.rs"]
pub mod args;

#[path = "../../src/platform/procspawn/sockmsg.rs"]
pub mod sockmsg;

#[path = "../../src/platform/procspawn/initstack.rs"]
pub mod initstack;

#[path = "../../src/platform/procspawn/argv_hijack.rs"]
pub mod argv_hijack;

// Libc heap-ceiling bump (ITEM-057): pure, no I/O, exercised with
// a mock child AS.
#[path = "../../src/platform/procspawn/heap_bump.rs"]
pub mod heap_bump;

// mmap-backed ELF read (ITEM-057 Decision 3c): RAII wrapper around
// libc::mmap/munmap, exercised against real temp files.
#[path = "../../src/platform/procspawn/mmap_elf.rs"]
pub mod mmap_elf;

// Multicall alias files (ITEM-176): the one-line text file the spawn path
// follows to its multicall ELF, exercised against real temp files.
#[path = "../../src/platform/procspawn/alias.rs"]
pub mod alias;

// Run-to-return-trap function call (ITEM-164): pure bookkeeping over a
// tracee trait, exercised with a mock tracee.
#[path = "../../src/platform/procspawn/rpc_trap.rs"]
pub mod rpc_trap;

// Kernel access module (ITEM-118 118.1): `KernelRw` is a trait, injected
// by the caller rather than implemented here, so this one #[path] entry
// pulls in the whole `kmem` tree (the pattern `pty`, above, already uses
// for a directory module) -- including its own `#[cfg(test)] mod fake`,
// which backs `KernelRw` with an in-memory block for 118.2-118.6's own
// host tests. The PS5-only `kdata_base` is gated `target_vendor = "sie"`
// inside the module and has no host-side meaning.
#[path = "../../src/platform/kmem/mod.rs"]
pub mod kmem;

// psshd's exec policy (ITEM-037 #37.1) names the spawn library as
// `crate::platform::process`; the spawn library itself names the shared
// spawn gate as `crate::platform::child::try_spawn_guard` (ITEM-042),
// and the fork-server lifecycle names `crate::platform::klog`.
// Re-export all under the same path here.
//
// `pty` (below) is re-exported here too (ITEM-134): `contrib/sh`'s
// `spawner.rs`/`launcher.rs` name it as `crate::platform::pty` (that
// crate's own `main.rs` does `use psshd::platform;`, so `crate::
// platform::pty` there is `psshd::platform::pty`), and both files are
// `#[path]`-included into THIS crate too, below -- without this
// re-export they would fail to resolve that path here even though
// `pty` exists at this crate's root as `crate::pty`.
pub mod platform {
    pub use super::builtins;
    pub use super::child;
    pub use super::crash_close;
    pub use super::emul;
    pub use super::forkd;
    pub use super::klog;
    pub use super::process;
    pub use super::pty;
}

#[path = "../../src/exec.rs"]
pub mod exec;

// The /data/pseudobsd directory tree psshd creates at start (ITEM-027 #27.6).
#[path = "../../src/layout.rs"]
pub mod layout;

// psshd's run-time settings (ITEM-155).
#[path = "../../src/config.rs"]
pub mod config;

// psshd-side terminal line discipline (ITEM-024 #24.2): pure, no I/O.
#[path = "../../src/terminal.rs"]
pub mod terminal;

// PTY control-descriptor framed-message codec (ITEM-107 #107.5): pure, no
// I/O, no allocation on the decode path. Names `crate::terminal::Modes`,
// above.
#[path = "../../src/ptyctl.rs"]
pub mod ptyctl;

// #214: the late-resize claim after the control loop stops.
#[path = "../../src/resize.rs"]
pub mod resize;

// PTY runtime shim, termios half (slave side; ITEM-132 #132.1), plus its
// `ioctl`/winsize half (#132.2) and `openpty`/`posix_openpt` emulation
// (#132.3), both declared as plain (non-`pub`) submodules inside this
// file (`mod ioctl;`, `mod openpty;`) and so pulled in along with it --
// no separate `#[path]` entry needed for either. Every `#[no_mangle]
// extern "C"` wrapper across all three (including #132.3's own `openpty`
// FFI entry) is gated `target_vendor = "sie"` inside its own file, so
// including this tree here on the host compiles only the pure cores
// (decision helpers, the control-descriptor request/reply round trip,
// cfmakeraw/cfmakesane's Modes math, and #132.3's own in-process
// master/responder threads and `Master`/`Slave` API) -- never any FFI
// layer, which would otherwise interpose this host test binary's own
// libc isatty/tcgetattr/ioctl/openpty. Names `crate::ptyctl` and
// `crate::terminal::{Modes, Terminal, Action}`, both above.
// The PS5-only callers of pty/ioctl.rs are not #[path]-included here.
#[allow(dead_code)]
#[path = "../../src/platform/pty/mod.rs"]
pub mod pty;

// SFTP backend (ITEM-025 #25.2): russh-sftp Handler over std::fs, tested over
// an in-memory duplex stream.
#[path = "../../src/sftp.rs"]
pub mod sftp;

// psshd's accept loop that rebuilds a dead listener (ITEM-160), over real
// loopback sockets.
#[path = "../../src/listen.rs"]
pub mod listen;

// ITEM-257 #257.6: the first-login password notification repeat, its
// schedule and marker, with a captured log.
#[path = "../../src/first_login.rs"]
pub mod first_login;

// Host-only: real russh client/server over loopback serving the `sftp`
// subsystem through sftp::serve_channel (ITEM-025 #25.4).
mod sftp_e2e;

// init's restart policy (ITEM-046 #46.2): pure, no I/O.
#[path = "../../init/src/policy.rs"]
pub mod policy;

// init's marker file and supervise loop (ITEM-046 #46.3). supervise names
// `crate::platform::process`, `crate::exec` and `crate::policy`, all above.
#[path = "../../init/src/marker.rs"]
pub mod marker;

#[path = "../../init/src/supervise.rs"]
pub mod supervise;

// init's boot-environment parser (ITEM-095 #95.1): pure parse + merge
// plus `load` that reads the file and applies the caps. No deps beyond
// std.
#[path = "../../init/src/bootenv.rs"]
pub mod bootenv;

// init's single-instance lock (ITEM-257 #257.9 hardening; plain init too since #257.21). std +
// libc only.
#[path = "../../init/src/init_lock.rs"]
pub mod init_lock;

// init's bundle unpack (ITEM-257 #257.9), on a temp prefix. Test-only: it hashes with sha2, a
// dev-dependency here; names `crate::layout`, above.
#[cfg(test)]
#[path = "../../init/src/unpack.rs"]
pub mod unpack;

// contrib/sysutils's applet list and dispatch (ITEM-166): names the rescue
// builtins as `crate::platform::builtins`, above.
#[path = "../../contrib/sysutils/src/applets.rs"]
pub mod sysutils_applets;

// contrib/sh's pure pieces (ITEM-027 #27.3): the launcher's request ->
// Command/Stdio mapping and ExitStatus -> `$?` mapping (names
// `crate::platform::process`, above), and the sh command line. The brush
// side (spawner.rs) is also included (ITEM-082 82.5: brush-included
// ASan gate -- the `SpawnLauncher` impl that wraps
// `launcher::compose_command` + `process::spawn` behind brush's
// `ProcessLauncher` trait. The forkd-test instrument inside spawner.rs is
// gated on `all(feature = "forkd-test", target_vendor = "sie")`, never
// satisfied in a host build, so only the portable body comes along).
#[path = "../../contrib/sh/src/launcher.rs"]
pub mod launcher;

// ITEM-048 #48.5c: the custom `exec` builtin that tracks which
// descriptors above 2 are merely ambient (left open by an earlier bare
// `exec N>`), so `spawner`'s own extra-fd filtering below can be
// exercised against it on the host.
#[path = "../../contrib/sh/src/exec_builtin.rs"]
pub mod exec_builtin;

// #229: the custom `kill` builtin (SIGTERM default; brush's stock one sends SIGKILL).
#[path = "../../contrib/sh/src/kill_builtin.rs"]
pub mod kill_builtin;

#[path = "../../contrib/sh/src/spawner.rs"]
pub mod spawner;

#[path = "../../contrib/sh/src/args.rs"]
pub mod sh_args;

// forkd-test-only `--only <applet>` selector for the applet self-test
// (ITEM-065 residue-isolation, 2026-11-22). Pure (no uu/PS5 deps), so
// its parser + ratchet-safe table can be exercised on the host.
#[path = "../../contrib/sh/src/forkd_only.rs"]
pub mod forkd_only;

// forkd-test-only `--rfork <applet>` selector for the applet self-test
// (ITEM-065 row 65.15, 2026-11-22). Pure (names only `SELFTEST_APPLETS`
// from forkd_only), so its parser can be exercised on the host.
#[path = "../../contrib/sh/src/forkd_rfork.rs"]
pub mod forkd_rfork;

// Fork-child panic hook (ITEM-074 #74.2, 2026-11-23): portable
// (`std::panic::set_hook`), so host-testable.
#[path = "../../contrib/sh/src/panic_hook.rs"]
pub mod panic_hook;

// Panic-capture crash frame decoder (ITEM-079 #79.6, 2026-11-24).
// The signal handler itself is PS5-only; the decode half runs on
// the host so `decode_crash_frame` can be unit-tested without a
// console.
#[path = "../../contrib/sh/src/panic_capture.rs"]
pub mod panic_capture;

// ITEM-105 #105.7: the `fdwrite` test applet's argument parser
// (`parse_args`) is pure (no `target_vendor` gate, unlike `run` itself),
// so it can be #[path]-included here and host-tested without a PS5
// build -- same shape as `launcher.rs`'s own forkd-test instrument
// above.
#[path = "../../contrib/sh/src/fdwrite.rs"]
pub mod fdwrite;

// coreutils applet-name lookup (ITEM-065 #65.1): pure (no uu deps), so it
// can be #[path]-included here. coreutils itself builds on the host and its
// behaviour is tested by contrib/coreutils/tests/applets_host.rs (#184);
// this include stays pure.
#[path = "../../contrib/coreutils/src/applets.rs"]
pub mod applets;

// The hand-written `uname` applet: flag parsing and output format are pure,
// and its libc uname(3) read runs against the host's libc.
#[path = "../../contrib/coreutils/src/uname.rs"]
pub mod uname;

// ITEM-069 #69.2: exercises the one delta of psshd's vendored uucore
// 0.13.0 -- `uucore::set_fork_child_argv` -- so a lane can prove the
// override takes effect on the host before any live run.
mod uucore_fork_argv;
