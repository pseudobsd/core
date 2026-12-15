// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Clean-room PlayStation 5 spawn loader.
//!
//! Starts an arbitrary payload ELF as a new process on the console, by
//! rforking a child that `execve`s into a system app and then rewriting
//! that child's address space through `ptrace`. The full ABI-level
//! description is in `docs/spawn-mechanism.md`; this module is the
//! Rust implementation.
//!
//! Provenance: ITEM-029. Written from the spec plus the PS5 payload SDK
//! headers (v0.45) and stock FreeBSD man pages, with no exposure to any
//! existing GPL-licensed implementation of the same mechanism. Every
//! file in this module carries `// SPDX-License-Identifier: MIT OR
//! Apache-2.0`.
//!
//! File layout:
//!
//! - `constants.rs`  -- firmware-pinned numbers, NIDs, struct offsets.
//! - `elf.rs`        -- ELF64 header / program-header / RELATIVE reloc
//!   walker. Pure, host-testable.
//! - `alias.rs`      -- multicall alias files (ITEM-176): one-line text
//!   file naming the multicall ELF to load. Pure, host-testable.
//! - `args.rs`       -- bytewise layout of the child's `payload_args`
//!   page. Pure, host-testable.
//! - `sockmsg.rs`    -- the 24-byte and 20-byte cmsg layouts for the
//!   overlapped-sockets kernel-rw trick. Pure,
//!   host-testable.
//! - `child.rs`      -- rfork child body (PS5 only).
//! - `tracer.rs`     -- `ptrace`-driven syscall and function injection
//!   (PS5 only).
//! - `authid.rs`     -- per-call parent credential swap; child-caps
//!   elevation for the ELF-loading phase (PS5 only).
//! - `loader.rs`     -- top-level flow (PS5 only).
//!
//! The pure modules compile on the host and are exercised by the
//! `host-tests/` crate; the PS5-only modules are gated behind
//! `target_vendor = "sie"` so a host check stays clean.

pub mod alias;
pub mod args;
pub mod argv_hijack;
pub mod constants;
pub mod elf;
pub mod heap_bump;
pub mod initstack;
pub mod mmap_elf;
pub mod rpc_trap;
pub mod sockmsg;

#[cfg(target_vendor = "sie")]
pub mod authid;
#[cfg(target_vendor = "sie")]
pub mod child;
#[cfg(target_vendor = "sie")]
pub mod loader;
#[cfg(target_vendor = "sie")]
pub mod tracer;

/// Spawn a new child process running `elf` with the given `argv`,
/// `env`, `cwd`, process name, and stdio descriptors (a triple of
/// parent-side fds: stdin, stdout, stderr; the child receives them as
/// fds 0/1/2 by `rdup` + `dup2`).
///
/// Returns the new child's pid, which the caller reaps with
/// `libc::wait4` or similar. On any failure the child is torn down
/// (SIGKILL + detach) before this returns.
///
/// Every input (except `elf`) is passed through as-is; the child's
/// crt parses them. The three stdio fds are installed exactly: a
/// fourth is never set (spec section 9 bisects fd-3 setup as the
/// trigger of a child SIGILL on 13.60).
#[cfg(target_vendor = "sie")]
pub fn spawn(
    elf: &[u8],
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    proc_name: &str,
    stdio: [libc::c_int; 3],
) -> Result<libc::pid_t, loader::SpawnError> {
    loader::do_spawn(elf, argv, env, cwd, proc_name, stdio, &[])
}

/// As `spawn`, but also installs `extra_fds` -- `(child_fd, parent_fd)`
/// pairs beyond the stdio triple, each duplicated into the child at
/// `child_fd` the same way the stdio triple is (ITEM-048 #48.3; spec
/// section 9.1 mechanism (i)). `child_fd` must be `>= 3` and unique;
/// callers above this layer (`crate::platform::process::
/// validate_extra_fds`) already enforce that before this is reached.
///
/// Which fd numbers above 2 actually survive to the payload's `main()`
/// is not proven by this function returning `Ok` -- fd 3 is a known-bad
/// case that SIGILLs the child later in its own startup even though
/// the install syscalls above succeed (spec section 9.1.B). #48.4 is
/// the live proof; this is the mechanism it exercises.
#[cfg(target_vendor = "sie")]
pub fn spawn_with_extra_fds(
    elf: &[u8],
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    proc_name: &str,
    stdio: [libc::c_int; 3],
    extra_fds: &[(libc::c_int, libc::c_int)],
) -> Result<libc::pid_t, loader::SpawnError> {
    loader::do_spawn(elf, argv, env, cwd, proc_name, stdio, extra_fds)
}

/// Host-side stand-in for the `spawn` API: the flow only runs on the
/// console, so the host build always returns `SpawnError::RforkFailed`.
/// Kept on the host target so downstream code can compile for
/// cargo-check / host-tests without a `cfg` guard at every call site.
#[cfg(not(target_vendor = "sie"))]
pub fn spawn(
    _elf: &[u8],
    _argv: &[&str],
    _env: &[&str],
    _cwd: &str,
    _proc_name: &str,
    _stdio: [libc::c_int; 3],
) -> Result<libc::pid_t, HostSpawnError> {
    Err(HostSpawnError::NotOnHost)
}

/// Host-side error for the host `spawn` stub.
#[cfg(not(target_vendor = "sie"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostSpawnError {
    NotOnHost,
}
