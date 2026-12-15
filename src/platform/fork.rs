// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Thread ids around `fork()` in the fork server (`contrib/sh/src/forkd.rs`;
//! ITEM-248).
//!
//! A child forked by the server reports its parent's libthr thread id from
//! `pthread_getthreadid_np()` while the kernel's `thr_self` gives its own
//! (live 2026-12-14, `docs/records/fork-tid-248.md` "248.3"). The console's
//! `fork` is ps5-std-rt's bare system-call stub, so libthr's own fork wrapper,
//! whose child half re-reads the id (stock FreeBSD
//! `lib/libthr/thread/thr_fork.c`: `thr_self(&curthread->tid)`), never runs.
//! libthr marks locks as owned with its cached id and the kernel checks the
//! real one, so a child that keeps the stale id must not lock, wait or start
//! a thread until it is corrected.
//!
//! This module does that one step of the wrapper: `before_fork` reads the
//! parent's ids and finds libthr's slot for them; `child_correct`, the
//! child's first act, writes the kernel's id into the slot and klogs the ids
//! before and after. Everything a child calls here is async-signal-safe (no
//! allocation, no lock): the klog line is built on the stack. Stock libthr's
//! other child steps (lock re-init, atfork handlers, malloc post-fork) are
//! not done (`docs/records/fork-tid-248.md` (b)); a single-threaded server
//! holding no lock at the fork needs none of them (Inferred).

use std::ffi::{c_int, c_long};
use std::fmt::Write as _;

/// The calling thread's id as libthr caches it (`pthread_getthreadid_np`)
/// and as the kernel has it (`thr_self`). Equal in a healthy process. `None`
/// when `thr_self` fails, and on every non-FreeBSD host. Async-signal-safe:
/// one system call and one read of libthr's per-thread structure.
pub fn thread_ids() -> Option<(c_int, c_long)> {
    #[cfg(target_os = "freebsd")]
    {
        let mut kernel: c_long = 0;
        // SAFETY: `thr_self` stores one long through the pointer.
        if unsafe { libc::thr_self(&mut kernel) } != 0 {
            return None;
        }
        // SAFETY: no arguments, no preconditions.
        Some((unsafe { libc::pthread_getthreadid_np() }, kernel))
    }
    #[cfg(not(target_os = "freebsd"))]
    None
}

/// Where libthr keeps the calling thread's kernel id: the first field of its
/// `struct pthread`, which `pthread_self()` points at (stock FreeBSD 11.4
/// `thr_private.h`: `long tid` first; on the console the 12-11 diag found the
/// server's id in word 0 and in no other of the first 64 words,
/// `docs/records/fork-tid-248.md` (c)). Sony's layout is not published, so
/// the slot is used only when the value there, `pthread_getthreadid_np()`
/// and `thr_self` all agree, given as `ids`. Call it BEFORE the fork.
fn tid_slot(ids: Option<(c_int, c_long)>) -> Option<*mut c_long> {
    #[cfg(target_os = "freebsd")]
    {
        let (libthr, kernel) = ids?;
        // SAFETY: no arguments; returns the calling thread's structure.
        let slot = unsafe { libc::pthread_self() } as *mut c_long;
        if slot.is_null() || !slot.is_aligned() {
            return None;
        }
        // SAFETY: `pthread_self()` points at the live thread structure of the
        // calling thread, far larger than one long; aligned and non-null.
        let stored = unsafe { slot.read_volatile() };
        (stored == kernel && c_long::from(libthr) == kernel).then_some(slot)
    }
    #[cfg(not(target_os = "freebsd"))]
    {
        let _ = ids;
        None
    }
}

/// What the parent reads before `fork()`: its own ids and, when they agree
/// with libthr's slot, the slot. Copied into the child by the fork.
#[derive(Clone, Copy)]
pub struct BeforeFork {
    server: Option<(c_int, c_long)>,
    slot: Option<*mut c_long>,
}

/// Read the parent's ids and libthr's slot, right before `fork()`.
pub fn before_fork() -> BeforeFork {
    let server = thread_ids();
    BeforeFork { server, slot: tid_slot(server) }
}

/// The child's correction, its first act after `fork()` returns 0: klog the
/// ids (`phase=before`), let the kernel store this thread's id in libthr's
/// slot (as stock libthr's wrapper does), klog them again (`phase=after`).
/// Nothing else in between. Both lines say `slot=yes` or `slot=none`; with no
/// slot (the parent's ids or slot did not agree) nothing is written.
/// Async-signal-safe.
///
/// # Safety
///
/// Call only in the child of the `fork()` that `b` was read right before.
pub unsafe fn child_correct(route: &str, b: &BeforeFork) {
    klog_child_ids(route, "before", b.server, thread_ids(), b.slot.is_some());
    if let Some(slot) = b.slot {
        write_slot(slot);
    }
    klog_child_ids(route, "after", b.server, thread_ids(), b.slot.is_some());
}

/// Let the kernel store the calling thread's id at `slot` (libthr's own
/// wrapper does exactly this). It fails only on a bad pointer, and `slot` was
/// read through in the parent. Never reached off FreeBSD (`tid_slot` is
/// always `None` there).
///
/// # Safety
///
/// `slot` came from `tid_slot` in this process's parent, right before fork.
unsafe fn write_slot(slot: *mut c_long) {
    #[cfg(target_os = "freebsd")]
    libc::thr_self(slot);
    #[cfg(not(target_os = "freebsd"))]
    let _ = slot;
}

/// `fork()`, with libthr's cached thread id corrected in the child and no
/// klog line: for the `forkd-test` probe forks.
///
/// # Safety
///
/// As `libc::fork`: the caller must be single-threaded, or the child limited to
/// async-signal-safe work. No libthr lock may be held by the caller.
pub unsafe fn fork() -> libc::pid_t {
    fork_via(|| libc::fork())
}

/// `fork`, with the primitive as a parameter: the tests pass the raw system
/// call, which is what `libc::fork` is on the console.
unsafe fn fork_via(primitive: impl FnOnce() -> libc::pid_t) -> libc::pid_t {
    let b = before_fork();
    let pid = primitive();
    if pid == 0 {
        if let Some(slot) = b.slot {
            write_slot(slot);
        }
    }
    pid
}

/// A fixed-size line buffer: `core::fmt` into it allocates nothing; text past
/// the end is dropped.
struct StackLine {
    buf: [u8; 256],
    len: usize,
}

impl std::fmt::Write for StackLine {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Write `-1 -1` for `None`, else `<libthr> <kernel>`.
fn put_ids(w: &mut StackLine, key: &str, ids: Option<(c_int, c_long)>) {
    let (t, k) = ids.map_or((-1, -1), |(t, k)| (c_long::from(t), k));
    let _ = write!(w, " {key}_tid={t} {key}_thr_self={k}");
}

/// klog one line from a forked child:
/// `forkd: tid248 route=<route> phase=<phase> pid=<pid> slot=<yes|none>
/// server_tid=.. server_thr_self=.. child_tid=.. child_thr_self=..`.
/// `server` is the parent's `thread_ids()` read before the fork, `child` the
/// child's own. Async-signal-safe: the line is built on the stack and written
/// with `klog` (ps5-rust copies it into a stack `Buf<1024>`; the SDK's
/// `klog_puts` formats into a stack buffer and makes the system call).
pub fn klog_child_ids(
    route: &str,
    phase: &str,
    server: Option<(c_int, c_long)>,
    child: Option<(c_int, c_long)>,
    slot: bool,
) {
    let mut w = StackLine { buf: [0; 256], len: 0 };
    // SAFETY: no arguments, no preconditions; a plain system call.
    let pid = unsafe { libc::getpid() };
    let slot = if slot { "yes" } else { "none" };
    let _ = write!(w, "forkd: tid248 route={route} phase={phase} pid={pid} slot={slot}");
    put_ids(&mut w, "server", server);
    put_ids(&mut w, "child", child);
    // Only whole `&str` pieces were copied in, but a cut at the end can split
    // a character; keep the valid prefix.
    let line = match std::str::from_utf8(&w.buf[..w.len]) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&w.buf[..e.valid_up_to()]).unwrap_or(""),
    };
    super::klog(line);
}

#[cfg(all(test, target_os = "freebsd"))]
mod tests {
    use super::*;

    /// Fork with `make`; the child reports whether its two ids are equal, and
    /// nothing else: no lock, condvar or thread on a possibly stale id
    /// (ITEM-248 "Where it stands").
    fn child_ids_equal(make: impl FnOnce() -> libc::pid_t) -> bool {
        let pid = make();
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let equal = matches!(thread_ids(), Some((t, k)) if c_long::from(t) == k);
            // SAFETY: raw _exit in the child, no std cleanup.
            unsafe { libc::_exit(if equal { 1 } else { 2 }) };
        }
        let mut st: c_int = 0;
        // SAFETY: plain wait on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert!(libc::WIFEXITED(st), "raw wait status {st:#x}");
        libc::WEXITSTATUS(st) == 1
    }

    /// FreeBSD `sys/syscall.h` `SYS_fork`; the libc crate does not export
    /// it for FreeBSD.
    const SYS_FORK: c_int = 2;

    fn raw_fork() -> libc::pid_t {
        // SAFETY: the raw system call, as the console's `fork` is.
        unsafe { libc::syscall(SYS_FORK) as libc::pid_t }
    }

    // `emul` in the names puts both in test_freebsd's `--lib emul` stage.

    /// The defect: the console's `fork` is this raw system call.
    #[test]
    fn emul_raw_fork_child_keeps_the_parents_thread_id() {
        assert!(!child_ids_equal(raw_fork));
    }

    #[test]
    fn emul_fork_corrects_the_childs_thread_id() {
        // Precondition, so a layout mismatch fails here and says so: the slot
        // is found on this (test) thread.
        assert!(before_fork().slot.is_some(), "libthr tid slot not found at pthread_self()");
        // SAFETY: the child only reads its ids and `_exit`s.
        assert!(child_ids_equal(|| unsafe { fork_via(raw_fork) }));
    }
}
