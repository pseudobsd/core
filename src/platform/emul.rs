//! `ps5-emul` (ITEM-215): two console behaviours modelled off the console,
//! for host and FreeBSD VM builds only. Record:
//! `docs/records/ps5-emul-215.md`.
//!
//! 1. **Crash reads as `exited 0`.** On the console a child that dies of
//!    an uncaught fault is reaped through Syscore's coredump path with raw
//!    wait status `0x00` (`docs/exit-status.md`, crash_ns row, 20/20),
//!    which `WIFEXITED`/`WEXITSTATUS` read as a clean `exit(0)`; only the
//!    status byte tells the two apart. FreeBSD and macOS report the real
//!    signal. `console_wait_status` is the one place that maps a fault
//!    death to raw `0`; every off-console `waitpid` in the spawn code goes
//!    through `waitpid` below (`child.rs` `try_wait`, `process.rs`
//!    `wait`/`try_reap`), and the host `std::process` path through
//!    `console_wait_status` (`process.rs` `exit_status_from_std`). Without
//!    the feature both are the identity, so the console build (where the
//!    kernel already reports `0`) is unchanged.
//! 2. **Immediate block reuse.** Sony libc malloc hands a freed block
//!    straight back to the next same-size request; jemalloc (FreeBSD) and
//!    the macOS allocator do not. `ImmediateReuse` is a `GlobalAlloc` with
//!    one LIFO free list per 16-byte size class: the most recently freed
//!    block of a class is the next one handed out. host-tests installs it
//!    as the global allocator when the feature is on.
//!
//! What this does NOT model (also in `docs/console-testing.md`): the
//! console's `0x80` bit on a loader child's clean exit, `rfork_thread` /
//! `RFCFDG` / `rdup` / `budget_set`, Sony libc internals other than the
//! reuse order, and Sony malloc's real size classes and metadata.

use core::ffi::c_int;

#[cfg(all(feature = "ps5-emul", target_vendor = "sie"))]
compile_error!("ITEM-215: feature `ps5-emul` is for host and FreeBSD VM builds only; the console already behaves this way");

/// Signals whose death the console reports as raw `0` (Syscore's
/// coredump-and-reap path). SIGSEGV is measured (`docs/exit-status.md`,
/// 20/20); the others are the rest of FreeBSD's core-dumping
/// synchronous signals and SIGABRT (a Rust `panic = "abort"`), Inferred to
/// take the same path (root `Cargo.toml` #69.2 note: uucore panic ->
/// SIGABRT -> Syscore reap). A signal sent by another process (SIGKILL,
/// SIGTERM, SIGINT, ...) keeps its `WIFSIGNALED` shape, as measured for
/// SIGKILL and SIGTERM (sigkill_ns, sigterm_ns rows).
#[cfg(feature = "ps5-emul")]
const FAULT_SIGNALS: [c_int; 7] = [
    libc::SIGSEGV,
    libc::SIGBUS,
    libc::SIGILL,
    libc::SIGFPE,
    libc::SIGTRAP,
    libc::SIGABRT,
    libc::SIGSYS,
];

/// The raw wait status as the console would report it. With `ps5-emul`
/// a death by a fault signal becomes `0`; anything else, and everything
/// without the feature, is returned unchanged.
#[inline]
pub fn console_wait_status(raw: c_int) -> c_int {
    #[cfg(feature = "ps5-emul")]
    {
        if libc::WIFSIGNALED(raw) && FAULT_SIGNALS.contains(&libc::WTERMSIG(raw)) {
            return 0;
        }
    }
    raw
}

/// `libc::waitpid` with the status passed through `console_wait_status`
/// when a child was reaped. Same return value and errno as `waitpid`.
/// Parent side only (no allocation, but it is not meant for a child).
#[inline]
pub fn waitpid(pid: libc::pid_t, status: &mut c_int, options: c_int) -> libc::pid_t {
    // SAFETY: plain syscall with a live out-param.
    let r = unsafe { libc::waitpid(pid, status, options) };
    if r > 0 {
        *status = console_wait_status(*status);
    }
    r
}

#[cfg(feature = "ps5-emul")]
pub use reuse::ImmediateReuse;

#[cfg(feature = "ps5-emul")]
mod reuse {
    use core::alloc::{GlobalAlloc, Layout};
    use core::ptr;
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::alloc::System;

    /// Size-class width. Every block of a class is `(class + 1) * GRAIN`
    /// bytes, aligned to `GRAIN`, so a block freed by one size of a class
    /// is reissued to any size of that class.
    const GRAIN: usize = 16;
    /// Largest size served from the free lists; bigger (or over-aligned)
    /// requests go straight to `System`.
    const SMALL_MAX: usize = 4096;
    const CLASSES: usize = SMALL_MAX / GRAIN;

    /// Spin lock over `HEADS`. Never held across a call out of this
    /// module except `System.alloc` on an empty list (not held there).
    static LOCK: AtomicBool = AtomicBool::new(false);
    /// Head of each class's LIFO free list; a freed block's first word
    /// holds the next pointer (Sony malloc also writes into a freed block;
    /// what it writes is not modelled).
    static mut HEADS: [*mut u8; CLASSES] = [ptr::null_mut(); CLASSES];

    /// Sony-style immediate-reuse allocator (see the module docs).
    /// Small blocks are never returned to `System`: a class's list holds
    /// at most that class's peak live count.
    pub struct ImmediateReuse;

    fn class_of(layout: Layout) -> Option<usize> {
        let size = layout.size();
        if size == 0 || size > SMALL_MAX || layout.align() > GRAIN {
            None
        } else {
            Some((size - 1) / GRAIN)
        }
    }

    /// `pthread_atfork` hooks: hold `LOCK` across `fork` so a child never
    /// starts with it held by a thread that does not exist there (a child
    /// that then allocated would spin for ever). Registered once, from the
    /// first `lock`.
    static ATFORK: AtomicBool = AtomicBool::new(false);

    extern "C" fn atfork_prepare() {
        take();
    }

    extern "C" fn atfork_release() {
        unlock();
    }

    fn lock() {
        if !ATFORK.load(Ordering::Acquire) && !ATFORK.swap(true, Ordering::AcqRel) {
            // libc's own bookkeeping, not this allocator; failure (ENOMEM)
            // only loses the fork guard.
            // SAFETY: plain libc call with valid function pointers.
            unsafe {
                libc::pthread_atfork(
                    Some(atfork_prepare),
                    Some(atfork_release),
                    Some(atfork_release),
                )
            };
        }
        take();
    }

    fn take() {
        while LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn unlock() {
        LOCK.store(false, Ordering::Release);
    }

    unsafe impl GlobalAlloc for ImmediateReuse {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            let Some(c) = class_of(layout) else {
                return System.alloc(layout);
            };
            lock();
            // SAFETY: HEADS is touched only under LOCK; a non-null head is
            // a block this allocator owns, its first word the next link.
            let head = HEADS[c];
            if !head.is_null() {
                HEADS[c] = *(head as *mut *mut u8);
                unlock();
                return head;
            }
            unlock();
            System.alloc(Layout::from_size_align_unchecked((c + 1) * GRAIN, GRAIN))
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if class_of(layout).is_none() {
                // Keep calloc's lazily zeroed pages for big requests.
                return System.alloc_zeroed(layout);
            }
            let p = self.alloc(layout);
            if !p.is_null() {
                ptr::write_bytes(p, 0, layout.size());
            }
            p
        }

        unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
            let Some(c) = class_of(layout) else {
                return System.dealloc(p, layout);
            };
            lock();
            // SAFETY: `p` came from `alloc` with a layout of class `c`, so
            // it is at least GRAIN bytes and GRAIN-aligned.
            *(p as *mut *mut u8) = HEADS[c];
            HEADS[c] = p;
            unlock();
        }

        unsafe fn realloc(&self, p: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            let new_layout = Layout::from_size_align_unchecked(new_size, layout.align());
            match (class_of(layout), class_of(new_layout)) {
                // Both large: System owns the block either way.
                (None, None) => System.realloc(p, layout, new_size),
                // Same class: the block already has room.
                (Some(a), Some(b)) if a == b => p,
                _ => {
                    let q = self.alloc(new_layout);
                    if !q.is_null() {
                        ptr::copy_nonoverlapping(p, q, layout.size().min(new_size));
                        self.dealloc(p, layout);
                    }
                    q
                }
            }
        }
    }
}

#[cfg(all(test, feature = "ps5-emul", not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use core::alloc::{GlobalAlloc, Layout};

    // `HEADS` is process-wide and shared by every test thread, so the exact-reuse
    // asserts below use size classes nothing else allocates in: class 248 (3969..=3984
    // bytes) and class 247 (3953..=3968). The two tests also never share a class.

    fn signaled(sig: c_int) -> c_int {
        sig // a WIFSIGNALED raw status is the bare signal number
    }

    #[test]
    fn emul_fault_deaths_read_as_raw_zero() {
        for sig in FAULT_SIGNALS {
            assert_eq!(console_wait_status(signaled(sig)), 0, "signal {sig}");
        }
        // The same with the core-dump flag set (0x80), as a host fault gives.
        assert_eq!(console_wait_status(libc::SIGSEGV | 0x80), 0);
    }

    #[test]
    fn emul_kills_and_exits_keep_their_shape() {
        for sig in [libc::SIGKILL, libc::SIGTERM, libc::SIGINT, libc::SIGPIPE] {
            assert_eq!(console_wait_status(signaled(sig)), sig, "signal {sig}");
        }
        assert_eq!(console_wait_status(0), 0);
        assert_eq!(console_wait_status(7 << 8), 7 << 8);
        assert_eq!(console_wait_status(0x117f), 0x117f); // stopped
    }

    #[test]
    fn emul_waitpid_maps_a_real_segv_child() {
        // SAFETY: the child only raises and _exits.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                let lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                libc::setrlimit(libc::RLIMIT_CORE, &lim);
                // std's stack-overflow handler would swallow a raised SIGSEGV.
                libc::signal(libc::SIGSEGV, libc::SIG_DFL);
                libc::raise(libc::SIGSEGV);
                libc::_exit(3);
            }
        }
        let mut st: c_int = -1;
        assert_eq!(waitpid(pid, &mut st, 0), pid);
        assert_eq!(st, 0, "console shape: a SIGSEGV death reads as raw 0");
    }

    #[test]
    fn emul_alloc_reissues_the_last_freed_block_of_its_class() {
        let a = ImmediateReuse;
        let l = Layout::from_size_align(3976, 8).unwrap();
        unsafe {
            let p1 = a.alloc(l);
            let p2 = a.alloc(l);
            assert!(!p1.is_null() && !p2.is_null() && p1 != p2);
            a.dealloc(p1, l);
            a.dealloc(p2, l);
            // LIFO: the most recently freed block comes back first, even
            // for another size of the same 16-byte class (3969..=3984).
            let l2 = Layout::from_size_align(3984, 16).unwrap();
            assert_eq!(a.alloc(l2), p2);
            assert_eq!(a.alloc(l), p1);
            // A different class does not see them.
            let small = Layout::from_size_align(8, 8).unwrap();
            let s = a.alloc(small);
            assert!(s != p1 && s != p2);
            a.dealloc(s, small);
            a.dealloc(p1, l);
            a.dealloc(p2, l2);
        }
    }

    #[test]
    fn emul_alloc_zeroed_and_realloc_keep_contents() {
        let a = ImmediateReuse;
        const N: usize = 3960;
        let l = Layout::from_size_align(N, 8).unwrap();
        unsafe {
            let p = a.alloc(l);
            core::ptr::write_bytes(p, 0xAB, N);
            a.dealloc(p, l);
            let z = a.alloc_zeroed(l);
            assert_eq!(z, p, "same block reissued");
            assert!((0..N).all(|i| *z.add(i) == 0));
            core::ptr::write_bytes(z, 0x5A, N);
            let big = a.realloc(z, l, 8192);
            assert!(!big.is_null());
            assert!((0..N).all(|i| *big.add(i) == 0x5A));
            let back = a.realloc(big, Layout::from_size_align(8192, 8).unwrap(), N);
            assert!((0..N).all(|i| *back.add(i) == 0x5A));
            a.dealloc(back, l);
        }
    }
}
