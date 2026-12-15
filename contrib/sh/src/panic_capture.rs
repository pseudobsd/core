// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-079 row 79.6 -- panic-site capture.
//!
//! When the fork child crashes in `std::panicking::panic_with_hook` at
//! `callq *0x28(%r14)` with fault address 0x0 (#74.1b / #74.3), the
//! `.prosperodmp` carries only the register array and a few scattered
//! 0x400-byte scratch pages, and the Sony coredumper omits
//! `.data.rel.ro`, so the actual values the live code tried to call
//! through are never written to disk (docs/records/foundation-review-79.md
//! "79.3a core read"). This module installs a SIGSEGV + SIGBUS +
//! SIGILL signal handler that reads `mc_r14` from the signal's
//! `ucontext_t`, dereferences `*(r14 + 0x28)` carefully (with a
//! `mincore(2)` guard to avoid a recursive crash on an unmapped
//! vtable), and writes a one-frame capture to a pipe before
//! `_exit(134)`ing the child. The parent's foundation-probe reader
//! sees the frame on the pipe and klogs it before the server reaps
//! the child; Syscore's coredumper still fires, but by then the
//! decisive byte has been recorded.
//!
//! Signal-safe in a single-threaded child: a fixed stack buffer,
//! `libc::write`, `libc::getpid` and `libc::_exit` (all three on
//! POSIX's async-signal-safe list) plus `libc::mincore` (a thin
//! FreeBSD syscall wrapper; NOT on POSIX's list but safe in a
//! single-threaded child because there is no libc lock to deadlock
//! on, pi review 2026-11-24). No Rust allocation, no Rust panic,
//! no std lock, no thread-local, no `format!`. Matches CLAUDE.md
//! "Child-process scheme" child-side rules.
//!
//! Gated on `forkd-test`; never compiled into production sh.elf.

use core::sync::atomic::{AtomicI32, Ordering};

use libc::c_int;

/// Frame layout (CRASH_FRAME_LEN = 56 bytes):
///   tag       u8   = 0x99        // panic-capture crash frame marker
///   _pad      [u8; 3]
///   pid       i32 LE
///   signo     i32 LE
///   _pad      [u8; 4]
///   fault_addr u64 LE             // mc_addr from siginfo/mcontext
///   rip       u64 LE               // mc_rip
///   r14       u64 LE               // mc_r14
///   slot      u64 LE               // *(r14 + 0x28), or 0 if unreadable
///   flags     u32 LE
///   _tail_pad [u8; 4]
///
/// 1+3 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4 + 4 = 56.
pub const CRASH_FRAME_LEN: usize = 1 + 3 + 4 + 4 + 4 + 8 + 8 + 8 + 8 + 4 + 4;
pub const CRASH_TAG: u8 = 0x99;

/// Flag bits in the crash frame.
pub const CRASH_FLAG_SLOT_READ_OK: u32 = 1 << 0;
pub const CRASH_FLAG_R14_OUT_OF_RANGE: u32 = 1 << 1;
pub const CRASH_FLAG_SLOT_PAGE_UNMAPPED: u32 = 1 << 2;

/// The pipe write-end the child's SIGSEGV handler will dump the
/// capture frame into. Parent sets it just before `libc::fork()`;
/// cleared in the parent after each fork site so a crash between
/// fork and reap cannot leak a stale fd into an unrelated event.
///
/// Accessed via SeqCst atomics only.
pub static CHILD_CRASH_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

/// Child-side: set the write-end the crash handler will use. Called
/// from the fork child just after the pre-install foundation probe
/// has written its first frame on the same pipe. The parent never
/// sets this: the child's COW copy is the only one the handler
/// ever reads, so each fork event has its own private value.
#[inline]
pub fn set_child_crash_write_fd(fd: c_int) {
    CHILD_CRASH_WRITE_FD.store(fd, Ordering::SeqCst);
}

/// Child-side: take the write fd. Returns `-1` when none is set.
/// Only called by the PS5-only signal handler.
#[cfg(target_vendor = "sie")]
#[inline]
fn take_child_crash_write_fd() -> c_int {
    CHILD_CRASH_WRITE_FD.load(Ordering::SeqCst) as c_int
}

/// Page size the `mincore` check walks. FreeBSD/PS5 payload pages
/// are 0x4000; `mincore(2)` on FreeBSD takes a page-aligned base,
/// so we round `r14 + 0x28` down. PS5-only: `page_mapped` (the
/// only user) is cfg'd to the sie target.
#[cfg(target_vendor = "sie")]
const PAGE_SIZE: usize = 0x4000;

/// Check whether a one-byte read at `addr` would fault.
///
/// FreeBSD's `mincore(addr_page, len, vec)` writes one byte per
/// page to `vec`; the low bit indicates residency. We only need
/// "is this page mapped", which is equivalent to "mincore returns
/// 0 (success)". An unmapped page returns `EFAULT`. PS5-only: the
/// `*mut i8` argument type is FreeBSD-specific (macOS uses `*mut
/// c_char` = `*mut i8` too, but on other hosts it may differ, and
/// we never call this on host).
#[cfg(target_vendor = "sie")]
#[inline]
unsafe fn page_mapped(addr: usize) -> bool {
    let page = addr & !(PAGE_SIZE - 1);
    let mut vec: u8 = 0;
    // SAFETY: mincore is async-signal-safe (syscall); vec is a stack
    // byte we own. Pass len = PAGE_SIZE so the kernel writes exactly
    // one byte at `vec`.
    let rc = unsafe {
        libc::mincore(
            page as *const _,
            PAGE_SIZE,
            &mut vec as *mut u8 as *mut i8,
        )
    };
    rc == 0
}

/// Write `n` bytes to `fd`, best effort. Signal-safe. Short writes
/// are tolerated (the parent sees a short frame and klogs it). Only
/// used by the signal handler, which is PS5-only; the host build
/// never hits this path.
#[cfg(target_vendor = "sie")]
#[inline]
unsafe fn write_all(fd: c_int, buf: *const u8, n: usize) {
    unsafe {
        libc::write(fd, buf as *const _, n);
    }
}

/// The signal handler itself. `sa_sigaction` three-argument shape.
/// SAFETY: runs in signal context; only async-signal-safe primitives
/// are used. `uap` is a `*mut libc::ucontext_t` on FreeBSD; on host
/// builds the handler compiles to a tiny `_exit(134)` stub because
/// `mcontext_t`'s field layout differs per OS (macOS uses
/// `__darwin_mcontext64` with no `mc_r14`), and the host side never
/// installs this handler anyway.
#[cfg(target_vendor = "sie")]
extern "C" fn handler(signo: c_int, _si: *mut libc::siginfo_t, uap: *mut core::ffi::c_void) {
    let uc = uap as *mut libc::ucontext_t;
    if uc.is_null() {
        // No context: can't read registers. Write a minimal frame.
        let fd = take_child_crash_write_fd();
        if fd >= 0 {
            let mut buf = [0u8; CRASH_FRAME_LEN];
            buf[0] = CRASH_TAG;
            let pid = unsafe { libc::getpid() } as i32 as u32;
            buf[4..8].copy_from_slice(&pid.to_le_bytes());
            let sg = signo as u32;
            buf[8..12].copy_from_slice(&sg.to_le_bytes());
            unsafe { write_all(fd, buf.as_ptr(), CRASH_FRAME_LEN) };
        }
        // #79.6 / pi review 2026-11-24: _exit(0) so the server's
        // proto::decode_status sees raw=0 + no status byte = Crashed
        // (the shape production expects and the 65.16/65.17 safety
        // nets key on). _exit(134) would decode as Exited(134)
        // instead.
        unsafe { libc::_exit(0) };
    }

    let mc = unsafe { &(*uc).uc_mcontext };
    let fault_addr = mc.mc_addr as u64;
    let rip = mc.mc_rip as u64;
    let r14 = mc.mc_r14 as u64;

    // Try to read *(r14 + 0x28). Guard with a canonical-range check
    // plus mincore so we don't trigger a recursive SIGSEGV. The
    // slot is 8 bytes.
    let mut slot: u64 = 0;
    let mut flags: u32 = 0;
    let slot_addr = r14.wrapping_add(0x28) as usize;
    if !(0x1_0000..0x0000_7FFF_FFFF_F000).contains(&(r14 as usize)) {
        flags |= CRASH_FLAG_R14_OUT_OF_RANGE;
    } else if !unsafe { page_mapped(slot_addr) } {
        flags |= CRASH_FLAG_SLOT_PAGE_UNMAPPED;
    } else {
        // Page is mapped; read 8 bytes volatile.
        slot = unsafe { core::ptr::read_volatile(slot_addr as *const u64) };
        flags |= CRASH_FLAG_SLOT_READ_OK;
    }

    let fd = take_child_crash_write_fd();
    if fd >= 0 {
        let mut buf = [0u8; CRASH_FRAME_LEN];
        let mut off = 0usize;
        buf[off] = CRASH_TAG;
        off += 4; // tag + 3-byte pad
        let pid = unsafe { libc::getpid() } as i32 as u32;
        buf[off..off + 4].copy_from_slice(&pid.to_le_bytes());
        off += 4;
        let sg = signo as u32;
        buf[off..off + 4].copy_from_slice(&sg.to_le_bytes());
        off += 4;
        off += 4; // _pad
        buf[off..off + 8].copy_from_slice(&fault_addr.to_le_bytes());
        off += 8;
        buf[off..off + 8].copy_from_slice(&rip.to_le_bytes());
        off += 8;
        buf[off..off + 8].copy_from_slice(&r14.to_le_bytes());
        off += 8;
        buf[off..off + 8].copy_from_slice(&slot.to_le_bytes());
        off += 8;
        buf[off..off + 4].copy_from_slice(&flags.to_le_bytes());
        off += 4;
        off += 4; // tail pad
        debug_assert_eq!(off, CRASH_FRAME_LEN);
        unsafe { write_all(fd, buf.as_ptr(), CRASH_FRAME_LEN) };
    }

    // Dump captured. _exit(0) so the server's proto::decode_status
    // sees raw=0 + no status byte = Crashed (the production shape
    // the 65.16/65.17 safety nets key on). pi review 2026-11-24
    // called this out: _exit(N!=0) decodes as Exited(N), not Crashed.
    unsafe { libc::_exit(0) };
}

/// Install the SIGSEGV / SIGBUS / SIGILL capture handler. Call at
/// the very start of the fork child, before anything that could
/// crash through a bad vtable (notably BEFORE
/// `install_fork_child_panic_hook`, so a crash inside set_hook
/// itself is still caught).
///
/// Idempotent across calls; replaces the previous handler.
///
/// Host build: no-op (keeps the call site cfg-free).
#[cfg(not(target_vendor = "sie"))]
pub fn install_crash_capture() {}

#[cfg(target_vendor = "sie")]
pub fn install_crash_capture() {
    use core::mem::MaybeUninit;

    // SAFETY: zero-initialising a sigaction is safe. SA_SIGINFO +
    // SA_RESETHAND means the three-arg handler shape is used AND the
    // disposition resets to SIG_DFL on first entry -- so a recursive
    // SIGSEGV from the handler itself (if mincore were wrong and the
    // volatile read still faulted) does NOT loop; it just terminates.
    let mut act: libc::sigaction = unsafe { MaybeUninit::zeroed().assume_init() };
    act.sa_sigaction = handler as *const () as usize;
    act.sa_flags = libc::SA_SIGINFO | libc::SA_RESETHAND;
    // Empty mask: leave all signals unblocked while the handler runs
    // (mincore / write / _exit don't need any signals; nothing to
    // nest).
    unsafe {
        libc::sigemptyset(&mut act.sa_mask as *mut _);
    }
    for sig in [libc::SIGSEGV, libc::SIGBUS, libc::SIGILL] {
        unsafe {
            libc::sigaction(sig, &act as *const _, core::ptr::null_mut());
        }
    }
}

/// Parse a crash frame from `buf` and format it as a one-line log
/// message. `buf` must be at least `CRASH_FRAME_LEN` bytes; shorter
/// returns `None`.
///
/// Host-portable (no PS5 calls) so the host test in
/// `host-tests/tests/panic_capture.rs` can exercise it.
#[allow(dead_code)] // the sh bin only writes frames; host-tests decode them
pub fn decode_crash_frame(buf: &[u8]) -> Option<CrashFrame> {
    if buf.len() < CRASH_FRAME_LEN {
        return None;
    }
    if buf[0] != CRASH_TAG {
        return None;
    }
    let pid = i32::from_le_bytes(buf[4..8].try_into().ok()?);
    let signo = i32::from_le_bytes(buf[8..12].try_into().ok()?);
    let fault_addr = u64::from_le_bytes(buf[16..24].try_into().ok()?);
    let rip = u64::from_le_bytes(buf[24..32].try_into().ok()?);
    let r14 = u64::from_le_bytes(buf[32..40].try_into().ok()?);
    let slot = u64::from_le_bytes(buf[40..48].try_into().ok()?);
    let flags = u32::from_le_bytes(buf[48..52].try_into().ok()?);
    Some(CrashFrame {
        pid,
        signo,
        fault_addr,
        rip,
        r14,
        slot,
        flags,
    })
}

/// Decoded fields of one crash frame.
#[allow(dead_code)] // built only by decode_crash_frame (host-tests)
#[derive(Debug, Clone, Copy)]
pub struct CrashFrame {
    pub pid: i32,
    pub signo: i32,
    pub fault_addr: u64,
    pub rip: u64,
    pub r14: u64,
    pub slot: u64,
    pub flags: u32,
}

impl CrashFrame {
    /// A compact one-line summary suitable for klog or a test assert.
    #[allow(dead_code)] // host-tests only
    pub fn summary(&self) -> String {
        format!(
            "panic_capture pid={} signo={} fault_addr=0x{:x} rip=0x{:x} r14=0x{:x} slot=0x{:x} flags=0x{:x}",
            self.pid, self.signo, self.fault_addr, self.rip, self.r14, self.slot, self.flags
        )
    }
}
