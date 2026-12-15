// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-079 #79.13: write-protect HOOK's `.bss` page in the fork
//! child.
//!
//! Context (docs/records/crash-mitigation-79.md "79.12"): the fork-child SIGSEGV at
//! `std::panicking::panic_with_hook`'s `callq *0x28(%r14)` with
//! rip=0x0 (NULL instruction fetch) is reached after HOOK+0x10 (the
//! hook vtable pointer slot) was overwritten with
//! `0xffffffff000000XX` (the low 32 bits are crash-pid+1 across every
//! inspected core). HOOK is byte-clean at every probe anchor up to
//! the mid-brush per-external snapshot (79.11, 79.12), so the write
//! happens AFTER install_fork_child_panic_hook returns and inside
//! `run_brush`'s loop. 79.9 moved HOOK +0x4000 and the crash
//! vanished; 79.11 moved only CHILD_STACK and the crash stayed. So
//! the writer is HOOK-VA-targeting (not a plain stack overrun of
//! CHILD_STACK), and the shape `{u32 small, u32 0xffffffff}` suggests
//! a stale fd pair, pollfd, or wait-status struct whose destination
//! was computed from a sibling symbol on HOOK's page.
//!
//! Strategy for one live boot: after `install_fork_child_panic_hook`
//! returns (HOOK now holds a valid `Hook::Custom(data,vtable)`) and
//! after `apply_env` (ENV_LOCK is on HOOK's page at +0x50, a
//! legitimate write-after-fork), call `mprotect(hook_page,
//! PAGE_SIZE=0x4000, PROT_READ)`. Any later store into HOOK's page
//! then faults AT ITS OWN INSTRUCTION. The in-process SIGSEGV
//! handler does NOT fire on this target (Syscore preempts it:
//! docs/records/foundation-review-79.md 79.6, crash-mitigation-79.md 79.10; the `.prosperodmp` is
//! the only reliable capture channel on PS5). Syscore's coredump
//! will carry the trapframe for the faulting instruction; the
//! calibrated register reader from 79.12 (`tools/fork-probe/
//! core-regs.py`) then reads the rip + stored value from the
//! captured context.
//!
//! Classification by in-page offset (from 79.8 packing + 79.3's
//! THREAD_INFO/GLOBAL_PANIC_COUNT). Offsets are from the cluster's
//! base symbol (SH_FMEM_SEQ at +0x00); the cluster sits inside the
//! single 0x4000 page that mprotect protects. Expected fault
//! targets the corruptor at +0xb8 (HOOK+0x10 = the vtable-pointer
//! slot `panic_with_hook` dereferences with `callq *0x28(%r14)`),
//! but the row 79.13 spec (2026-11-24, lane prompt) explicitly
//! accepts a legit-writer fault as "informative -- record it".
//! Any writer to this page in the fork child AFTER apply_env is
//! fair game. Pi 2026-11-24 review raised that ENV_LOCK (+0x50) is
//! hit by any `std::env::var` after mprotect, and run_brush /
//! coreutils::dispatch read env (PATH, LS_COLORS, HOME, ...), so
//! +0x50 is the LIKELY first fault; the row's DoD "name the first
//! writer" covers that case too.
//!
//!   +0x00  SH_FMEM_SEQ      (gated off by this feature; see
//!                             src/platform/forkd/client.rs)
//!   +0x08  SELF_CHECK
//!   +0x18  STARTER
//!   +0x28  rayon THE_REGISTRY (not used in a fork child; CLAUDE.md
//!                               "no rayon in a forked command")
//!   +0x38  signal_hook_registry::GLOBAL_DATA (brush/tokio may
//!                             register signals after fork;
//!                             docs/records/foundation-review-79.md 79.3)
//!   +0x50  ENV_LOCK          (legitimate -- written by apply_env
//!                             AND by every std::env::var / var_os
//!                             / vars call; the LIKELY first fault
//!                             because brush/dispatch read env
//!                             after mprotect)
//!   +0x60  ARGC              (set by `std::rt::init` in parent;
//!                             fork child inherits, no re-write)
//!   +0x68  ARGV              (ditto)
//!   +0xa8  HOOK              (`Hook::Custom(data,vtable)` after
//!                             install; only read by panic_with_hook)
//!   +0xb8  HOOK+0x10         (the vtable pointer slot; EXPECTED
//!                             corruptor fault target. 79.12 cores
//!                             have HOOK+0x10 overwritten with
//!                             `0xffffffff000000XX` where XX is
//!                             crash-pid+1)
//!   +0xc0  THREAD_INFO       (written only on OS-thread spawn; the
//!                             child builds a current-thread runtime
//!                             so should not fire)
//!   +0xd8  GLOBAL_PANIC_COUNT (written at panic ENTRY, before the
//!                             hook dispatch; a fault here means
//!                             the panic path ran but the corruptor
//!                             did NOT fire on this boot)
//!
//! Interpretation of the one live boot:
//!  - fault at +0xb8 -> corruptor caught in the act (jackpot).
//!  - fault at +0xd8 -> panic path ran; corruptor did not fire.
//!  - fault at +0x50 -> ENV_LOCK (likely first fault); the WP
//!                       mechanism works, proves row 79.14 can
//!                       narrow by eliminating env reads.
//!  - fault at +0x38 -> signal registry install.
//!  - other offsets  -> name the writer from llvm-nm vs the
//!                       trapframe rip.
//!
//! IMPORTANT: do NOT restore `PROT_READ|PROT_WRITE` before the panic
//! hook body runs. The hook body (contrib/sh/src/panic_hook.rs) only
//! reads HOOK via `panic_with_hook`; it does not modify HOOK's page.
//! It does best-effort writeln on `stderr` and then
//! `std::process::abort()`, neither of which touches HOOK's page.
//! `GLOBAL_PANIC_COUNT` IS on HOOK's page and IS written on panic
//! entry -- that's fine: if the corruptor already faulted, we have
//! the capture; if not, the panic-count write also faults, which
//! itself is evidence ("panic path reached, corruptor did not fire
//! on this boot"). Pi review 2026-11-24.
//!
//! Gated on `hook-wp` + `target_vendor = "sie"` so a host build is a
//! no-op and a production build (no `hook-wp`) is unaffected.

/// PS5 page size: SDK `PAGE_SIZE` = 0x4000. Same constant the
/// stack-mmap feature uses (src/platform/procspawn/constants.rs).
/// `mprotect`'s base must be page-aligned; `hook_rt_addr &
/// !(PAGE_SIZE - 1)` always produces a 0x4000-aligned value because
/// the mask clears the low 14 bits (e.g. 0x8e2688 & ~0x3fff =
/// 0x8e0000, which IS 0x4000-aligned: 0x8e0000 / 0x4000 = 0x238).
/// The 79.8 cluster offsets are from the base SH_FMEM_SEQ, not from
/// the page boundary, so HOOK's cluster offset (0xa8) + the base's
/// own offset within the page combine to its page_off (typically
/// 0xa8 or thereabouts when SH_FMEM_SEQ sits near the page start).
const PAGE_SIZE: usize = 0x4000;

/// Install the write protection on HOOK's page. Caller passes the
/// resolved runtime HOOK address (from `foundation_probe::hook_addr_resolved`).
/// A zero / non-slide-ok address is an abort: klog and do nothing.
///
/// Called once per fork-child body (each child is a fresh COW of
/// the parent's zeroed `.bss`, so no cross-child state carries).
///
/// Must be called AFTER `install_fork_child_panic_hook` and AFTER
/// `apply_env`. Called from the fork-child body in
/// `contrib/sh/src/forkd.rs` under `#[cfg(all(feature = "hook-wp",
/// target_vendor = "sie"))]`.
#[cfg(all(feature = "hook-wp", target_vendor = "sie"))]
pub fn install(hook_rt_addr: usize) {
    use crate::platform::klog;

    if hook_rt_addr == 0 {
        klog("forkd: hook-wp skip: hook_rt_addr=0 (slide not resolved)");
        return;
    }
    let page_base = hook_rt_addr & !(PAGE_SIZE - 1);
    let hook_off = hook_rt_addr - page_base;

    // Log current HOOK bytes (24 B = the fat-pointer triple for the
    // `Hook::Custom(Box<dyn Fn(...)>)` enum variant) so the baseline
    // just before the lock-down is in klog. Byte-exact read so a
    // later fault's residual bytes can be compared. Signal-safe
    // discipline is not required here (we are not in a signal
    // handler); but we stay allocation-light to avoid perturbing
    // layout.
    //
    // SAFETY: hook_rt_addr was resolved from the probe's offset
    // file in the parent; the address lives in our own .bss (not
    // in a user-supplied region). A 24 B read is well within the
    // HOOK static's storage.
    let bytes = unsafe { core::ptr::read_volatile(hook_rt_addr as *const [u8; 24]) };
    klog(&format!(
        "forkd: hook-wp baseline pid={} hook_addr=0x{:x} page_base=0x{:x} page_off=0x{:x} bytes={}",
        unsafe { libc::getpid() },
        hook_rt_addr,
        page_base,
        hook_off,
        hex24(&bytes),
    ));

    // SAFETY: mprotect on a page-aligned, page-sized range of our
    // own .bss. PROT_READ is a plain downgrade of PROT_READ|PROT_WRITE.
    let rc = unsafe {
        libc::mprotect(
            page_base as *mut core::ffi::c_void,
            PAGE_SIZE,
            libc::PROT_READ,
        )
    };
    if rc == 0 {
        klog(&format!(
            "forkd: hook-wp applied pid={} page_base=0x{:x} size=0x{:x} prot=PROT_READ",
            unsafe { libc::getpid() },
            page_base,
            PAGE_SIZE,
        ));
    } else {
        let eno = errno();
        klog(&format!(
            "forkd: hook-wp mprotect failed pid={} page_base=0x{:x} rc={} errno={}",
            unsafe { libc::getpid() },
            page_base,
            rc,
            eno,
        ));
    }
}

/// Non-PS5 / non-hook-wp: no-op so the call site stays cfg-free at
/// the top level.
#[cfg(not(all(feature = "hook-wp", target_vendor = "sie")))]
pub fn install(_hook_rt_addr: usize) {}

/// Hex string for 24 bytes, no separator. Allocates one `String` per
/// call -- called once per fork-child right before mprotect, so the
/// cost is bounded.
#[cfg(all(feature = "hook-wp", target_vendor = "sie"))]
fn hex24(bytes: &[u8; 24]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(48);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Last errno via FreeBSD libc's `__error`. libc crate binds this
/// on freebsd targets (also used in src/platform/procspawn/stubs.rs
/// and src/platform/procspawn/child.rs).
#[cfg(all(feature = "hook-wp", target_vendor = "sie"))]
#[inline]
fn errno() -> i32 {
    // SAFETY: `__error` returns a pointer to a thread-local int; in
    // a single-threaded fork child the thread-local is fine. Reading
    // the i32 through the returned pointer is a plain load.
    unsafe { *libc::__error() }
}
