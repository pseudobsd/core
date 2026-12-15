// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The rfork child body (`docs/spawn-mechanism.md` sections 2 and 5).
//!
//! `rfork_thread(RFPROC | RFCFDG | RFMEM)` lands here. The child shares
//! the parent's address space (RFMEM) and runs on a parent-provided stack,
//! so the discipline is strict:
//!
//!   - no allocation (would corrupt the parent's heap);
//!   - no std lock (would deadlock the parent's own libc state);
//!   - no `thread_local!` (TLS init can allocate);
//!   - only async-signal-safe libc entries;
//!   - never panic;
//!   - on any error, write a klog line through the raw `ps5` wrapper and
//!     `libc::_exit(status)` with a non-zero code.
//!
//! The child's job is:
//!   1. `budget_set(0)` to clear per-process accounting.
//!   2. Open `/dev/deci_std{in,out,err}` as fds 0/1/2.
//!   3. `PT_TRACE_ME` so the parent can take over after execve.
//!   4. SIGINT back to `SIG_DFL` (raw `sigaction`; ITEM-213 #213.3).
//!   5. `execve` into the hijack vehicle. The parent installs the
//!      payload's argv/env/cwd through ptrace-driven syscall injection
//!      later; the child body passes a minimal argv/envp at execve time.

#![cfg(target_vendor = "sie")]

use core::ffi::{c_int, c_void};
#[cfg(feature = "stack-mmap")]
use core::sync::atomic::{AtomicPtr, Ordering};

use super::constants::{
    CHILD_STACK_SIZE, DEV_DECI_STDERR, DEV_DECI_STDIN, DEV_DECI_STDOUT, SYS_BUDGET_SET,
    SYS_SIGACTION,
};
#[cfg(feature = "stack-mmap")]
use super::constants::PAGE_SIZE;

// Child-side `_exit` codes (reach the parent as `wait4` status, modulo
// the console's exit-0-on-crash quirk).
pub const EXIT_BUDGET_FAILED: c_int = 101;
pub const EXIT_OPEN_STDIO_FAILED: c_int = 102;
pub const EXIT_PT_TRACE_ME_FAILED: c_int = 103;
pub const EXIT_EXECVE_RETURNED: c_int = 104;

/// Size of the optional guard page placed immediately after the stack
/// (ITEM-079 #79.9). Zero without the `stack-guard` feature (ZST, no
/// layout change); one PS5 page (16 KiB) with it. 16 KiB > the 0xa8-byte
/// gap between `child_stack_top()` and HOOK that 79.8 measured, so the
/// guard pushes every libstd global in the trailing .bss page (ARGC,
/// ARGV, HOOK, THREAD_INFO, GLOBAL_PANIC_COUNT) at least one page away
/// from the stack top. Verify with llvm-nm after each build.
///
/// ITEM-079 #79.11: when `stack-mmap` is on, the stack is mmap'd at
/// parent startup with real PROT_NONE guard pages; the in-.bss guard is
/// forced to 0 regardless of the `stack-guard` feature (the two features
/// are mutually exclusive in effect -- `stack-guard`'s `.bss` region and
/// its canary would otherwise sit on the PROT_NONE upper guard and
/// SIGSEGV the parent at startup, pi review 2026-11-24 bug (2)/(3)).
#[cfg(all(feature = "stack-guard", not(feature = "stack-mmap")))]
pub const CHILD_STACK_GUARD_SIZE: usize = 0x4000;
#[cfg(any(not(feature = "stack-guard"), feature = "stack-mmap"))]
pub const CHILD_STACK_GUARD_SIZE: usize = 0;

/// Canary byte filled into the guard at parent server startup. Non-zero
/// so a fresh-.bss read does not look like an intact canary; uniform so
/// any partial clobber surfaces as a run of non-`ca` bytes in hex.
pub const CHILD_STACK_GUARD_CANARY: u8 = 0xCA;

/// PS5 page size (SDK `PAGE_SIZE` = 0x4000, imported from
/// `procspawn/constants.rs`; pi --diff review 2026-11-24 bug (4)
/// flagged the earlier duplicated local constant). Used for the
/// `stack-mmap` PROT_NONE guard pages; the kernel's underlying 4 KiB
/// is covered by any 16 KiB-aligned mprotect, so this is defensively
/// correct (pi review 2026-11-24 Q2).
#[cfg(feature = "stack-mmap")]
pub const STACK_MMAP_PAGE: usize = PAGE_SIZE;

/// Which path `init_stack_mmap()` actually used -- PROT_NONE around a
/// single mapping (the preferred shape), or three separate mmaps with
/// unmapped VA holes (the fallback when mprotect refused PROT_NONE).
/// Reported in the forkd server-startup banner.
#[cfg(feature = "stack-mmap")]
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StackMmapShape {
    Uninit = 0,
    Protnone = 1,
    MunmapHole = 2,
}

#[cfg(feature = "stack-mmap")]
static STACK_MMAP_SHAPE: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(StackMmapShape::Uninit as u8);

#[cfg(feature = "stack-mmap")]
#[inline]
pub fn stack_mmap_shape() -> StackMmapShape {
    match STACK_MMAP_SHAPE.load(Ordering::SeqCst) {
        1 => StackMmapShape::Protnone,
        2 => StackMmapShape::MunmapHole,
        _ => StackMmapShape::Uninit,
    }
}

/// A fixed 2 MiB stack for the rfork child, with an optional 16 KiB
/// guard immediately after it (#79.9, `stack-guard` feature). The
/// `#[repr(C)]` layout guarantees `guard` sits at offset
/// `CHILD_STACK_SIZE` -- no padding, since `u8` is align-1 -- so a stray
/// write at/above `child_stack_top()` lands in `guard`, not in the
/// libstd globals that otherwise share its .bss page (79.8).
/// Rounded up to 16 bytes as SysV AMD64 requires. Shared across spawns
/// because the parent serialises them (see `loader.rs`'s `SPAWN_LOCK`).
///
/// Under `stack-mmap` (#79.11) the stack lives in an anonymous mmap
/// region, not in `.bss`, so this static is unused by the hot path; it
/// is kept as a tiny zero-sized placeholder so the const-assert and
/// callers that take its address still typecheck without a cfg forest.
#[repr(C, align(16))]
pub struct ChildStack {
    #[cfg(not(feature = "stack-mmap"))]
    pub stack: [u8; CHILD_STACK_SIZE],
    #[cfg(not(feature = "stack-mmap"))]
    pub guard: [u8; CHILD_STACK_GUARD_SIZE],
    // Under stack-mmap this struct is a ZST (align-16 alone does not
    // change size). The real storage is the mmap region whose base is in
    // CHILD_STACK_MMAP_BASE; CHILD_STACK as a .bss symbol collapses to
    // 0 bytes and is no longer adjacent to the libstd globals (verify
    // with llvm-nm after build: the symbol should disappear or be 0).
    #[cfg(feature = "stack-mmap")]
    _zst: [u8; 0],
}

// Compile-time proof that `guard` sits at exactly 2 MiB -- that is the
// invariant the mid-brush probe (#79.9) relies on when it reads guard
// bytes via `child_stack_top()`. If a future refactor ever lets a field
// slip between stack and guard, or `repr(C)` ever stops guaranteeing it,
// the build breaks here instead of silently clobbering the probe.
//
// Not applicable under stack-mmap (#79.11): the struct is a ZST then;
// pi review 2026-11-24 bug (5).
#[cfg(not(feature = "stack-mmap"))]
const _: () = assert!(core::mem::offset_of!(ChildStack, guard) == CHILD_STACK_SIZE);

/// The single parent-allocated stack buffer in `.bss`. See the spec:
/// "safe to `malloc` it in the parent before `rfork_thread`, and safe to
/// `free` it after the `wait4` on the exec-stop." We do neither (static
/// storage is cheaper than a heap round trip per spawn), serialising on
/// `loader::SPAWN_LOCK` instead.
///
/// ITEM-079 #79.9: initialised all-zero so the whole 2 MiB + optional
/// guard lands in `.bss` (`zeroinitializer`), not `.data` -- avoiding
/// a 2 MiB file-size bloat on `sh.elf`. With `stack-guard`, the guard's
/// canary is written at runtime by `init_guard_canary()` on server
/// startup (parent, single-threaded, before the first fork), so every
/// forked child COW-inherits the filled canary.
///
/// ITEM-079 #79.11: under `stack-mmap` this is a ZST; the real storage
/// is `CHILD_STACK_MMAP_BASE` set by `init_stack_mmap()` at parent
/// startup.
#[cfg(not(feature = "stack-mmap"))]
pub static mut CHILD_STACK: ChildStack = ChildStack {
    stack: [0; CHILD_STACK_SIZE],
    guard: [0; CHILD_STACK_GUARD_SIZE],
};
#[cfg(feature = "stack-mmap")]
pub static mut CHILD_STACK: ChildStack = ChildStack { _zst: [] };

/// Base of the RW stack portion under `stack-mmap` (#79.11). Set exactly
/// once by `init_stack_mmap()` at parent startup, before any fork. Null
/// until that call. `child_stack_top()` panics in debug if it ever reads
/// an unset pointer; in release the `debug_assert!` is compiled out and
/// the function returns `null.add(CHILD_STACK_SIZE) = 0x200000`, which
/// is a garbage stack address that would make `rfork_thread` fail -- the
/// klog line from `init_stack_mmap`'s mmap-failed branch names this,
/// and in practice a 2 MiB anon mmap failing on an idle payload is
/// near-impossible. Noted by pi --diff review 2026-11-24 bug (3).
///
/// Single-threaded init pre-fork; `SeqCst` matches the existing
/// `panic_capture.rs` pointers (pi review 2026-11-24 Q3).
#[cfg(feature = "stack-mmap")]
static CHILD_STACK_MMAP_BASE: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

/// Address `rfork_thread` takes: one-past-the-end of the stack (stacks
/// grow down). With `stack-guard` this is also the base of the guard
/// region -- the two addresses are byte-identical, and a write at or
/// above this pointer lands in the guard instead of in HOOK.
///
/// Under `stack-mmap` (#79.11), returns `CHILD_STACK_MMAP_BASE + stack`;
/// also the base of the PROT_NONE upper guard page.
#[cfg(not(feature = "stack-mmap"))]
#[inline]
pub fn child_stack_top() -> *mut c_void {
    // SAFETY: one-past-the-end of the `stack` field, byte-equal to the
    // start of `guard` (offset_of!-asserted above).
    unsafe {
        let base = core::ptr::addr_of_mut!(CHILD_STACK) as *mut u8;
        base.add(CHILD_STACK_SIZE) as *mut c_void
    }
}

#[cfg(feature = "stack-mmap")]
#[inline]
pub fn child_stack_top() -> *mut c_void {
    let base = CHILD_STACK_MMAP_BASE.load(Ordering::SeqCst);
    // SAFETY: `base` is set once by `init_stack_mmap()` before any
    // caller can run; stack-top = base + CHILD_STACK_SIZE is still inside
    // the mmap (it IS the upper guard's first byte).
    debug_assert!(!base.is_null(), "init_stack_mmap() must run before first spawn");
    unsafe { base.add(CHILD_STACK_SIZE) as *mut c_void }
}

/// Fill the guard with the canary byte. **Parent only, call once at
/// server startup, before the first fork.** A no-op without the
/// `stack-guard` feature (`CHILD_STACK_GUARD_SIZE` is 0 and the
/// `write_bytes` writes zero bytes). After this, any forked child sees
/// the canary via COW -- the mid-brush probe reads it per external
/// return to detect a stray write at/above `child_stack_top()`.
///
/// Under `stack-mmap` (#79.11) this is a hard no-op (gated out entirely),
/// since `child_stack_top()` points at the PROT_NONE upper guard page
/// and a `write_bytes` there would SIGSEGV the parent (pi review
/// 2026-11-24 bug (2)).
///
/// # Safety
/// The caller must not hold a reference into `CHILD_STACK` and must not
/// have any rfork child running (would race RFMEM). Both are true at the
/// one call site in `contrib/sh/src/forkd.rs::forkd_loop`.
#[cfg(not(feature = "stack-mmap"))]
pub unsafe fn init_guard_canary() {
    // SAFETY: `child_stack_top()` is the start of `guard`, which is
    // `CHILD_STACK_GUARD_SIZE` bytes. `write_bytes` is a plain memset
    // with a mutable pointer that we own exclusively at startup.
    unsafe {
        core::ptr::write_bytes(
            child_stack_top() as *mut u8,
            CHILD_STACK_GUARD_CANARY,
            CHILD_STACK_GUARD_SIZE,
        );
    }
}
/// No-op under `stack-mmap`; same signature as the canary version above.
///
/// # Safety
/// None needed (the body is empty); kept `unsafe` so a caller compiles
/// the same under either feature set.
#[cfg(feature = "stack-mmap")]
pub unsafe fn init_guard_canary() {}

/// Pointer to the guard region's first byte (same address as
/// `child_stack_top()`). `None` when the feature is off (ZST), or under
/// `stack-mmap` (the "guard" is a PROT_NONE page; a probe read there
/// would fault -- pi review 2026-11-24 bug (3)). For the mid-brush
/// probe's async-signal-safe read.
#[cfg(not(feature = "stack-mmap"))]
#[inline]
pub fn child_stack_guard_ptr() -> Option<*const u8> {
    if CHILD_STACK_GUARD_SIZE == 0 {
        None
    } else {
        Some(child_stack_top() as *const u8)
    }
}
#[cfg(feature = "stack-mmap")]
#[inline]
pub fn child_stack_guard_ptr() -> Option<*const u8> {
    None
}

/// Allocate the 2 MiB RW stack between two PROT_NONE guard pages
/// (ITEM-079 #79.11). **Parent only, call once at server startup, before
/// the first fork.**
///
/// Preferred shape (`StackMmapShape::Protnone`): one `mmap` of
/// `PAGE + CHILD_STACK_SIZE + PAGE`, then `mprotect(PROT_NONE)` the two
/// guard pages at either end. Standard FreeBSD idiom; pi review
/// 2026-11-24 Q1.
///
/// Fallback shape (`StackMmapShape::MunmapHole`) when
/// `mprotect(PROT_NONE)` is refused by the kernel: three separate mmaps
/// -- a PROT_NONE guard, the RW stack, and a PROT_NONE guard, each as
/// its own `MAP_PRIVATE|MAP_ANON` mapping. **Each guard is a real
/// reserved VA with PROT_NONE** (so a write to it faults), but the
/// three mappings are **not guaranteed adjacent** -- the kernel may
/// place them anywhere in the VA space. In practice on FreeBSD/PS5 the
/// kernel allocates them close together, but the guards no longer sit
/// at exactly `base + stack` / `base - PAGE`; the writer's fault only
/// catches if it uses the specific guard VA or if the VAs happen to
/// land adjacent. Still a real PROT_NONE page, not just "the hope VA
/// stays unmapped". pi --diff review 2026-11-24 flagged the earlier
/// "single stack mmap" implementation as not matching recorded fix (6).
///
/// Writes `CHILD_STACK_MMAP_BASE` to the base of the RW portion and
/// `STACK_MMAP_SHAPE` to the shape taken.
///
/// # Safety
/// Must be called once, parent, single-threaded, before any rfork or
/// libc::fork. Repeated calls leak the earlier mapping.
#[cfg(feature = "stack-mmap")]
pub unsafe fn init_stack_mmap() {
    let page = STACK_MMAP_PAGE;
    let stack = CHILD_STACK_SIZE;
    let total = page + stack + page;

    // Preferred: one mmap, then mprotect the two guard pages.
    // SAFETY: plain syscalls, inputs are page-sized constants.
    let base = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            total,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if base == libc::MAP_FAILED {
        ps5::klog::log("procspawn: init_stack_mmap: primary mmap failed");
        // No fallback possible without any mapping. Leave base null;
        // debug_assert in child_stack_top() will fire at first spawn
        // (debug) / rfork_thread fails with EFAULT (release).
        return;
    }
    let base_u8 = base as *mut u8;
    let lower_guard = base_u8;
    let upper_guard = unsafe { base_u8.add(page + stack) };

    let lp = unsafe { libc::mprotect(lower_guard as *mut c_void, page, libc::PROT_NONE) };
    let up = unsafe { libc::mprotect(upper_guard as *mut c_void, page, libc::PROT_NONE) };
    if lp == 0 && up == 0 {
        CHILD_STACK_MMAP_BASE.store(unsafe { base_u8.add(page) }, Ordering::SeqCst);
        STACK_MMAP_SHAPE.store(StackMmapShape::Protnone as u8, Ordering::SeqCst);
        return;
    }

    // Fallback: mprotect was refused on one side. Undo and switch to
    // three-mmap shape -- each guard is a separate PROT_NONE mmap, the
    // stack is a separate RW mmap, no adjacency guarantee.
    ps5::klog::log("procspawn: init_stack_mmap: mprotect(PROT_NONE) refused; falling back to three-mmap PROT_NONE guards");
    let _ = unsafe { libc::munmap(base, total) };

    let lower = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    let stack_only = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            stack,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    let upper = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            page,
            libc::PROT_NONE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if stack_only == libc::MAP_FAILED {
        ps5::klog::log("procspawn: init_stack_mmap: fallback stack mmap failed");
        // Clean up whatever guards succeeded; nothing to store.
        if lower != libc::MAP_FAILED {
            let _ = unsafe { libc::munmap(lower, page) };
        }
        if upper != libc::MAP_FAILED {
            let _ = unsafe { libc::munmap(upper, page) };
        }
        return;
    }
    // Keep whichever guard mmaps succeeded; a failed guard alloc only
    // weakens the probe on that side (klog it so the evidence names
    // the weakening).
    if lower == libc::MAP_FAILED {
        ps5::klog::log("procspawn: init_stack_mmap: fallback lower-guard mmap failed (no lower guard this boot)");
    }
    if upper == libc::MAP_FAILED {
        ps5::klog::log("procspawn: init_stack_mmap: fallback upper-guard mmap failed (no upper guard this boot)");
    }
    CHILD_STACK_MMAP_BASE.store(stack_only as *mut u8, Ordering::SeqCst);
    STACK_MMAP_SHAPE.store(StackMmapShape::MunmapHole as u8, Ordering::SeqCst);
}
/// No-op stand-in when the `stack-mmap` feature is off.
///
/// # Safety
///
/// Always safe to call: it does nothing. It is `unsafe` only to match the
/// signature of the feature-on version above.
#[cfg(not(feature = "stack-mmap"))]
pub unsafe fn init_stack_mmap() {}

// libc 0.2.191 does not bind `rfork_thread`; the SDK libc does
// (`$PS5_PAYLOAD_SDK/target/include/unistd.h:549`). Local extern binding.
extern "C" {
    pub fn rfork_thread(
        flags: c_int,
        stack: *mut c_void,
        func: unsafe extern "C" fn(*mut c_void) -> c_int,
        arg: *mut c_void,
    ) -> libc::pid_t;
}

// RFPROC = 1<<4; RFCFDG = 1<<12; RFMEM = 1<<5 (SDK sys/unistd.h).
pub const RFPROC: c_int = 1 << 4;
pub const RFCFDG: c_int = 1 << 12;
pub const RFMEM: c_int = 1 << 5;

/// Hijack vehicle path, NUL-terminated for `execve`.
pub const HIJACK_PATH_C: &[u8] = b"/system/vsh/app/NPXS40112/eboot.bin\0";

/// Write one short, allocation-free diagnostic to klog. The `ps5::klog`
/// wrapper writes through libc's `klog_puts`, which the SDK ships as a
/// thin raw-syscall wrapper.
#[inline]
fn diag(line: &str) {
    ps5::klog::log(line);
}

/// The rfork entry point. `arg` is ignored (no per-spawn state reaches
/// the child through this pointer; the parent coordinates after execve).
///
/// # Safety
/// Only the child side of `rfork_thread` may call this. Never returns.
pub unsafe extern "C" fn child_body(_arg: *mut c_void) -> c_int {
    // 1. Clear per-process accounting. A single raw syscall; a
    //    non-zero return means failure, in which case the child dies
    //    before its execve. (CLAUDE.md "Child-process scheme".)
    if libc::syscall(SYS_BUDGET_SET, 0i64) != 0 {
        diag("procspawn: child budget_set failed");
        libc::_exit(EXIT_BUDGET_FAILED);
    }

    // 2. Open /dev/deci_std{in,out,err} so the child has fds 0/1/2 at
    //    execve time. RFCFDG left the table empty; the first open gets
    //    fd 0, the next fd 1, the next fd 2.
    for path in [DEV_DECI_STDIN, DEV_DECI_STDOUT, DEV_DECI_STDERR] {
        let fd = libc::open(path.as_ptr() as *const _, libc::O_RDWR);
        if fd < 0 {
            diag("procspawn: child deci_std open failed");
            libc::_exit(EXIT_OPEN_STDIO_FAILED);
        }
    }

    // 3. Mark self as traced so the parent can attach after execve.
    //    `ptrace(PT_TRACE_ME, 0, 0, 0)`.
    if libc::ptrace(libc::PT_TRACE_ME, 0, core::ptr::null_mut(), 0) != 0 {
        diag("procspawn: child PT_TRACE_ME failed");
        libc::_exit(EXIT_PT_TRACE_ME_FAILED);
    }

    // 4. ITEM-213 #213.3: start the program with SIGINT at SIG_DFL.
    //    `SIG_IGN` survives rfork and execve, and an `sh` that ignores
    //    SIGINT (contrib/sh `run()`) starts children through here: without
    //    this, a loader-spawned external (and a non-forked `sh`'s private
    //    fork server, and every applet that server forks) would ignore
    //    the SIGINT `sh` forwards. A raw syscall, not libc's `sigaction`:
    //    this child shares the parent's memory (RFMEM) and a libc wrapper
    //    may keep its own per-signal table under a lock; the syscall
    //    touches nothing but this stack. An all-zero `sigaction` is
    //    SIG_DFL, no flags, empty mask. Non-fatal: on failure the program
    //    still runs, it only ignores SIGINT.
    //    (`docs/records/sh-sigint-213.md` (c).)
    let dfl: libc::sigaction = core::mem::zeroed();
    if libc::syscall(
        SYS_SIGACTION,
        libc::SIGINT as libc::c_long,
        &dfl as *const libc::sigaction,
        core::ptr::null_mut::<libc::sigaction>(),
    ) != 0
    {
        diag("procspawn: child SIGINT reset failed");
    }

    // 5. execve into the hijack vehicle. argv is a single-element vector
    //    pointing at the path; envp is null. The parent rewrites argv
    //    and envp for the payload later.
    //
    //    Two stack-local null-terminated vectors: not allocated, just
    //    pointer arrays on the parent-provided stack we're running on.
    let argv: [*const i8; 2] = [HIJACK_PATH_C.as_ptr() as *const i8, core::ptr::null()];
    let envp: [*const i8; 1] = [core::ptr::null()];
    libc::execve(
        HIJACK_PATH_C.as_ptr() as *const i8,
        argv.as_ptr(),
        envp.as_ptr(),
    );
    // execve returned -> failure.
    diag("procspawn: child execve returned");
    libc::_exit(EXIT_EXECVE_RETURNED);
}
