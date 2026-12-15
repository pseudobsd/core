// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Alloc/free trace global allocator -- ITEM-079 #79.20.
//!
//! Probe-only: gated on cargo feature `alloc-trace`. Every
//! `alloc`/`alloc_zeroed`/`dealloc`/`realloc` call is appended to a
//! 65536-entry ring buffer in an mmap'd anonymous region. The
//! allocator itself is a PASS-THROUGH to `std::alloc::System` -- NO
//! poison, NO quarantine, NO delayed reuse -- so block reuse stays
//! immediate (the 79.17/79.18 `Box::pin(future)` reuse that 79.19
//! confirmed drives the crash). OFF by default.
//!
//! Why mmap and not .bss. ITEM-079 #79.8 found most `.bss` pages are
//! NOT dumped by Syscore's core-dumper. 79.14 saw explicit mmap'd
//! anonymous pages ARE dumped (that boot's `SceLibcInternalHeap` and
//! the `Box::leak`'d marker both landed in the core). So the ring
//! lives in an mmap region: 65536 entries * 32 bytes = 2 MiB, lazily
//! created on the first alloc call (see `ensure_ring`), pre-faulted
//! page-by-page so every byte is resident when the crash fires.
//!
//! Why 65536 entries. Round-trip fork + brush init + 50-iter
//! `ls /data/psshd` under the 79.19 R-fresh-50iter case produced
//! ~a few thousand allocs per fork-child (Inferred from brush's own
//! allocation density; the 79.19 klog counted only the `future_pid_addr`
//! occurrences, not the full alloc count). 65536 gives comfortable
//! headroom for several fork children's worth of history without
//! overflowing the ring -- and with `(seq & (RING_CAP - 1))` as the
//! index, overflow simply overwrites the oldest entry, so the TAIL of
//! the ring is always the most recent allocator history. Pick RING_CAP
//! as a power of two so the index is a bitmask (no division in the
//! hot path).
//!
//! Caller capture. Each entry carries one `caller` field read from
//! `[rbp + 8]` via inline asm -- the return address of the function
//! that called `alloc`/`dealloc`. Requires `-C force-frame-pointers=
//! yes`; the Makefile adds that flag whenever `alloc-trace` is in
//! `FEATURES`. If frame pointers are omitted for some reason, the asm
//! reads garbage and the `caller` field becomes noise -- the ring's
//! `{seq, op, ptr, size}` columns remain valid regardless.
//!
//! Post-mortem analysis. On a crashing boot, the Syscore core dump
//! holds the mmap'd ring; `klog_ring_once` emits the ring's base
//! address + capacity on every `SpawnLauncher::spawn` call (see
//! `contrib/sh/src/spawner.rs`), so the analyzer knows where in the
//! core to look. From the crashing register state the stale-read
//! target address X is known; walk the ring entries at
//! `base[0..SEQ_79_20]` for the last `OP_DEALLOC` at `ptr == X` and
//! the `OP_ALLOC` immediately preceding it -- those two callers
//! name who freed the block and who first allocated it.

#![allow(static_mut_refs)]

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use std::alloc::System;

/// Ring capacity in entries. Power of two so the index is a bitmask.
pub const RING_CAP_79_20: usize = 65536;

/// Ring entry size in bytes. Each entry is exactly 32 bytes.
pub const RING_ENTRY_SIZE_79_20: usize = 32;

/// Ring region size in bytes.
pub const RING_BYTES_79_20: usize = RING_CAP_79_20 * RING_ENTRY_SIZE_79_20;

/// Operation codes stored in `Entry::op`.
pub const OP_ALLOC_79_20: u32 = 1;
pub const OP_DEALLOC_79_20: u32 = 2;
pub const OP_REALLOC_OLD_79_20: u32 = 3;
pub const OP_REALLOC_NEW_79_20: u32 = 4;

/// One alloc/dealloc event. 32 bytes, `#[repr(C)]` so the post-mortem
/// tool can walk the core's ring region with a fixed stride without
/// consulting debug info.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct Entry {
    pub seq: u32,
    pub op: u32,
    pub size: u64,
    pub ptr: u64,
    pub caller: u64,
}

/// Base pointer to the ring, set once on first `ensure_ring` call via
/// `mmap`. Null until the first alloc. Stored as `AtomicPtr` so a late
/// thread (brush/tokio may create workers after fork) sees a valid
/// base without a lock.
pub static RING_BASE_79_20: AtomicPtr<Entry> = AtomicPtr::new(ptr::null_mut());

/// Running sequence counter. Every alloc/dealloc bumps it; the ring
/// index is `seq & (RING_CAP_79_20 - 1)`. `u32` is fine: 2^32 ops is
/// more than any fork child will ever reach.
pub static SEQ_79_20: AtomicU32 = AtomicU32::new(0);

/// Init-race serializer. Zero means "ring not mmap'd"; 1 means
/// "init in progress or done"; the CAS winner mmap's, losers spin
/// until `RING_BASE_79_20` goes non-null.
static INIT_STATE_79_20: AtomicU32 = AtomicU32::new(0);

/// Lazily mmap the ring region. Returns the ring's base pointer, or
/// null if `mmap` failed (in which case `record` silently drops).
///
/// Called from the `GlobalAlloc` hot path, so we only read the
/// `AtomicPtr` on the fast path; the mmap happens exactly once per
/// process (fork children re-mmap their own ring).
#[inline(never)]
unsafe fn ensure_ring() -> *mut Entry {
    let p = RING_BASE_79_20.load(Ordering::Acquire);
    if !p.is_null() {
        return p;
    }
    if INIT_STATE_79_20
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // We won the init race: mmap the region.
        let raw = libc::mmap(
            ptr::null_mut(),
            RING_BYTES_79_20,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_ANON | libc::MAP_PRIVATE,
            -1,
            0,
        );
        let base: *mut Entry = if raw == libc::MAP_FAILED {
            ptr::null_mut()
        } else {
            // Pre-fault every page: one byte write per 4 KiB page
            // commits the page so Syscore dumps it even if the ring
            // overwrites only a prefix. 2 MiB / 4 KiB = 512 pages.
            let pages = RING_BYTES_79_20 / 4096;
            let bytes = raw as *mut u8;
            for i in 0..pages {
                core::ptr::write_volatile(bytes.add(i * 4096), 0);
            }
            raw as *mut Entry
        };
        RING_BASE_79_20.store(base, Ordering::Release);
        return base;
    }
    // Lost the race: spin until the winner finishes.
    loop {
        let p = RING_BASE_79_20.load(Ordering::Acquire);
        if !p.is_null() {
            return p;
        }
        core::hint::spin_loop();
    }
}

/// Read the return address of our caller via `[rbp + 8]`. Requires
/// frame pointers (`-C force-frame-pointers=yes`; the Makefile sets
/// this when `alloc-trace` is in `FEATURES`). This helper is marked
/// `#[inline(always)]` so `rbp` is the CALLER's frame pointer, not a
/// new one for `caller_ra` itself; the caller is a `GlobalAlloc`
/// method, so `[rbp + 8]` is the return address of whoever invoked
/// the allocator (typically `__rust_alloc` / `__rust_dealloc` or an
/// inlined Rust alloc dispatch site).
///
/// Returns 0 if `rbp` is obviously invalid (null or in the first
/// page). Callers never fault on a 0 caller -- the post-mortem just
/// has one fewer piece of evidence.
#[inline(always)]
unsafe fn caller_ra() -> u64 {
    let rbp: *const u64;
    core::arch::asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack, preserves_flags));
    if (rbp as usize) < 0x1000 {
        return 0;
    }
    core::ptr::read_volatile(rbp.add(1))
}

/// Append one entry to the ring. All stores are relaxed; the seq
/// bump orders them (a reader that observed `seq = N` is guaranteed
/// the preceding N entries are visible on x86's TSO).
#[inline(never)]
unsafe fn record(op: u32, ptr: *mut u8, size: usize, caller: u64) {
    let base = ensure_ring();
    if base.is_null() {
        return;
    }
    let seq = SEQ_79_20.fetch_add(1, Ordering::Relaxed);
    let idx = (seq as usize) & (RING_CAP_79_20 - 1);
    let slot = base.add(idx);
    (*slot).seq = seq;
    (*slot).op = op;
    (*slot).size = size as u64;
    (*slot).ptr = ptr as u64;
    (*slot).caller = caller;
}

/// Public read-only snapshot of the ring's current head state, for
/// the one-shot klog in `contrib/sh/src/spawner.rs` (`klog_ring_once`).
pub fn ring_state() -> (u64, u32, u64) {
    let base = RING_BASE_79_20.load(Ordering::Relaxed) as u64;
    let seq = SEQ_79_20.load(Ordering::Relaxed);
    (base, seq, RING_BYTES_79_20 as u64)
}

pub struct AllocTrace;

unsafe impl GlobalAlloc for AllocTrace {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let caller = caller_ra();
        let p = System.alloc(layout);
        record(OP_ALLOC_79_20, p, layout.size(), caller);
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let caller = caller_ra();
        let p = System.alloc_zeroed(layout);
        record(OP_ALLOC_79_20, p, layout.size(), caller);
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let caller = caller_ra();
        record(OP_DEALLOC_79_20, ptr, layout.size(), caller);
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let caller = caller_ra();
        record(OP_REALLOC_OLD_79_20, ptr, layout.size(), caller);
        let new_ptr = System.realloc(ptr, layout, new_size);
        record(OP_REALLOC_NEW_79_20, new_ptr, new_size, caller);
        new_ptr
    }
}

#[global_allocator]
static ALLOC_TRACE: AllocTrace = AllocTrace;
