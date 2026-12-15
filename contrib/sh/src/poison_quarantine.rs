// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Poison-quarantine global allocator -- ITEM-079 #79.19.
//!
//! Probe-only: gated on cargo feature `poison-quarantine`. On every
//! `dealloc`, fill the block with 0xDD and park it on a static FIFO
//! ring instead of calling the System dealloc; only the oldest entry
//! is actually handed back when the ring is full. `alloc` goes
//! straight to System, which can never return a quarantined block
//! because System has not seen the dealloc yet. OFF by default.
//!
//! Why: the forked `sh` child crashes calling through a stale fat
//! pointer whose target block has already been freed and reissued
//! (docs/records/crash-mitigation-79.md "79.17"/"79.18": a
//! `psshd::platform::process::Child { pid, stdin=None(-1) }` 8-byte
//! word lands where the reader expects a vtable word). With the
//! quarantine on, the freed block stays filled with 0xDD; the stale
//! reader loads `0xDDDDDDDDDDDDDDDD` as its vtable or fn-pointer
//! slot. That value is non-canonical on x86_64 (bits 48-63 do not
//! sign-extend bit 47), so the fault lands at the reader's OWN
//! instruction with fault address `0xDDDD...` instead of at
//! `panic_with_hook`'s `callq *0x28(%r14)` re-entry point. Syscore's
//! core dump's `rip` then names the reader.
//!
//! Capacity: 2048 blocks, static arrays, one spin lock, no allocation
//! inside the allocator (strict). A typical small allocation is ~64
//! bytes, so the quarantine holds ~128 KiB of freed memory live per
//! process -- well under the fork server's fmem budget and two orders
//! of magnitude of headroom over the ~3-4 hot addresses 79.18's klog
//! showed across iter 2-48.

#![allow(static_mut_refs)]

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::alloc::System;

const Q_CAP: usize = 2048;

// Spin lock: 0 = unlocked, 1 = locked. The fork server and its
// children are single-threaded at fork time (see
// `docs/records/foundation-review-79.md` "Foundation review (#79.1)"), so the spin is
// almost never contended in practice; it is correctness insurance for
// any thread that brush/tokio may later start.
static Q_LOCK: AtomicU32 = AtomicU32::new(0);

// Ring buffer state. Touched only while Q_LOCK is held.
static mut Q_HEAD: usize = 0; // index of the oldest entry
static mut Q_LEN: usize = 0; // number of filled entries (<= Q_CAP)
static mut Q_PTRS: [*mut u8; Q_CAP] = [ptr::null_mut(); Q_CAP];
static mut Q_SIZES: [usize; Q_CAP] = [0; Q_CAP];
static mut Q_ALIGNS: [usize; Q_CAP] = [1; Q_CAP];

pub struct PoisonQuarantine;

#[inline]
fn lock_acquire() {
    while Q_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline]
fn lock_release() {
    Q_LOCK.store(0, Ordering::Release);
}

unsafe impl GlobalAlloc for PoisonQuarantine {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    // `realloc` left on the default implementation on purpose: the
    // default is `alloc(new_layout) + copy + dealloc(old)`, which
    // routes the old block through our quarantine instead of the
    // System reallocator (which could otherwise grow in place and
    // keep the dangling reader's target address live).

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            // ZST / zero-size layouts: `alloc` returns a dangling
            // pointer that System never actually mapped; do not
            // write to it and do not enqueue it.
            return;
        }

        // Fill the block with 0xDD before anyone else can observe
        // it. Writing happens before the lock to minimise critical
        // section length; the block has already been freed by the
        // caller, so no other dealloc can race us on it.
        ptr::write_bytes(ptr, 0xDD, layout.size());

        lock_acquire();

        let evict_ptr;
        let evict_size;
        let evict_align;

        let head = Q_HEAD;
        let len = Q_LEN;

        if len == Q_CAP {
            // Ring full: evict the oldest entry and replace with the
            // incoming one. FIFO semantics -- never return a block
            // that was dealloc'd within the last Q_CAP deallocs.
            evict_ptr = Q_PTRS[head];
            evict_size = Q_SIZES[head];
            evict_align = Q_ALIGNS[head];
            Q_PTRS[head] = ptr;
            Q_SIZES[head] = layout.size();
            Q_ALIGNS[head] = layout.align();
            Q_HEAD = (head + 1) % Q_CAP;
        } else {
            let idx = (head + len) % Q_CAP;
            Q_PTRS[idx] = ptr;
            Q_SIZES[idx] = layout.size();
            Q_ALIGNS[idx] = layout.align();
            Q_LEN = len + 1;
            evict_ptr = ptr::null_mut();
            evict_size = 0;
            evict_align = 1;
        }

        lock_release();

        if !evict_ptr.is_null() {
            // SAFETY: `evict_{size,align}` are the layout we saved
            // when the block was quarantined; the block has not
            // been touched since (the poison fill and the ring are
            // the only accesses).
            let l = Layout::from_size_align_unchecked(evict_size, evict_align);
            System.dealloc(evict_ptr, l);
        }
    }
}

#[global_allocator]
static POISON_ALLOCATOR: PoisonQuarantine = PoisonQuarantine;
