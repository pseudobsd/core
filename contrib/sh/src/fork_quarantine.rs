// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Fork-child heap-reuse mitigation (`#[global_allocator]`) for sh.
//!
//! **This is a MITIGATION, not a root-cause fix.** ITEM-079 #79.17-
//! #79.20 established that the forked `sh` child crashes on a stale
//! dyn-pointer or waker whose target is a `Box::pin(future)` heap
//! block that was freed and IMMEDIATELY reissued to hold `Child {
//! pid, stdin=None }`'s `{u32 pid, u32 0xffffffff}` 8-byte word (the
//! `0xffffffff` is `Option<File>::None`'s niche; `File` wraps
//! `OwnedFd` which uses -1 as its niche). `r14` then carries those
//! 8 bytes, `panic_with_hook` treats r14 as a vtable pointer, and
//! the `callq *0x28(%r14)` hook dispatch reads through
//! `{pid, 0xffffffff} + 0x28` which hits an unmapped page and faults
//! at rip=0 (NULL instruction fetch). Evidence:
//! - 79.17 (`contrib/sh/src/spawner.rs`'s host-test
//!   `forked_child_layout.rs`): `Child` carries `{pid,
//!   0xffffffff}` at an aligned 8-byte offset.
//! - 79.18 live klog: `future_pid_addr` values across 51 R-fresh
//!   iterations show Box::pin heap reuse with three hot addresses
//!   (`0x1ece0 x48`, `0x1ed20 x22`, `0x1dbe0 x22` of 102 total).
//! - 79.19 live: a poison-quarantine allocator eliminated Box::pin
//!   heap reuse and the crash did NOT reproduce (direct mechanism
//!   confirmation).
//! - 79.20 live: even a pass-through tracing instrument (no poison,
//!   no quarantine) perturbed the allocator sequence enough to
//!   prevent the crash from reaching the stale reader.
//!
//! The root-cause fix lives in brush/tokio post-fork cleanup -- some
//! dyn-Fn vtable pointer or async readiness waker is kept alive past
//! its target's Drop and reads a reissued block as its own. That is
//! a separate item (filed as "#79 root cause" after this row's three
//! clean boots).
//!
//! What this file does. A small FIFO quarantine ring: every
//! `dealloc` enqueues the freed block; when the ring is full, the
//! oldest entry is evicted and only THEN handed back to
//! `std::alloc::System`. A quarantined block is never returned by
//! `alloc`, so the 256 most-recently-freed blocks are never reissued.
//! The Box::pin reuse window the crash depends on is broken by 256
//! allocs' worth of dilution; 79.19's N=1 boot showed this mechanism
//! holds the crash OFF under the stricter poison-fill variant, and
//! 79.21's acceptance repeats the 50-iter loop on THREE strict-
//! fresh boots to establish the lighter (no-fill) variant does too.
//!
//! No poison fill (unlike 79.19). Shipped code has to coexist with
//! Rust's `#[global_allocator]` invariants and with libc's own
//! bookkeeping. Writing 256 bytes of 0xDD to every freed block has
//! no correctness benefit once the block is parked -- nobody reads
//! it until the ring evicts, at which point the pattern is
//! overwritten by whoever gets the recycled allocation. The poison
//! was there for the probe (a non-canonical dereference in the
//! stale reader's own instruction); for production it is cost
//! without benefit.
//!
//! Capacity: 256 blocks. 79.18/79.19's hot blocks are at ~64-byte
//! sizes (`SpawnLauncher::spawn`'s `Box::pin(future)` footprint
//! lies in that class), so the quarantine holds ~16 KiB of freed
//! memory live per process -- well under any budget. For the
//! allocator density 79.20 measured (~609 allocs per `ls`
//! iteration), 256 covers roughly half an iteration's worth of
//! deallocs; one Box::pin reuse window (Box::pin alloc + drop +
//! reissue) is typically a few allocs apart, so 256 is two orders
//! of magnitude of headroom.
//!
//! Server vs. fork child. The forkd server inside `sh` runs the
//! same allocator. Branching on "am I a fork child?" per dealloc
//! would add a conditional to the hot path and complicate the
//! COW'd state the fork child inherits; a server-side 256-block
//! quarantine costs at most ~16 KiB extra held memory and is
//! simpler. (Orchestrator's brief 2026-11-24 20:00: "pass-through
//! in the server if simpler" -- this is simpler.)
//!
//! Static mutation + spin lock. The fork server and its children
//! are single-threaded at fork time (`docs/records/foundation-review-79.md`
//! "Foundation review (#79.1)"); the spin is almost never
//! contended. It is correctness insurance for any thread that
//! brush/tokio may later start.

#![allow(static_mut_refs)]

use core::alloc::{GlobalAlloc, Layout};
use core::ptr;
use core::sync::atomic::{AtomicU32, Ordering};
use std::alloc::System;

/// Ring capacity: the number of most-recently-freed blocks the
/// quarantine holds live. 256 is ~16 KiB of held memory at typical
/// 64-byte block sizes, and two orders of magnitude of headroom
/// over the ~3-address Box::pin reuse window 79.18/79.19 measured.
const Q_CAP: usize = 256;

/// Spin lock protecting the ring state. 0 = unlocked, 1 = locked.
static Q_LOCK: AtomicU32 = AtomicU32::new(0);

// Ring buffer state. Touched only while Q_LOCK is held.
static mut Q_HEAD: usize = 0;
static mut Q_LEN: usize = 0;
static mut Q_PTRS: [*mut u8; Q_CAP] = [ptr::null_mut(); Q_CAP];
static mut Q_SIZES: [usize; Q_CAP] = [0; Q_CAP];
static mut Q_ALIGNS: [usize; Q_CAP] = [1; Q_CAP];

pub struct ForkQuarantine;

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

unsafe impl GlobalAlloc for ForkQuarantine {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Pass-through to System: a quarantined block is never
        // returned to `alloc` (we only release through
        // `System.dealloc` on ring eviction).
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        System.alloc_zeroed(layout)
    }

    // `realloc` left on the default implementation on purpose: the
    // default is `alloc(new_layout) + copy + dealloc(old)`, which
    // routes the old block through our quarantine instead of letting
    // the System reallocator grow in place and keep the dangling
    // reader's target address live.

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || layout.size() == 0 {
            // ZST / zero-size layouts: `alloc` returned a dangling
            // pointer that System never actually mapped. Do not
            // enqueue it.
            return;
        }

        lock_acquire();

        let evict_ptr;
        let evict_size;
        let evict_align;

        let head = Q_HEAD;
        let len = Q_LEN;

        if len == Q_CAP {
            // Ring full: evict the oldest entry and replace with
            // the incoming one. FIFO -- never return a block that
            // was dealloc'd within the last Q_CAP deallocs.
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
            // been touched since (the ring is the only access).
            let l = Layout::from_size_align_unchecked(evict_size, evict_align);
            System.dealloc(evict_ptr, l);
        }
    }
}

#[global_allocator]
static FORK_QUARANTINE: ForkQuarantine = ForkQuarantine;
