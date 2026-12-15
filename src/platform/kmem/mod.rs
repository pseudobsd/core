// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Kernel access: read/write and the kernel data base address (ITEM-118,
//! "Own kernel helpers and klog"), replacing the SDK's GPL `crt/kernel.c`.
//!
//! Provenance: `docs/clean-room/import-resolution.md` Question 3 (kernel
//! read/write and `kdata_base` reaching a payload) -- **Checked** in full,
//! save the one piece this item's own GPL cut-out keeps out: the
//! byte-level redirect protocol over the pipe/overlapped-socket
//! primitive, settled by 118.7, two-role, never from `docs/pipe-space.md`.
//! Every file in this module carries the same SPDX line as `procspawn/`.
//!
//! This row (118.1) does not implement the real kernel-rw primitive --
//! 118.7 does, from its own clean-room observation of the console. What
//! this row builds is the interface the rest of `kmem` is generic over:
//! `KernelRw` is passed in by the caller (a trait, not a concrete
//! mechanism), so `host-tests/` can exercise every later row's own
//! kernel-side accessors (118.2-118.6) against `fake::FakeKernelMem`
//! before any real primitive exists. Nothing here is called from live
//! psshd code yet (118.10 wires the switch), so this row changes no
//! behavior and no built ELF's sha256.
//!
//! File layout:
//!
//! - `fake.rs`   -- `KernelRw` over an in-memory block, host tests only
//!   (118.1).
//! - `ucred.rs`  -- get/set caps, authid, uid (118.2).
//! - `proc.rs`   -- `getchar`/`setchar`/`getint`, `get_proc_file` (118.3).
//! - `dynlib.rs` -- `handle`/`resolve`/`mapbase_addr`/`entry_addr`/`dlsym`
//!   (118.4).
//! - `mem.rs`    -- `mprotect`, `overlap_sockets` (118.5).
//!
//! `src/platform/klog_own.rs` (118.6) is a sibling of this module, not a
//! part of it (klog is not a kernel-rw operation).

pub mod dynlib;
pub mod mem;
pub mod proc;
pub mod ucred;

#[cfg(test)]
pub mod fake;

/// A failed kernel read or write. The fake implementation
/// (`fake::FakeKernelMem`) returns this for an address outside its own
/// block; the real primitive (118.7) defines its own failure causes when
/// it lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelRwError;

/// Kernel read/write, injected by the caller rather than implemented in
/// this module (see the module doc comment). The SDK's own names for the
/// same two operations are `kernel_copyout` (kernel -> user) and
/// `kernel_copyin` (user -> kernel) -- **Checked**,
/// `docs/clean-room/import-resolution.md` Question 3, citing
/// `target/include/ps5/kernel.h`'s declarations (not read by this item;
/// cited there from a different item's prior finding). Named `read`/
/// `write` here instead, since this trait is not a re-declaration of
/// those SDK functions, only an interface playing the same role.
pub trait KernelRw {
    /// Copy `buf.len()` bytes starting at kernel address `kaddr` into
    /// `buf`. All of `buf` or none of it: a short read is never silently
    /// partial, it is `KernelRwError`.
    fn read(&self, kaddr: u64, buf: &mut [u8]) -> Result<(), KernelRwError>;

    /// Copy `buf` into kernel address `kaddr`. Same all-or-error contract
    /// as `read`.
    fn write(&self, kaddr: u64, buf: &[u8]) -> Result<(), KernelRwError>;
}

/// The kernel's data-section base address. **Checked**,
/// `docs/clean-room/import-resolution.md` Question 3, field `+0x20`: this
/// process's own `payload_args` already carries it, propagated "one
/// generation at a time" from whatever started psshd -- this function
/// only names where today's SDK crt leaves that value (the extern
/// `KERNEL_ADDRESS_DATA_BASE`, populated before `main` runs); it does not
/// change how the value arrives. 118.10 is what starts calling this;
/// until then it is unreferenced by the rest of the crate.
#[cfg(target_vendor = "sie")]
pub fn kdata_base() -> u64 {
    // SAFETY: `KERNEL_ADDRESS_DATA_BASE` is a read-only extern the SDK
    // crt populates before `main` runs; reading it after that point is
    // always valid.
    unsafe { ps5_sys::KERNEL_ADDRESS_DATA_BASE as u64 }
}
