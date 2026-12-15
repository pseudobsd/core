// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Byte-level layout of the child's `payload_args` page
//! (`docs/spawn-mechanism.md` section 8).
//!
//! The parent builds this page in its own buffer, then copies it into the
//! child's address space in one `PT_IO`. The crt dereferences every slot;
//! an uninitialised slot surfaces as a child SIGILL inside the SDK's own
//! startup. This module centralises the offsets and the "write every
//! slot" rule, and is exercised by host tests so the field layout is
//! not something the live-console code has to re-prove.

use super::constants::{
    ARGS_PAYLOAD_OUT, ARGS_PIPE_BLOCK, ARGS_SOCK_BLOCK, ARGS_STRUCT_BASE,
};

/// Byte offsets of the six `payload_args` fields relative to the page base
/// (spec section 8). Each field is 8 bytes.
pub mod field {
    pub const SYSCALL_THUNK: usize = 0x00;
    pub const RWPIPE_PTR: usize = 0x08;
    pub const RWPAIR_PTR: usize = 0x10;
    pub const KPIPE_ADDR: usize = 0x18;
    pub const KDATA_BASE: usize = 0x20;
    pub const PAYLOAD_OUT_PTR: usize = 0x28;
}

/// Size of the six-field `payload_args` struct the crt reads.
pub const PAYLOAD_ARGS_SIZE: usize = 0x30;

/// Describes the six 8-byte fields the parent writes into an args page.
/// All values are **child-side addresses** (except
/// `kdata_base`, which is the kernel-side value propagated through from
/// the parent's own payload_args).
#[derive(Debug, Clone, Copy)]
pub struct ArgsLayout {
    /// Child-side address of libkernel `getpid` (the `syscall_thunk`
    /// pointer). Spec section 8 field +0x00.
    pub syscall_thunk: u64,
    /// Child-side address of the two-int rw-pipe block (page+0x100).
    pub rwpipe_ptr: u64,
    /// Child-side address of the two-int rw-pair socket block (page+0x200).
    pub rwpair_ptr: u64,
    /// Kernel-side address of the pipe's file structure.
    pub kpipe_addr: u64,
    /// Kernel-side base of the kernel data section, passed through from
    /// the loader's own payload_args.
    pub kdata_base: u64,
    /// Child-side address of the four-byte payload-out slot (page+0x300).
    pub payload_out_ptr: u64,
}

/// Write the six 8-byte fields of `payload_args` into `page[0..0x30]`.
/// Returns the base byte offset the args struct starts at (always
/// `ARGS_STRUCT_BASE`), for the caller's convenience.
///
/// `page` must be at least `PAYLOAD_ARGS_SIZE` bytes long; shorter pages
/// are treated as a programmer error and this function panics. The host
/// tests exercise the panic boundary via a `len()` check before the call.
pub fn write_payload_args(page: &mut [u8], layout: &ArgsLayout) -> usize {
    assert!(
        page.len() >= ARGS_STRUCT_BASE + PAYLOAD_ARGS_SIZE,
        "args page too small"
    );
    let base = ARGS_STRUCT_BASE;
    let write = |p: &mut [u8], off: usize, v: u64| {
        p[base + off..base + off + 8].copy_from_slice(&v.to_le_bytes());
    };
    write(page, field::SYSCALL_THUNK, layout.syscall_thunk);
    write(page, field::RWPIPE_PTR, layout.rwpipe_ptr);
    write(page, field::RWPAIR_PTR, layout.rwpair_ptr);
    write(page, field::KPIPE_ADDR, layout.kpipe_addr);
    write(page, field::KDATA_BASE, layout.kdata_base);
    write(page, field::PAYLOAD_OUT_PTR, layout.payload_out_ptr);
    base
}

/// Write the two child-side pipe fds into `page[0x100..0x108]` as a pair
/// of little-endian `int`s (two 4-byte fields).
pub fn write_pipe_fds(page: &mut [u8], pipe0: i32, pipe1: i32) {
    let o = ARGS_PIPE_BLOCK;
    page[o..o + 4].copy_from_slice(&pipe0.to_le_bytes());
    page[o + 4..o + 8].copy_from_slice(&pipe1.to_le_bytes());
}

/// Write the two child-side socket fds into `page[0x200..0x208]`.
pub fn write_rwpair_fds(page: &mut [u8], master: i32, victim: i32) {
    let o = ARGS_SOCK_BLOCK;
    page[o..o + 4].copy_from_slice(&master.to_le_bytes());
    page[o + 4..o + 8].copy_from_slice(&victim.to_le_bytes());
}

/// Clear the four-byte payload-out slot to zero (spec section 8 field
/// +0x28: "the loader clears it to zero before detach").
pub fn clear_payload_out(page: &mut [u8]) {
    let o = ARGS_PAYLOAD_OUT;
    page[o..o + 4].copy_from_slice(&0u32.to_le_bytes());
}

/// Reconstruct an `ArgsLayout` from a page the caller already wrote. Only
/// used by tests; production code keeps the layout it built.
#[cfg(test)]
pub fn read_payload_args(page: &[u8]) -> ArgsLayout {
    use core::convert::TryInto;
    let read = |off: usize| {
        let o = ARGS_STRUCT_BASE + off;
        u64::from_le_bytes(page[o..o + 8].try_into().unwrap())
    };
    ArgsLayout {
        syscall_thunk: read(field::SYSCALL_THUNK),
        rwpipe_ptr: read(field::RWPIPE_PTR),
        rwpair_ptr: read(field::RWPAIR_PTR),
        kpipe_addr: read(field::KPIPE_ADDR),
        kdata_base: read(field::KDATA_BASE),
        payload_out_ptr: read(field::PAYLOAD_OUT_PTR),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::constants::PAGE_SIZE;

    #[test]
    fn write_and_read_payload_args_roundtrip() {
        let mut page = vec![0u8; PAGE_SIZE];
        let base: u64 = 0x1000_0000;
        let layout = ArgsLayout {
            syscall_thunk: 0x7000_0123,
            rwpipe_ptr: base + ARGS_PIPE_BLOCK as u64,
            rwpair_ptr: base + ARGS_SOCK_BLOCK as u64,
            kpipe_addr: 0xffff_ffff_dead_beef,
            kdata_base: 0xffff_ffff_0000_0000,
            payload_out_ptr: base + ARGS_PAYLOAD_OUT as u64,
        };
        assert_eq!(write_payload_args(&mut page, &layout), 0);
        let back = read_payload_args(&page);
        assert_eq!(back.syscall_thunk, layout.syscall_thunk);
        assert_eq!(back.rwpipe_ptr, layout.rwpipe_ptr);
        assert_eq!(back.rwpair_ptr, layout.rwpair_ptr);
        assert_eq!(back.kpipe_addr, layout.kpipe_addr);
        assert_eq!(back.kdata_base, layout.kdata_base);
        assert_eq!(back.payload_out_ptr, layout.payload_out_ptr);
    }

    #[test]
    fn pipe_and_rwpair_land_at_their_offsets() {
        let mut page = vec![0u8; PAGE_SIZE];
        write_pipe_fds(&mut page, 7, 8);
        write_rwpair_fds(&mut page, 11, 12);
        clear_payload_out(&mut page);
        // Field bytes line up with the spec's offsets.
        assert_eq!(&page[0x100..0x108], &[7, 0, 0, 0, 8, 0, 0, 0]);
        assert_eq!(&page[0x200..0x208], &[11, 0, 0, 0, 12, 0, 0, 0]);
        assert_eq!(&page[0x300..0x304], &[0, 0, 0, 0]);
    }

    #[test]
    fn payload_args_struct_is_six_eight_byte_fields() {
        // Not a magic number: six fields * 8 bytes.
        assert_eq!(PAYLOAD_ARGS_SIZE, 6 * 8);
        // And each field offset is on an 8-byte boundary.
        for off in [
            field::SYSCALL_THUNK,
            field::RWPIPE_PTR,
            field::RWPAIR_PTR,
            field::KPIPE_ADDR,
            field::KDATA_BASE,
            field::PAYLOAD_OUT_PTR,
        ] {
            assert_eq!(off % 8, 0);
        }
    }

    #[test]
    #[should_panic(expected = "args page too small")]
    fn panics_on_undersize_page() {
        let mut too_small = [0u8; PAYLOAD_ARGS_SIZE - 1];
        write_payload_args(
            &mut too_small,
            &ArgsLayout {
                syscall_thunk: 0,
                rwpipe_ptr: 0,
                rwpair_ptr: 0,
                kpipe_addr: 0,
                kdata_base: 0,
                payload_out_ptr: 0,
            },
        );
    }
}
