// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Byte layout of the child's SysV-AMD64 initial-stack image
//! (`docs/spawn-mechanism.md` section 7.5).
//!
//! On a fresh `execve`, FreeBSD's kernel builds an initial stack with
//! argc, the argv pointer array, a NULL terminator, the envp pointer
//! array, a NULL terminator, and the auxiliary vector, followed by the
//! argv/env string data. When the loader takes over a post-`execve`
//! child and swings its `rip` at the caller's payload, the kernel-built
//! stack still holds `SceSpZeroConf`'s own argv -- not the caller's --
//! so a payload that reads `argc`/`argv` sees the hijack vehicle's
//! command line.
//!
//! This module builds a REPLACEMENT initial-stack image in a parent-side
//! buffer that the loader then copies into the TOP page of the child's
//! stack mapping ([`StackRegion`]) and points `rsp` at. `rsp` starts 8
//! bytes above that page's base, so every push goes into the region below
//! it: the page alone is no stack (ITEM-245).
//!
//! Spec section 7.5 pins the function-call entry convention: the loader writes the child's current `rip` into the slot
//! at `rsp - 8` so `rsp mod 16 == 8` at entry; the crt1's `_start` reads
//! `argc` from `[rsp + 8]` and `argv` from `[rsp + 16..]`. Envp is left
//! as a single NULL terminator (env already reaches the payload through
//! the rtld-exported `environ` write in `loader::prep_child_identity`),
//! and the auxv is a single `AT_NULL` entry.
//!
//! The layout math is pure, so this module is exercised from the
//! `host-tests/` crate; nothing here calls ptrace or the SDK.

use core::mem::size_of;

use super::constants::{MAIN_STACK_GUARD, MAIN_STACK_SIZE, PAGE_SIZE};

/// Maximum argv the loader will marshal onto the initial stack. The
/// page the layout lives in is one `PAGE_SIZE`, so this cap keeps the
/// pointer table + strings well inside it.
pub const MAX_ARGV: usize = 128;

/// Where the parts of a spawned ELF's main stack sit in its one mapping
/// (ITEM-245), from the mapping's base upwards: a `PROT_NONE` guard of
/// `MAIN_STACK_GUARD` bytes, `MAIN_STACK_SIZE` bytes of stack, and the
/// initial-stack image page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StackRegion {
    /// Child-side base of the mapping, which is also the guard's address.
    pub base: u64,
}

impl StackRegion {
    /// Bytes to map for the whole region.
    pub const MAP_LEN: usize = MAIN_STACK_GUARD + MAIN_STACK_SIZE + PAGE_SIZE;

    /// Child-side address of the page [`build_initial_stack_image`] fills;
    /// the stack grows down from it to `base + MAIN_STACK_GUARD`.
    pub fn image_addr(self) -> u64 {
        self.base + (MAIN_STACK_GUARD + MAIN_STACK_SIZE) as u64
    }
}

/// An `AT_NULL` auxv entry is two 8-byte fields set to zero.
const AUXV_AT_NULL_SIZE: usize = 16;

/// The layout error cases this module can report back to the loader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitStackError {
    /// `argv.len()` is greater than [`MAX_ARGV`].
    TooManyArgs,
    /// One argv element contains a NUL byte; a C string cannot hold one.
    EmbeddedNul,
    /// The total image does not fit in the destination page.
    Overflow,
}

/// The built initial-stack image: the bytes to copy into the child-side
/// page, and the child-side address that the loader should set `rsp` to
/// before `PT_DETACH`.
///
/// `bytes.len()` is always `page_size`; the trailing bytes beyond the
/// composed layout are zero. The image starts at the destination page's
/// base address; `rsp_addr` is an absolute child-side address, not an
/// offset.
#[derive(Debug, Clone)]
pub struct InitStackImage {
    pub bytes: Vec<u8>,
    pub rsp_addr: u64,
}

/// Build the SysV-AMD64 initial-stack image.
///
/// `base_addr` is the child-side address where the image will be
/// written (the base of the scratch page the loader allocated).
/// `cur_rip` is the child's current `rip` -- the loader reads it via
/// `PT_GETREGS` just before setting the new register state -- and gets
/// placed in the function-call return slot the spec requires at `[rsp]`.
/// `argv` is the caller's argv.
/// `page_size` is the destination page's size in bytes.
///
/// On success, the returned image's layout is, from the page base
/// upwards:
///
/// | offset             | field                                   |
/// |--------------------|-----------------------------------------|
/// | 0                  | unused padding (8 bytes)                |
/// | 8                  | `cur_rip` (ret slot at `[rsp]`)         |
/// | 16                 | `argc` (`argv.len()` as u64)            |
/// | 24                 | `argv[0]` child-side pointer            |
/// | 24 + 8i            | `argv[i]` child-side pointer            |
/// | 24 + 8\*argc       | NULL (argv terminator)                  |
/// | 24 + 8\*(argc+1)   | NULL (envp placeholder)                 |
/// | 24 + 8\*(argc+2)   | auxv `AT_NULL` (16 zero bytes)          |
/// | 24 + 8\*(argc+2)+16| argv string bytes, packed with NULs     |
///
/// `rsp_addr` is `base_addr + 8`; `(base_addr + 8) mod 16 == 8` when
/// `base_addr` is 16-aligned, satisfying the spec's section 7.5
/// requirement.
pub fn build_initial_stack_image(
    base_addr: u64,
    cur_rip: u64,
    argv: &[&str],
    page_size: usize,
) -> Result<InitStackImage, InitStackError> {
    if argv.len() > MAX_ARGV {
        return Err(InitStackError::TooManyArgs);
    }
    for a in argv {
        if a.as_bytes().contains(&0) {
            return Err(InitStackError::EmbeddedNul);
        }
    }

    // Offsets (from the page base).
    let ret_slot_off: usize = 8;
    let argc_off: usize = 16;
    let argv_ptr_off: usize = 24;
    let argv_null_off: usize = argv_ptr_off + argv.len() * size_of::<u64>();
    let envp_null_off: usize = argv_null_off + size_of::<u64>();
    let auxv_off: usize = envp_null_off + size_of::<u64>();
    let strings_off: usize = auxv_off + AUXV_AT_NULL_SIZE;

    // Measure the string area before allocating so we can report
    // Overflow cleanly rather than panicking on a slice bound.
    let mut strings_len: usize = 0;
    for a in argv {
        // One byte per argv character, plus a terminating NUL.
        strings_len = strings_len
            .checked_add(a.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(InitStackError::Overflow)?;
    }
    let total_len = strings_off
        .checked_add(strings_len)
        .ok_or(InitStackError::Overflow)?;
    if total_len > page_size {
        return Err(InitStackError::Overflow);
    }

    let mut bytes = vec![0u8; page_size];

    // Ret slot (spec section 7.5: cur_rip written at [rsp]).
    bytes[ret_slot_off..ret_slot_off + 8].copy_from_slice(&cur_rip.to_le_bytes());

    // argc.
    let argc = argv.len() as u64;
    bytes[argc_off..argc_off + 8].copy_from_slice(&argc.to_le_bytes());

    // argv strings, then back-fill argv pointers.
    let mut cur = strings_off;
    for (i, a) in argv.iter().enumerate() {
        let str_ptr: u64 = base_addr
            .checked_add(cur as u64)
            .ok_or(InitStackError::Overflow)?;
        let bytes_of_arg = a.as_bytes();
        bytes[cur..cur + bytes_of_arg.len()].copy_from_slice(bytes_of_arg);
        cur += bytes_of_arg.len();
        bytes[cur] = 0;
        cur += 1;

        let ptr_off = argv_ptr_off + i * size_of::<u64>();
        bytes[ptr_off..ptr_off + 8].copy_from_slice(&str_ptr.to_le_bytes());
    }

    // The argv NULL terminator, the envp NULL, and the auxv AT_NULL
    // are already zero from the vec! initialisation.

    Ok(InitStackImage {
        bytes,
        rsp_addr: base_addr + ret_slot_off as u64,
    })
}

// --- Host tests ---------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 0x4000;

    /// ITEM-245: a whole `MAIN_STACK_SIZE` fits between the guard and the
    /// first push, and the image page ends the mapping.
    #[test]
    fn stack_region_leaves_the_full_stack_below_rsp() {
        let r = StackRegion { base: BASE };
        let img = build_initial_stack_image(r.image_addr(), CUR_RIP, &["sh"], PAGE_SIZE).unwrap();
        let guard_end = r.base + MAIN_STACK_GUARD as u64;
        assert!(img.rsp_addr - guard_end >= MAIN_STACK_SIZE as u64);
        assert_eq!(r.image_addr() + PAGE_SIZE as u64, r.base + StackRegion::MAP_LEN as u64);
        assert_eq!(r.image_addr() % PAGE_SIZE as u64, 0);
        assert_eq!(img.rsp_addr % 16, 8);
    }
    const BASE: u64 = 0x200040000;
    const CUR_RIP: u64 = 0x4000ab;

    fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        u64::from_le_bytes(b)
    }

    #[test]
    fn image_has_cur_rip_at_ret_slot_and_rsp_mod_16_is_8() {
        let argv = ["hello", "exit:0"];
        let img = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap();
        assert_eq!(img.bytes.len(), PAGE);
        // Ret slot sits at rsp_addr == BASE + 8.
        assert_eq!(img.rsp_addr, BASE + 8);
        // SysV AMD64 call convention: rsp mod 16 == 8 at entry.
        assert_eq!(img.rsp_addr % 16, 8);
        // The ret slot holds cur_rip.
        assert_eq!(read_u64_le(&img.bytes, 8), CUR_RIP);
    }

    #[test]
    fn argc_and_argv_pointers_match_argv_input() {
        let argv = ["hello", "exit:0", "--verbose"];
        let img = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap();
        // argc at offset 16.
        assert_eq!(read_u64_le(&img.bytes, 16), argv.len() as u64);
        // argv[i] at offset 24 + 8*i; argv[argc] is NULL.
        for (i, a) in argv.iter().enumerate() {
            let p = read_u64_le(&img.bytes, 24 + i * 8);
            // Each pointer must be within the destination page.
            assert!(p >= BASE && p < BASE + PAGE as u64, "argv[{i}] escapes page");
            let str_off = (p - BASE) as usize;
            // The pointed-to string is the argv element, NUL-terminated.
            let end = str_off + a.len();
            assert_eq!(&img.bytes[str_off..end], a.as_bytes());
            assert_eq!(img.bytes[end], 0);
        }
        // argv NULL terminator at offset 24 + 8*argc.
        assert_eq!(read_u64_le(&img.bytes, 24 + argv.len() * 8), 0);
    }

    #[test]
    fn envp_null_and_auxv_at_null_follow_argv_terminator() {
        let argv = ["hello"];
        let img = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap();
        let argv_null_off = 24 + argv.len() * 8;
        let envp_null_off = argv_null_off + 8;
        let auxv_off = envp_null_off + 8;
        // envp placeholder NULL.
        assert_eq!(read_u64_le(&img.bytes, envp_null_off), 0);
        // auxv AT_NULL: two 8-byte zero words.
        assert_eq!(read_u64_le(&img.bytes, auxv_off), 0);
        assert_eq!(read_u64_le(&img.bytes, auxv_off + 8), 0);
    }

    #[test]
    fn empty_argv_still_produces_valid_image() {
        let argv: [&str; 0] = [];
        let img = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap();
        // argc = 0; argv[0] is the NULL terminator.
        assert_eq!(read_u64_le(&img.bytes, 16), 0);
        assert_eq!(read_u64_le(&img.bytes, 24), 0);
    }

    #[test]
    fn too_many_args_is_rejected() {
        let s = "x";
        let big: Vec<&str> = std::iter::repeat_n(s, MAX_ARGV + 1).collect();
        let err = build_initial_stack_image(BASE, CUR_RIP, &big, PAGE).unwrap_err();
        assert_eq!(err, InitStackError::TooManyArgs);
    }

    #[test]
    fn embedded_nul_is_rejected() {
        let bad = "hel\0lo";
        let argv = [bad];
        let err = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap_err();
        assert_eq!(err, InitStackError::EmbeddedNul);
    }

    #[test]
    fn overflow_when_strings_exceed_page_is_rejected() {
        // One long argv element bigger than half a page -- plus the
        // pointer table and headers, it exceeds `PAGE`.
        let huge = "a".repeat(PAGE);
        let argv = [huge.as_str()];
        let err = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap_err();
        assert_eq!(err, InitStackError::Overflow);
    }

    #[test]
    fn strings_are_packed_contiguously_with_nul_terminators() {
        let argv = ["a", "bb", "ccc"];
        let img = build_initial_stack_image(BASE, CUR_RIP, &argv, PAGE).unwrap();
        // The first argv[0] pointer tells us where the string area starts.
        let p0 = read_u64_le(&img.bytes, 24);
        let strings_start = (p0 - BASE) as usize;
        // "a\0bb\0ccc\0" packed contiguously.
        assert_eq!(&img.bytes[strings_start..strings_start + 9], b"a\0bb\0ccc\0");
    }
}
