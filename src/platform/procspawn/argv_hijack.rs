// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Delivery of the CALLER's argv to a loader-spawned SDK payload, by
//! patching the payload's OWN image (never library text).
//!
//! Follow-up #4 of #32 (see `docs/clean-room/spawn-acceptance.md`)
//! disassembled the SDK's `crt1.o` on 13.60: `__crt_start` resolves
//! `getargc`/`getargv` in `libkernel_sys.sprx` via
//! `kernel_dynlib_dlsym(pid=-1, handle=1, name)`, calls them, and passes
//! the results to `main(argc, argv, envp)`; it never reads the SysV
//! stack. The first fix (up to #240) overwrote those two library
//! functions in the child with constant-return stubs. #240.3's live
//! diag proved the library text is SHARED across every process on the
//! console (`docs/records/sh-bg-pid-226.md`), so each spawn's patch
//! rewrote what every running process executes.
//!
//! This module instead rewrites the 18 bytes of the payload's own
//! `__crt_start` that call `getargc`/`getargv` (and the two `je`s that
//! jump to the failure path just behind them), in the loader's
//! parent-side mirror of the image before it is copied into the child's
//! private anonymous mapping. The patched sequence loads the caller's
//! `argc` into `r14d` and the argv table address into `rbx`, exactly the
//! registers the original sequence left them in. The argv strings and
//! pointer table live in a scratch page private to the child
//! ([`build_argv_buffer`]).
//!
//! An image that does not contain the signature (another SDK's crt1, a
//! non-SDK payload) is left untouched ([`PatchOutcome::NotFound`]); the
//! initial-stack image built by [`super::initstack`] stays SysV-compliant
//! for a crt that honours it.
//!
//! Everything here is pure and exercised from the `host-tests/` crate.

use core::mem::size_of;

/// Hard cap on argv length the loader will marshal. One `PAGE_SIZE`
/// scratch page is reserved for the pointer table plus the strings,
/// so this cap keeps the whole buffer well inside it.
pub const MAX_ARGV: usize = 128;

/// Layout errors the pure part of this module can report. Mirrored in
/// `loader`'s `SpawnError` on the PS5 side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgvHijackError {
    /// `argv.len()` is greater than [`MAX_ARGV`].
    TooManyArgs,
    /// One argv element contains a NUL byte; a C string cannot hold one.
    EmbeddedNul,
    /// The composed buffer does not fit in the destination page.
    Overflow,
}

/// Buffer composed parent-side for the child's scratch page. Holds the
/// argv strings packed end-to-end with NULs, then a pointer table
/// (argc+1 entries, trailing NULL). `bytes.len() == page_size`.
#[derive(Debug, Clone)]
pub struct ArgvBuffer {
    /// Bytes to copy into the child-side scratch page.
    pub bytes: Vec<u8>,
    /// Child-side absolute address of the argv pointer table (the value
    /// the patched crt sequence loads into `rbx`).
    pub argv_ptr_addr: u64,
}

/// Build the scratch-page buffer for the argv delivery.
///
/// `base_addr` is the child-side address the buffer will be copied to
/// (the base of the loader's new scratch page). `argv` is the caller's
/// argv. `page_size` is the destination page's size in bytes; the
/// returned bytes are always exactly that long, zero-padded beyond the
/// composed layout.
///
/// Layout from `base_addr` upward:
///
/// ```text
/// [0 .. S)                : argv strings packed end-to-end with NULs
/// [align8(S) .. P)        : argv pointer table (argc u64s)
/// [P .. P + 8)            : trailing NULL u64 (argv[argc])
/// [P + 8 .. page_size)    : zero padding
/// ```
///
/// where `S = sum(len(a) + 1 for a in argv)`, `align8(S) = (S + 7) & !7`
/// and `P = align8(S) + argc * 8`. The returned `argv_ptr_addr` is
/// `base_addr + align8(S)`.
pub fn build_argv_buffer(
    base_addr: u64,
    argv: &[&str],
    page_size: usize,
) -> Result<ArgvBuffer, ArgvHijackError> {
    if argv.len() > MAX_ARGV {
        return Err(ArgvHijackError::TooManyArgs);
    }
    for a in argv {
        if a.as_bytes().contains(&0) {
            return Err(ArgvHijackError::EmbeddedNul);
        }
    }

    let mut strings_len: usize = 0;
    for a in argv {
        strings_len = strings_len
            .checked_add(a.len())
            .and_then(|n| n.checked_add(1))
            .ok_or(ArgvHijackError::Overflow)?;
    }
    // Align the pointer table on 8 bytes.
    let ptr_table_off = strings_len
        .checked_add(7)
        .ok_or(ArgvHijackError::Overflow)?
        & !7usize;
    // argc + 1 entries, trailing NULL.
    let ptr_table_entries = argv
        .len()
        .checked_add(1)
        .ok_or(ArgvHijackError::Overflow)?;
    let ptr_table_bytes = ptr_table_entries
        .checked_mul(size_of::<u64>())
        .ok_or(ArgvHijackError::Overflow)?;
    let total_len = ptr_table_off
        .checked_add(ptr_table_bytes)
        .ok_or(ArgvHijackError::Overflow)?;
    if total_len > page_size {
        return Err(ArgvHijackError::Overflow);
    }

    let mut bytes = vec![0u8; page_size];

    // Pack argv strings, record their child-side pointers.
    let mut cur: usize = 0;
    let mut arg_ptrs: Vec<u64> = Vec::with_capacity(argv.len());
    for a in argv {
        let str_ptr = base_addr
            .checked_add(cur as u64)
            .ok_or(ArgvHijackError::Overflow)?;
        let b = a.as_bytes();
        bytes[cur..cur + b.len()].copy_from_slice(b);
        cur += b.len();
        bytes[cur] = 0;
        cur += 1;
        arg_ptrs.push(str_ptr);
    }

    // Write the pointer table. The trailing NULL slot is already zero
    // from the `vec!` initialisation.
    for (i, p) in arg_ptrs.iter().enumerate() {
        let off = ptr_table_off + i * size_of::<u64>();
        bytes[off..off + 8].copy_from_slice(&p.to_le_bytes());
    }

    Ok(ArgvBuffer {
        bytes,
        argv_ptr_addr: base_addr + ptr_table_off as u64,
    })
}

/// The 18 bytes of SDK v0.45's `__crt_start` (offset 0x194) that call
/// `getargc` (`call rbx`), move its result to `r14d`, call `getargv`
/// (`call r15`), move the result to `rbx`, skip the failure path
/// (`jmp +5`) and the failure path itself (`xor ebx,ebx; xor r14d,r14d`).
pub const CRT1_CALL_SIG: [u8; 18] = [
    0xff, 0xd3, 0x41, 0x89, 0xc6, 0x41, 0xff, 0xd7, 0x48, 0x89, 0xc3, 0xeb, 0x05, 0x31, 0xdb,
    0x45, 0x31, 0xf6,
];
/// Distance back from the signature to the first `je .Lfail` (`74 4b`,
/// at `__crt_start+0x154`).
const CRT1_JE1_BACK: usize = 0x40;
/// Distance back from the signature to the second `je .Lfail` (`74 10`,
/// at `__crt_start+0x18f`).
const CRT1_JE2_BACK: usize = 0x05;

/// What [`patch_crt1_argv`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchOutcome {
    /// Patched; the value is the image offset of the signature.
    Patched(usize),
    /// No signature (with its two `je`s) in the image: not an SDK v0.45
    /// crt1 payload.
    NotFound,
    /// More than one candidate; nothing was changed.
    Ambiguous,
}

/// Overwrite the `getargc`/`getargv` call sequence of a payload image
/// (the loader's mirror, relocation-free at these bytes) so `main` gets
/// `argc` and `argv_ptr`. The two `je .Lfail` branches that target the
/// byte after the sequence are redirected to the patch start, so they
/// land on an instruction boundary and still deliver the caller's argv.
///
/// Patched bytes (18 at the signature): `41 be <argc:4>` (`mov r14d,
/// imm32`), `48 bb <argv_ptr:8>` (`movabs rbx, imm64`), `90 90`.
pub fn patch_crt1_argv(image: &mut [u8], argc: u32, argv_ptr: u64) -> PatchOutcome {
    let n = CRT1_CALL_SIG.len();
    // A candidate is a signature hit whose two `je`s in front of it match
    // too; a bare copy of the signature (for example this very constant in
    // a `.rodata`) has no such `je`s and is skipped.
    let mut found: Option<usize> = None;
    let mut i = 0usize;
    while i + n <= image.len() {
        if image[i] == CRT1_CALL_SIG[0]
            && image[i..i + n] == CRT1_CALL_SIG
            && i >= CRT1_JE1_BACK
            && image[i - CRT1_JE1_BACK..i - CRT1_JE1_BACK + 2] == [0x74, 0x4b]
            && image[i - CRT1_JE2_BACK..i - CRT1_JE2_BACK + 2] == [0x74, 0x10]
        {
            if found.is_some() {
                return PatchOutcome::Ambiguous;
            }
            found = Some(i);
            i += n;
        } else {
            i += 1;
        }
    }
    let Some(p) = found else {
        return PatchOutcome::NotFound;
    };
    image[p - CRT1_JE1_BACK + 1] = 0x3e;
    image[p - CRT1_JE2_BACK + 1] = 0x03;
    image[p] = 0x41;
    image[p + 1] = 0xbe;
    image[p + 2..p + 6].copy_from_slice(&argc.to_le_bytes());
    image[p + 6] = 0x48;
    image[p + 7] = 0xbb;
    image[p + 8..p + 16].copy_from_slice(&argv_ptr.to_le_bytes());
    image[p + 16] = 0x90;
    image[p + 17] = 0x90;
    PatchOutcome::Patched(p)
}

// --- Host tests -------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 0x4000;
    const BASE: u64 = 0x2_0004_0000;

    fn read_u64_le(buf: &[u8], off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&buf[off..off + 8]);
        u64::from_le_bytes(b)
    }

    /// A synthetic image holding the signature at `at`, with the two
    /// `je`s in front of it, inside otherwise 0xcc bytes.
    fn synth(at: usize, len: usize) -> Vec<u8> {
        let mut v = vec![0xccu8; len];
        v[at - 0x40] = 0x74;
        v[at - 0x40 + 1] = 0x4b;
        v[at - 5] = 0x74;
        v[at - 5 + 1] = 0x10;
        v[at..at + 18].copy_from_slice(&CRT1_CALL_SIG);
        v
    }

    #[test]
    fn patch_rewrites_sequence_and_both_jes() {
        let mut v = synth(0x200, 0x400);
        let r = patch_crt1_argv(&mut v, 3, 0x2_0004_0010);
        assert_eq!(r, PatchOutcome::Patched(0x200));
        assert_eq!(&v[0x200..0x202], &[0x41, 0xbe]);
        assert_eq!(&v[0x202..0x206], &3u32.to_le_bytes());
        assert_eq!(&v[0x206..0x208], &[0x48, 0xbb]);
        assert_eq!(&v[0x208..0x210], &0x2_0004_0010u64.to_le_bytes());
        assert_eq!(&v[0x210..0x212], &[0x90, 0x90]);
        // je at p-0x40 (+2 next ip +0x3e) and je at p-5 (+2 +0x03) land on p.
        assert_eq!(0x200 - 0x40 + 2 + v[0x200 - 0x40 + 1] as usize, 0x200);
        assert_eq!(0x200 - 5 + 2 + v[0x200 - 5 + 1] as usize, 0x200);
        // Nothing else changed.
        let orig = synth(0x200, 0x400);
        let diff: Vec<usize> = (0..v.len()).filter(|&i| v[i] != orig[i]).collect();
        assert!(diff.iter().all(|&i| i == 0x200 - 0x40 + 1
            || i == 0x200 - 5 + 1
            || (0x200..0x212).contains(&i)));
    }

    #[test]
    fn patch_without_signature_changes_nothing() {
        let mut v = vec![0xccu8; 0x400];
        assert_eq!(patch_crt1_argv(&mut v, 1, 0x1000), PatchOutcome::NotFound);
        assert!(v.iter().all(|&b| b == 0xcc));
    }

    #[test]
    fn patch_twice_signature_is_ambiguous_and_untouched() {
        let mut v = synth(0x200, 0x800);
        let second = synth(0x500, 0x800);
        v[0x500 - 0x40..0x512].copy_from_slice(&second[0x500 - 0x40..0x512]);
        let before = v.clone();
        assert_eq!(patch_crt1_argv(&mut v, 1, 0x1000), PatchOutcome::Ambiguous);
        assert_eq!(v, before);
    }

    #[test]
    fn patch_with_wrong_je_bytes_is_not_found_and_untouched() {
        let mut v = synth(0x200, 0x400);
        v[0x200 - 5] = 0x75;
        let before = v.clone();
        assert_eq!(patch_crt1_argv(&mut v, 1, 0x1000), PatchOutcome::NotFound);
        assert_eq!(v, before);
    }

    #[test]
    fn a_bare_copy_of_the_signature_is_ignored() {
        let mut v = synth(0x200, 0x800);
        v[0x500..0x512].copy_from_slice(&CRT1_CALL_SIG);
        assert_eq!(patch_crt1_argv(&mut v, 1, 0x1000), PatchOutcome::Patched(0x200));
    }

    /// Built payloads in `build/` (when present) each hold exactly one
    /// patchable sequence.
    #[test]
    fn built_elfs_patch_exactly_once() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../build");
        let mut seen = 0;
        for name in ["psshd", "sh", "init", "coreutils", "sysutils"] {
            let Ok(mut b) = std::fs::read(dir.join(format!("{name}.elf"))) else { continue };
            let r = patch_crt1_argv(&mut b, 2, 0x1234_5678);
            assert!(matches!(r, PatchOutcome::Patched(_)), "{name}.elf: {r:?}");
            seen += 1;
        }
        eprintln!("built_elfs_patch_exactly_once: checked {seen} ELFs");
    }

    /// The real SDK crt1.o, when the pinned SDK is reachable through
    /// `PS5_PAYLOAD_SDK`, holds the signature exactly once.
    #[test]
    fn real_sdk_crt1_has_exactly_one_signature() {
        let Some(sdk) = std::env::var_os("PS5_PAYLOAD_SDK") else { return };
        let path = std::path::Path::new(&sdk).join("target/lib/crt1.o");
        let Ok(mut bytes) = std::fs::read(&path) else { return };
        let r = patch_crt1_argv(&mut bytes, 2, 0x1234_5678);
        assert!(matches!(r, PatchOutcome::Patched(_)), "got {r:?}");
    }

    #[test]
    fn argv_buffer_packs_strings_and_pointer_table() {
        let argv = ["hello", "exit:0", "--verbose"];
        let b = build_argv_buffer(BASE, &argv, PAGE).unwrap();
        assert_eq!(b.bytes.len(), PAGE);
        // Strings packed end-to-end with NULs.
        assert_eq!(
            &b.bytes[0..5 + 1 + 6 + 1 + 9 + 1],
            b"hello\0exit:0\0--verbose\0"
        );
        // Pointer table is 8-byte aligned past the strings.
        let ptr_off = (b.argv_ptr_addr - BASE) as usize;
        assert_eq!(ptr_off % 8, 0);
        assert!(ptr_off > 5 + 1 + 6 + 1 + 9);
        // Each argv[i] pointer resolves back to that string.
        for (i, a) in argv.iter().enumerate() {
            let p = read_u64_le(&b.bytes, ptr_off + i * 8);
            assert!(
                (BASE..BASE + PAGE as u64).contains(&p),
                "argv[{i}] pointer {:#x} escapes page",
                p
            );
            let s_off = (p - BASE) as usize;
            let end = s_off + a.len();
            assert_eq!(&b.bytes[s_off..end], a.as_bytes());
            assert_eq!(b.bytes[end], 0);
        }
        // Trailing NULL.
        assert_eq!(read_u64_le(&b.bytes, ptr_off + argv.len() * 8), 0);
    }

    #[test]
    fn empty_argv_buffer_has_only_null_terminator() {
        let argv: [&str; 0] = [];
        let b = build_argv_buffer(BASE, &argv, PAGE).unwrap();
        // No strings, so the pointer table starts at offset 0.
        assert_eq!(b.argv_ptr_addr, BASE);
        assert_eq!(read_u64_le(&b.bytes, 0), 0);
    }

    #[test]
    fn too_many_args_is_rejected() {
        let s = "x";
        let big: Vec<&str> = std::iter::repeat_n(s, MAX_ARGV + 1).collect();
        let err = build_argv_buffer(BASE, &big, PAGE).unwrap_err();
        assert_eq!(err, ArgvHijackError::TooManyArgs);
    }

    #[test]
    fn embedded_nul_is_rejected() {
        let bad = "hel\0lo";
        let err = build_argv_buffer(BASE, &[bad], PAGE).unwrap_err();
        assert_eq!(err, ArgvHijackError::EmbeddedNul);
    }

    #[test]
    fn overflow_when_strings_exceed_page_is_rejected() {
        let huge = "a".repeat(PAGE);
        let err = build_argv_buffer(BASE, &[huge.as_str()], PAGE).unwrap_err();
        assert_eq!(err, ArgvHijackError::Overflow);
    }

    #[test]
    fn single_argv_pointer_points_at_offset_zero() {
        let argv = ["hello"];
        let b = build_argv_buffer(BASE, &argv, PAGE).unwrap();
        // strings start at offset 0; argv[0] pointer == BASE.
        let ptr_off = (b.argv_ptr_addr - BASE) as usize;
        let p0 = read_u64_le(&b.bytes, ptr_off);
        assert_eq!(p0, BASE);
        // Trailing NULL.
        assert_eq!(read_u64_le(&b.bytes, ptr_off + 8), 0);
    }
}
