// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Firmware-and-ABI constants for the procspawn loader (`docs/spawn-mechanism.md`
//! sections 3, 4 and 8). Every value here is sourced from the spec or from
//! the PS5 payload SDK headers; nothing is copied from a prior loader.
//!
//! Numbers that FreeBSD or libc already exposes stay in those crates; only
//! values that are PS5-specific (or that the spec pins explicitly) live here.

#![allow(dead_code)]

/// Console page size. Spec section 3.3: 0x4000 bytes on `x86_64-sie-ps5-std`.
/// `<sys/mman.h>` is the authoritative source; this constant repeats it so
/// host tests can run alignment math without the SDK present.
pub const PAGE_SIZE: usize = 0x4000;

/// Default size of the rfork child's parent-allocated stack
/// (spec section 5: "The 2 MiB stack passed to `rfork_thread` is
/// parent-side").
pub const CHILD_STACK_SIZE: usize = 2 * 1024 * 1024;

/// Usable stack of a spawned ELF's main thread, below the initial-stack
/// page (ITEM-245). 2 MiB is what this console's libthr reports for a main
/// thread (`pthread_attr_get_np`: `size=0x200000`, klog of 2026-12-11,
/// `docs/records/pipe-eof-245.md` "Diag 3 result").
pub const MAIN_STACK_SIZE: usize = 2 * 1024 * 1024;

/// `PROT_NONE` bytes at the low end of that stack: an overrun faults there
/// instead of writing into the mapping below.
pub const MAIN_STACK_GUARD: usize = PAGE_SIZE;

/// Hijack vehicle: `NPXS40112` system title, mounted at
/// `/system/vsh/app/NPXS40112/eboot.bin` on firmware 13.60
/// (spec section 3.1).
pub const HIJACK_TITLE_PATH: &str = "/system/vsh/app/NPXS40112/eboot.bin";

/// Breakpoint offset, in bytes, from the child's eboot entry address to the
/// `call rel32` that transfers control to `main()` on firmware 13.60
/// (spec section 3.2). The original byte at this offset is `0xe8` (the
/// `call rel32` opcode); the loader overwrites it with `0xcc` (INT3) and
/// restores `0xe8` after the SIGTRAP.
pub const BREAKPOINT_OFFSET_13_60: isize = 58;

/// Opcode of `call rel32`: the byte the loader expects to find at
/// `entry + BREAKPOINT_OFFSET_13_60` before overwriting.
pub const CALL_REL32_OPCODE: u8 = 0xe8;
/// Opcode of `int3`: the one-byte software breakpoint the loader writes
/// in place of `CALL_REL32_OPCODE`.
pub const INT3_OPCODE: u8 = 0xcc;

/// Privileged authid used for the per-call authid swap (spec section 3.4
/// and section 6). Never leave this installed across the call -- doing so
/// freezes the console.
pub const PTRACE_AUTHID: u64 = 0x4800_0000_0001_0003;

/// All-ones capability blob installed alongside `PTRACE_AUTHID`
/// (spec section 6 step 4).
pub const PTRACE_CAPS: [u8; 16] = [0xff; 16];

// ---- FreeBSD syscall numbers the loader injects (spec section 4.1) ----
//
// The `libc` crate's `SYS_*` constants are not exposed on the
// `x86_64-unknown-freebsd` / sie-ps5 targets, so the loader keeps its
// own copy. Numbers are from
// `$PS5_PAYLOAD_SDK/target/include/sys/syscall.h` on SDK v0.45:

pub const SYS_CLOSE: libc::c_int = 6;
pub const SYS_CHDIR: libc::c_int = 12;
pub const SYS_MSYNC: libc::c_int = 65;
pub const SYS_MUNMAP: libc::c_int = 73;
pub const SYS_MPROTECT: libc::c_int = 74;
pub const SYS_DUP2: libc::c_int = 90;
pub const SYS_SOCKET: libc::c_int = 97;
pub const SYS_SETSOCKOPT: libc::c_int = 105;
pub const SYS_THR_SET_NAME: libc::c_int = 464;
/// ITEM-213 #213.3: `sigaction(2)`, raw-called by the loader child
/// (`child.rs` `child_body`) to reset SIGINT (`sys/syscall.h:347`).
pub const SYS_SIGACTION: libc::c_int = 416;
pub const SYS_MMAP: libc::c_int = 477;

// ---- PS5-specific syscall numbers (spec section 4.2) -------------------

/// `budget_set(limit)` -- clear the console's per-process accounting
/// ceiling (spec section 4.2; PS5 syscall 0x23b / 571).
pub const SYS_BUDGET_SET: libc::c_int = 0x23b;

/// `rdup(other_pid, fd) -> new_fd` -- cross-process descriptor dup
/// (spec section 4.2; PS5 syscall 0x25b / 603).
pub const SYS_RDUP: libc::c_int = 0x25b;

/// `sys_dynlib_process_needed_and_relocate()` -- runs rtld's needed-and-
/// relocate pass on the calling process (spec section 4.2; PS5 syscall 599).
pub const SYS_DYNLIB_PROCESS_NEEDED_AND_RELOCATE: libc::c_int = 599;

// ---- NIDs the loader resolves in the child (spec section 4.3) ----------

/// libkernel `getpid`. The crt also reads it, so the `payload_args[0]`
/// field points at this function (spec section 8 field +0x00).
pub const NID_GETPID: &[u8] = b"HoLVWNanBBc";
/// libkernel `pipe` -- used to make the kernel-rw pipe pair inside the
/// child (spec sections 4.3 and 8.2).
pub const NID_PIPE: &[u8] = b"-Jp7F+pXxNg";
/// libkernel `sceKernelGetProcParam` -- returns the child's proc_param
/// page address, needed to bump the libc heap ceiling (spec section 7.5).
pub const NID_SCE_KERNEL_GET_PROC_PARAM: &[u8] = b"959qrazPIrg";
/// rtld-exported `environ` pointer variable (spec section 4.3): the
/// loader writes the child-side address of its environment vector into
/// this location.
pub const NID_ENVIRON: &[u8] = b"+2thxYZ4syk";

/// Byte offset from the start of libkernel's `getpid` to the raw `syscall`
/// instruction used by the ptrace-driven syscall injection primitive
/// (spec section 4.4): "the libkernel symbol's first 10 bytes are the
/// function's prologue, and byte 10 is the `syscall` instruction itself."
pub const SYSCALL_THUNK_INSIDE_GETPID: isize = 0xa;

/// Fallback lib handle for `kernel_dynlib_resolve` when the first attempt
/// against handle 0x1 fails (spec section 4.3 last paragraph).
pub const DYNLIB_HANDLE_FALLBACK: u32 = 0x2001;

// ---- sentinel bytes for the stderr-side status protocol (spec section 9)

/// Sentinel byte emitted by the payload immediately before the status byte
/// and `_exit` (spec section 9: "0xA5 sentinel + 1-byte exit code").
pub const STATUS_SENTINEL: u8 = 0xA5;

// ---- PS5 /dev/deci_std* paths ------------------------------------------
//
// The child body opens these three devices as its fds 0/1/2 before the
// execve into SceSpZeroConf (spec section 2 step 3). RFCFDG left the fd
// table empty, so the loader cannot install stdio until after execve; the
// deci_std* devices are what the child's own libc finds in their place.
pub const DEV_DECI_STDIN: &[u8] = b"/dev/deci_stdin\0";
pub const DEV_DECI_STDOUT: &[u8] = b"/dev/deci_stdout\0";
pub const DEV_DECI_STDERR: &[u8] = b"/dev/deci_stderr\0";

// ---- payload_args field offsets (spec section 8) -----------------------

/// Byte offset inside the args page of the six-field `payload_args`
/// struct. The struct sits at the start of the page.
pub const ARGS_STRUCT_BASE: usize = 0x00;
/// Offset of the kernel-rw pipe two-int block inside the args page.
pub const ARGS_PIPE_BLOCK: usize = 0x100;
/// Offset of the kernel-rw socket pair two-int block inside the args page.
pub const ARGS_SOCK_BLOCK: usize = 0x200;
/// Offset of the four-byte payload-out result slot inside the args page.
pub const ARGS_PAYLOAD_OUT: usize = 0x300;

// ---- sceLibcParam heap-size slot (spec section 7.5) --------------------

/// Offset inside the proc_param page where the pointer to sceLibcParam
/// lives.
pub const PROC_PARAM_LIBC_PARAM_PTR: usize = 56;
/// Offset inside sceLibcParam of the POINTER to the `sceLibcHeapSize`
/// scalar. The loader reads the pointer out of the child's AS, then
/// writes `-1` at that pointer's target (not here) to lift the heap
/// ceiling to unlimited (ITEM-057; see `heap_bump.rs`).
pub const LIBC_PARAM_HEAP_SIZE_PTR: usize = 16;
/// Offset inside sceLibcParam of the `sceLibcHeapNeeded` field. When
/// `sceLibcHeapSize` is -1 the rtld reads this field before initialising
/// the heap.
pub const LIBC_PARAM_HEAP_NEEDED: usize = 32;
/// Offset inside sceLibcParam of the mirror the rtld reads to populate
/// the "needed" field (spec section 7.5: "reads the value at
/// `libc_param + 72` and writes it to `libc_param + 32`").
pub const LIBC_PARAM_HEAP_NEEDED_SRC: usize = 72;

// ---- Register-set size (FreeBSD amd64 `struct reg`; spec section 4.1) --

/// Byte size of FreeBSD amd64 `struct reg` as the loader's `PT_GETREGS` /
/// `PT_SETREGS` pass/receive. Spec section 4.1: "`struct reg` (FreeBSD
/// amd64 layout, 184 bytes; `r_rsp`, `r_rip`, `r_rdi` and the six
/// integer-arg registers matter here)."
pub const SIZEOF_STRUCT_REG: usize = 184;

/// Round `n` up to the next multiple of `PAGE_SIZE`.
pub const fn round_up_page(n: usize) -> usize {
    (n + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

/// Round `n` down to the previous multiple of `PAGE_SIZE`.
pub const fn trunc_page(n: usize) -> usize {
    n & !(PAGE_SIZE - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_rounding_is_at_page_size() {
        assert_eq!(round_up_page(0), 0);
        assert_eq!(round_up_page(1), PAGE_SIZE);
        assert_eq!(round_up_page(PAGE_SIZE), PAGE_SIZE);
        assert_eq!(round_up_page(PAGE_SIZE + 1), 2 * PAGE_SIZE);
        assert_eq!(trunc_page(0), 0);
        assert_eq!(trunc_page(PAGE_SIZE - 1), 0);
        assert_eq!(trunc_page(PAGE_SIZE), PAGE_SIZE);
        assert_eq!(trunc_page(PAGE_SIZE + 1), PAGE_SIZE);
    }

    #[test]
    fn page_size_is_sixteen_kibibytes() {
        // Spec section 3.3: 0x4000 bytes, not the usual 0x1000.
        assert_eq!(PAGE_SIZE, 16 * 1024);
    }

    #[test]
    fn breakpoint_offset_matches_spec() {
        // Spec section 3.2: +58 on firmware 13.60.
        assert_eq!(BREAKPOINT_OFFSET_13_60, 58);
        assert_eq!(CALL_REL32_OPCODE, 0xe8);
        assert_eq!(INT3_OPCODE, 0xcc);
    }

    #[test]
    fn authid_matches_spec() {
        // Spec section 3.4 and 6.
        assert_eq!(PTRACE_AUTHID, 0x4800_0000_0001_0003);
        assert_eq!(PTRACE_CAPS, [0xff; 16]);
    }

    #[test]
    fn ps5_syscall_numbers_match_spec() {
        // Spec section 4.2.
        assert_eq!(SYS_BUDGET_SET, 0x23b);
        assert_eq!(SYS_RDUP, 0x25b);
        assert_eq!(SYS_DYNLIB_PROCESS_NEEDED_AND_RELOCATE, 599);
    }

    #[test]
    fn args_page_offsets_match_spec() {
        // Spec section 8.
        assert_eq!(ARGS_STRUCT_BASE, 0x00);
        assert_eq!(ARGS_PIPE_BLOCK, 0x100);
        assert_eq!(ARGS_SOCK_BLOCK, 0x200);
        assert_eq!(ARGS_PAYLOAD_OUT, 0x300);
    }

    #[test]
    fn libc_param_offsets_match_spec() {
        // Spec section 7.5.
        assert_eq!(PROC_PARAM_LIBC_PARAM_PTR, 56);
        assert_eq!(LIBC_PARAM_HEAP_SIZE_PTR, 16);
        assert_eq!(LIBC_PARAM_HEAP_NEEDED, 32);
        assert_eq!(LIBC_PARAM_HEAP_NEEDED_SRC, 72);
    }
}
