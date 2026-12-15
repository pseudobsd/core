// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Ptrace-driven syscall and function injection
//! (`docs/spawn-mechanism.md` section 4.4).
//!
//! Many steps of the loader need to run a syscall (or a libkernel
//! function) inside the child's address space, under the child's
//! credentials, while the child is stopped. The mechanism is:
//!
//!   1. Snapshot the child's registers with `PT_GETREGS`.
//!   2. Write a modified register set with `PT_SETREGS`: `rip` at the
//!      `syscall` instruction (for a syscall) or the function's entry
//!      (for a function call), `rax` = syscall number, arguments in the
//!      SysV AMD64 integer-argument registers -- note **`r10`**, not
//!      `rcx`, for the FreeBSD syscall ABI.
//!   3. `PT_STEP` + `wait4` until `rsp` is higher than the saved `rsp`
//!      (the one-instruction stub returned).
//!   4. `PT_GETREGS` to read `rax`, then restore the saved register set.
//!
//! The `syscall` instruction address is found inside libkernel's
//! `getpid` prologue, 10 bytes past the resolved address (spec section
//! 4.4 and section 8 field +0x00 provenance).
//!
//! Every `ptrace` call here goes through `authid::with_parent_elevated`,
//! which swaps the parent's authid+caps around exactly that one call.

#![cfg(target_vendor = "sie")]

use core::ffi::{c_char, c_int, c_void};

use super::authid::with_parent_elevated;
use super::constants::SIZEOF_STRUCT_REG;

/// Raw little-endian byte buffer sized to FreeBSD amd64 `struct reg`
/// (184 bytes). The loader never needs every field named: it reads /
/// writes specific offsets (`r_rip`, `r_rsp`, `r_rdi`, ...). Using a
/// byte buffer lets this module compile without pulling a FreeBSD
/// `struct reg` layout in through bindgen.
#[repr(C, align(8))]
#[derive(Clone)]
pub struct RegBuf(pub [u8; SIZEOF_STRUCT_REG]);

impl RegBuf {
    pub fn zeroed() -> Self {
        RegBuf([0u8; SIZEOF_STRUCT_REG])
    }
}

// Byte offsets inside FreeBSD amd64 `struct reg` for the fields the
// loader touches. These match `sys/x86/include/reg.h`; they are stable
// across every FreeBSD release the PS5 SDK has shipped.
//
// The layout is:
//   r_r15 r_r14 r_r13 r_r12 r_r11 r_r10 r_r9 r_r8
//   r_rdi r_rsi r_rbp r_rbx r_rdx r_rcx r_rax
//   r_trapno(u32) r_fs(u16) r_gs(u16) r_err(u32) r_es(u16) r_ds(u16)
//   r_rip r_cs r_rflags r_rsp r_ss
//
// All `r_*` fields except the six in the middle row are `register_t`
// (8 bytes on amd64) -- including `r_cs`, `r_rflags`, `r_rsp`, and
// `r_ss`. (An earlier version of these constants treated `r_cs` as a
// 16-bit field; that gave `REG_OFF_RSP = 152`, which actually reads
// `r_rflags`. A probe on the live console showed `rsp=0x238` -- a
// value consistent with EFLAGS low bits, not a real stack pointer --
// and setregs refused with EINVAL because `rsp` passed in a field
// that isn't rsp. See the 29.5 follow-up run documented in
// docs/clean-room/spawn-acceptance.md.)
pub const REG_OFF_R10: usize = 8 * 5;
pub const REG_OFF_R9: usize = 8 * 6;
pub const REG_OFF_R8: usize = 8 * 7;
pub const REG_OFF_RDI: usize = 8 * 8;
pub const REG_OFF_RSI: usize = 8 * 9;
pub const REG_OFF_RDX: usize = 8 * 12;
pub const REG_OFF_RCX: usize = 8 * 13;
pub const REG_OFF_RAX: usize = 8 * 14;
// r_trapno (4) + r_fs (2) + r_gs (2) + r_err (4) + r_es (2) + r_ds (2) = 16 bytes.
pub const REG_OFF_RIP: usize = 8 * 15 + 16;
// After r_rip: r_cs (8) + r_rflags (8) = 16 bytes before r_rsp.
pub const REG_OFF_RSP: usize = REG_OFF_RIP + 8 /* r_cs */ + 8 /* r_rflags */ + 8;

/// Read a 64-bit field from a `RegBuf` by byte offset.
#[inline]
pub fn get_u64(r: &RegBuf, off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&r.0[off..off + 8]);
    u64::from_le_bytes(b)
}

/// Write a 64-bit field into a `RegBuf` by byte offset.
#[inline]
pub fn set_u64(r: &mut RegBuf, off: usize, v: u64) {
    r.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Thin `libc::ptrace` wrapper. The parent's privilege swap is performed
/// by the caller via `with_parent_elevated`; this function does not
/// swap on its own.
#[inline]
pub fn ptrace_raw(req: c_int, pid: libc::pid_t, addr: *mut c_void, data: c_int) -> c_int {
    // SAFETY: plain FFI; the caller owns the syscall semantics. The libc
    // crate on this target types `addr` as `*mut c_char`, but FreeBSD's
    // kernel treats it as a tagged int / opaque pointer; we cross-cast.
    unsafe { libc::ptrace(req, pid, addr as *mut c_char, data) }
}

/// `ptrace` with the parent's authid+caps elevated for exactly this call.
pub fn ptrace(
    req: c_int,
    pid: libc::pid_t,
    addr: *mut c_void,
    data: c_int,
) -> c_int {
    with_parent_elevated(|| ptrace_raw(req, pid, addr, data))
}

/// `PT_GETREGS(pid)`.
pub fn getregs(pid: libc::pid_t) -> Option<RegBuf> {
    let mut r = RegBuf::zeroed();
    let ok = ptrace(
        libc::PT_GETREGS,
        pid,
        r.0.as_mut_ptr() as *mut c_void,
        0,
    );
    if ok != 0 {
        return None;
    }
    Some(r)
}

/// `PT_SETREGS(pid, regs)`.
pub fn setregs(pid: libc::pid_t, r: &RegBuf) -> bool {
    ptrace(
        libc::PT_SETREGS,
        pid,
        r.0.as_ptr() as *mut c_void,
        0,
    ) == 0
}

/// `PT_CONTINUE(pid, addr=1, signal=0)`: resume at the current `rip`.
pub fn cont(pid: libc::pid_t, signal: c_int) -> bool {
    // FreeBSD convention: `addr = 1` means "don't change the rip".
    ptrace(libc::PT_CONTINUE, pid, std::ptr::without_provenance_mut::<c_void>(1), signal) == 0
}

/// `PT_STEP(pid, 0, 0)`: single-step.
pub fn step(pid: libc::pid_t) -> bool {
    ptrace(libc::PT_STEP, pid, core::ptr::null_mut(), 0) == 0
}

/// `PT_DETACH(pid, 0, signal=0)`: detach, letting the child run.
pub fn detach(pid: libc::pid_t, signal: c_int) -> bool {
    ptrace(libc::PT_DETACH, pid, core::ptr::null_mut(), signal) == 0
}

/// Write `len` bytes from `src` into the tracee's address space at
/// `dst_addr`, using `PT_IO(PIOD_WRITE_D)`.
pub fn write_bytes(
    pid: libc::pid_t,
    dst_addr: u64,
    src: &[u8],
) -> bool {
    // `struct ptrace_io_desc { int piod_op; void *piod_offs;
    //                          void *piod_addr; size_t piod_len; }`.
    #[repr(C)]
    struct IoDesc {
        piod_op: c_int,
        piod_offs: *mut c_void,
        piod_addr: *mut c_void,
        piod_len: usize,
    }
    const PIOD_WRITE_D: c_int = 2;
    let desc = IoDesc {
        piod_op: PIOD_WRITE_D,
        piod_offs: dst_addr as *mut c_void,
        piod_addr: src.as_ptr() as *mut c_void,
        piod_len: src.len(),
    };
    ptrace(
        libc::PT_IO,
        pid,
        &desc as *const _ as *mut c_void,
        0,
    ) == 0
}

/// Read one 32-bit word from the tracee's address space at `addr`,
/// using `PT_READ_D`. Spec section 4.1 lists `PT_READ_D` for word-sized
/// reads (section 8.2 also names it for the pipe-fd readback).
///
/// `PT_READ_D` returns the word in `ptrace`'s own return value; the
/// `-1`-is-a-legitimate-word ambiguity the FreeBSD man page describes is
/// resolved by clearing `errno` immediately before the call, reading it
/// back immediately after, and doing BOTH inside the same elevated
/// window so `restore_parent`'s cred-set helpers cannot clobber errno
/// before we observe it. The returned tuple is `(word, errno)`; a non-
/// zero errno (even on a "returned" word) is a failure.
pub fn read_word_d(pid: libc::pid_t, addr: u64) -> (u32, c_int) {
    with_parent_elevated(|| {
        unsafe {
            *libc::__error() = 0;
        }
        let r = ptrace_raw(libc::PT_READ_D, pid, addr as *mut c_void, 0);
        let e = unsafe { *libc::__error() };
        (r as u32, e)
    })
}

/// `PT_KILL(pid)`: end a traced, stopped child (#224: the console stop of
/// a loader-spawned program, which SIGKILL from `kill(2)` does not end).
/// Returns `(ptrace return, errno)`, errno read inside the elevated window
/// like [`read_word_d`] (the #213 probe read it after `restore_parent`, so
/// its `errno=37` may not be `ptrace`'s).
pub fn kill_traced(pid: libc::pid_t) -> (c_int, c_int) {
    with_parent_elevated(|| {
        unsafe {
            *libc::__error() = 0;
        }
        let r = ptrace_raw(libc::PT_KILL, pid, core::ptr::null_mut(), 0);
        let e = unsafe { *libc::__error() };
        (r, e)
    })
}

/// Write one 32-bit word to the tracee's address space at `addr`,
/// using `PT_WRITE_D`. The `data` argument carries the word to write.
/// Same errno-capture discipline as [`read_word_d`]: errno is read
/// inside the elevated window, before `restore_parent` runs.
pub fn write_word_d(pid: libc::pid_t, addr: u64, word: u32) -> (c_int, c_int) {
    with_parent_elevated(|| {
        unsafe {
            *libc::__error() = 0;
        }
        let r = ptrace_raw(libc::PT_WRITE_D, pid, addr as *mut c_void, word as c_int);
        let e = unsafe { *libc::__error() };
        (r, e)
    })
}

/// Read `len` bytes from the tracee's address space at `src_addr` into
/// `dst`, using `PT_IO(PIOD_READ_D)`.
pub fn read_bytes(
    pid: libc::pid_t,
    src_addr: u64,
    dst: &mut [u8],
) -> bool {
    #[repr(C)]
    struct IoDesc {
        piod_op: c_int,
        piod_offs: *mut c_void,
        piod_addr: *mut c_void,
        piod_len: usize,
    }
    const PIOD_READ_D: c_int = 1;
    let desc = IoDesc {
        piod_op: PIOD_READ_D,
        piod_offs: src_addr as *mut c_void,
        piod_addr: dst.as_mut_ptr() as *mut c_void,
        piod_len: dst.len(),
    };
    ptrace(
        libc::PT_IO,
        pid,
        &desc as *const _ as *mut c_void,
        0,
    ) == 0
}

/// Blocking reap, used both for the exec-stop and for single-step
/// returns. Spec section 2 names this "`wait4`"; on the PS5 target the
/// versioned `wait4@FBSD_1.0` symbol libc declares is absent from the
/// SDK's libkernel_web.sprx (only `_wait4` is exported, via the PS5
/// internal path that `libc::waitpid` resolves to), so the loader
/// invokes `libc::waitpid` -- semantically `wait4(..., NULL)`.
pub fn wait_stopped(pid: libc::pid_t) -> Option<c_int> {
    let mut status: c_int = 0;
    // SAFETY: plain syscall with a live out-param.
    let w = unsafe { libc::waitpid(pid, &mut status, 0) };
    if w == pid {
        Some(status)
    } else {
        None
    }
}

/// Six-argument syscall-injection recipe.
pub struct SyscallArgs {
    pub nr: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub r10: u64,
    pub r8: u64,
    pub r9: u64,
}

/// Run a syscall inside the tracee via the mechanism of spec section
/// 4.4. `syscall_insn_addr` is the address of the raw `syscall`
/// instruction inside the tracee (libkernel `getpid` + 0xa). The
/// tracee's registers are restored to their pre-call state before this
/// returns.
///
/// Returns the syscall's `rax` return (so a negative value is `-ERRNO`),
/// or `None` if any ptrace call failed.
pub fn rpc_syscall(
    pid: libc::pid_t,
    syscall_insn_addr: u64,
    args: &SyscallArgs,
) -> Option<i64> {
    let saved = getregs(pid)?;
    let mut r = RegBuf::zeroed();
    r.0.copy_from_slice(&saved.0);
    set_u64(&mut r, REG_OFF_RIP, syscall_insn_addr);
    set_u64(&mut r, REG_OFF_RAX, args.nr);
    set_u64(&mut r, REG_OFF_RDI, args.rdi);
    set_u64(&mut r, REG_OFF_RSI, args.rsi);
    set_u64(&mut r, REG_OFF_RDX, args.rdx);
    set_u64(&mut r, REG_OFF_R10, args.r10);
    set_u64(&mut r, REG_OFF_R8, args.r8);
    set_u64(&mut r, REG_OFF_R9, args.r9);
    if !setregs(pid, &r) {
        return None;
    }

    let saved_rsp = get_u64(&saved, REG_OFF_RSP);
    // Step until rsp rises above its pre-call value (the syscall
    // instruction's one-instruction return stub popped).
    loop {
        if !step(pid) {
            // Restore and bail.
            let _ = setregs(pid, &saved);
            return None;
        }
        if wait_stopped(pid).is_none() {
            let _ = setregs(pid, &saved);
            return None;
        }
        let cur = getregs(pid)?;
        if get_u64(&cur, REG_OFF_RSP) > saved_rsp {
            let rax = get_u64(&cur, REG_OFF_RAX) as i64;
            // Restore the tracee's registers.
            if !setregs(pid, &saved) {
                return None;
            }
            return Some(rax);
        }
    }
}

/// Six-argument function-call recipe (SysV AMD64: `rdi`, `rsi`, `rdx`,
/// `rcx`, `r8`, `r9`).
pub struct FuncArgs {
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub r8: u64,
    pub r9: u64,
}

/// Call a function inside the tracee via the mechanism of spec section
/// 4.4 (function-call variant). `entry` is the function's entry
/// address; the tracee's registers are restored to their pre-call
/// state before this returns. Returns `rax`.
pub fn rpc_func(pid: libc::pid_t, entry: u64, args: &FuncArgs) -> Option<u64> {
    let saved = getregs(pid)?;
    let mut r = RegBuf::zeroed();
    r.0.copy_from_slice(&saved.0);
    set_u64(&mut r, REG_OFF_RIP, entry);
    set_u64(&mut r, REG_OFF_RDI, args.rdi);
    set_u64(&mut r, REG_OFF_RSI, args.rsi);
    set_u64(&mut r, REG_OFF_RDX, args.rdx);
    set_u64(&mut r, REG_OFF_RCX, args.rcx);
    set_u64(&mut r, REG_OFF_R8, args.r8);
    set_u64(&mut r, REG_OFF_R9, args.r9);
    if !setregs(pid, &r) {
        return None;
    }
    let saved_rsp = get_u64(&saved, REG_OFF_RSP);
    loop {
        if !step(pid) {
            let _ = setregs(pid, &saved);
            return None;
        }
        if wait_stopped(pid).is_none() {
            let _ = setregs(pid, &saved);
            return None;
        }
        let cur = getregs(pid)?;
        if get_u64(&cur, REG_OFF_RSP) > saved_rsp {
            let rax = get_u64(&cur, REG_OFF_RAX);
            if !setregs(pid, &saved) {
                return None;
            }
            return Some(rax);
        }
    }
}

