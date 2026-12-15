// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Parent-side loader driver (`docs/spawn-mechanism.md` sections 2, 6-9).
//!
//! The flow, condensed:
//!
//!  1. Make a kqueue + NOTE_EXEC filter for diagnostics.
//!  2. `rfork_thread(RFPROC | RFCFDG | RFMEM)` into `child::child_body`.
//!  3. Reap the exec-stop via `wait4`.
//!  4. Resolve libkernel `getpid` in the child to get a syscall thunk
//!     address (`entry + 0xa`).
//!  5. Inject syscall 599 (`sys_dynlib_process_needed_and_relocate`) to
//!     run rtld inside the child, then bump the libc heap ceiling right
//!     after it returns (the elfldr's libkernel_entry+15 point; Run 12).
//!  6. Install the breakpoint at `entry + 58`, continue, wait for SIGTRAP,
//!     restore the original byte.
//!  7. Elevate the **child's** caps for the ELF-loading phase.
//!  8. Allocate the payload image in the child (injected `mmap`); copy
//!     the ELF through a parent-side mirror with `apply_image`; one
//!     large `PT_IO` copy-in; `mprotect` each segment (kernel helper for
//!     PROT_EXEC pages).
//!  9. Allocate the args page in the child; build and write the six
//!     `payload_args` fields, the kernel-rw pipe pair, the overlapped
//!     socket pair, and the payload-out slot.
//! 10. Install stdio: `rdup`+`dup2` for exactly fds 0/1/2 (NEVER fd 3,
//!     spec section 9).
//! 11. `kernel_set_ucred_uid(pid, 0)`; set process name, environment,
//!     cwd via syscall injection.
//! 12. Restore the child's original caps.
//! 13. Set `rip` to the payload's entry, `rdi` to the args page, align
//!     `rsp` to 16 and push a return slot; `PT_DETACH`.
//! 14. (Retired, #35.) `spec section 10`'s tail-path klog workaround for
//!     the GPL-port parent-SIGSEGV heisenbug: never reproduced on the
//!     clean build (see `docs/spawn-mechanism.md` section 10 and
//!     `docs/clean-room/spawn-acceptance.md` #32 follow-up #6).
//!
//! The returned pid is reaped by the caller with `libc::wait4`.

#![cfg(target_vendor = "sie")]

use core::ffi::c_int;

use super::args::{
    clear_payload_out, write_payload_args, write_pipe_fds, write_rwpair_fds, ArgsLayout,
};
use super::authid::{elevate_child_caps, restore_child_caps, with_parent_elevated};
use super::child::{
    child_body, child_stack_top, rfork_thread, RFCFDG, RFMEM, RFPROC,
};
use super::constants::{
    ARGS_PAYLOAD_OUT, ARGS_PIPE_BLOCK, ARGS_SOCK_BLOCK, BREAKPOINT_OFFSET_13_60,
    CALL_REL32_OPCODE, DYNLIB_HANDLE_FALLBACK, INT3_OPCODE, MAIN_STACK_GUARD, NID_ENVIRON, NID_GETPID,
    NID_PIPE, NID_SCE_KERNEL_GET_PROC_PARAM, PAGE_SIZE, SYS_CHDIR, SYS_CLOSE, SYS_DUP2,
    SYS_DYNLIB_PROCESS_NEEDED_AND_RELOCATE, SYS_MMAP, SYS_MPROTECT, SYS_SETSOCKOPT,
    SYS_SOCKET, SYS_THR_SET_NAME, SYSCALL_THUNK_INSIDE_GETPID,
};
use super::heap_bump::bump_libc_heap_mem;
use super::elf::{
    apply_image, image_extent, load_segments, parse_header, prot_from_pflags,
};
use super::initstack::{build_initial_stack_image, InitStackError, StackRegion};
use super::sockmsg::{
    fill_master_cmsg, fill_victim_cmsg, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, IPV6_PKTINFO,
    MASTER_CMSG_LEN, SHARED_BUF_LEN, VICTIM_CMSG_LEN,
};
use super::tracer::{
    cont, detach, get_u64, getregs, read_bytes, rpc_func, rpc_syscall, set_u64,
    setregs, wait_stopped, write_bytes, FuncArgs, SyscallArgs,
    REG_OFF_RDI, REG_OFF_RIP, REG_OFF_RSP,
};

/// A spawn failed. The caller is expected to reap the child itself if a
/// pid was already produced; the loader kills the child before returning
/// on every internal failure path, so by the time this variant reaches
/// the caller the child is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpawnError {
    /// The payload ELF failed to parse (see `elf::ElfError` for detail;
    /// the discriminant is folded in through `ElfParse`).
    BadElf,
    /// `rfork_thread` failed.
    RforkFailed,
    /// `wait4` for the exec-stop never arrived or returned an error.
    ExecStopFailed,
    /// NID resolve for one of libkernel's symbols failed.
    DynlibResolveFailed,
    /// `sys_dynlib_process_needed_and_relocate` inside the child failed.
    DynlibRelocateFailed,
    /// Breakpoint install / wait / restore failed at `entry + 58`.
    BreakpointFailed,
    /// An injected `mmap` for the payload image or the args page failed.
    AllocFailed,
    /// `kernel_mprotect` or injected `mprotect` failed.
    ProtectFailed,
    /// A `PT_IO` copy in or out failed.
    IoFailed,
    /// Setting up stdio (rdup+dup2+close for fds 0/1/2), or an extra
    /// descriptor pair beyond it (ITEM-048 #48.3), failed.
    StdioFailed,
    /// Setting the child's uid / cwd / environment / process name failed.
    PrepFailed,
    /// Building the overlapped kernel-rw socket pair failed.
    SocketsFailed,
    /// Setting up the kernel-rw pipe failed.
    PipeFailed,
    /// Final register-set + detach failed.
    DetachFailed,
}

/// The top-level entry point. See `super::mod::spawn` for the
/// user-facing signature; this one takes the already-vetted inputs.
///
/// Serialization: the caller (`crate::platform::process::spawn`) holds
/// the shared spawn gate (`crate::platform::child::SPAWN_LOCK` via
/// `try_spawn_guard`, ITEM-042) across this whole call. That gate is now
/// the one lock protecting both this file's static child stack
/// (`child::CHILD_STACK`) and `platform::child::spawn_builtin`'s
/// `CHILD_STACK`, and reading `SYSSVC_LOADED` under it closes the race
/// between `reboot`'s `with_children_blocked` and a concurrent spawn. No
/// private lock here: a second one would nest without benefit and risk
/// a lock-order mistake at a future edit.
pub fn do_spawn(
    elf: &[u8],
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    proc_name: &str,
    stdio: [c_int; 3],
    extra_fds: &[(c_int, c_int)],
) -> Result<libc::pid_t, SpawnError> {
    // ITEM-034 34.4a: running-clock segment timer for this whole function,
    // ahead of finish_spawn's own timer (which starts only after both of
    // do_spawn's own two steps below). 34.3 found ~237.5 ms/spawn (75%) of
    // case (d)'s cost unaccounted for by any finish_spawn segment -- this
    // times every do_spawn-internal candidate finish_spawn's instrumentation
    // never covered. Started here, at entry, so the ELF parse/extent-check
    // (step 0) is itself a named segment instead of silently excluded.
    let mut t = std::time::Instant::now();

    // 0. Parse and extent-check the ELF before we fork anything.
    let header = parse_header(elf).map_err(|_| SpawnError::BadElf)?;
    let (load_min, load_max) =
        image_extent(elf, &header, PAGE_SIZE).map_err(|_| SpawnError::BadElf)?;
    let base_size = (load_max - load_min) as usize;
    t = seg_mark("elf_parse", t);

    // 1. Fork the child.
    let pid = unsafe {
        rfork_thread(
            RFPROC | RFCFDG | RFMEM,
            child_stack_top(),
            child_body,
            core::ptr::null_mut(),
        )
    };
    if pid < 0 {
        return Err(SpawnError::RforkFailed);
    }
    t = seg_mark("rfork_thread_fork", t);

    // 2. Reap the exec-stop. (Any failure beyond this point kills the
    //    child before returning.)
    if wait_stopped(pid).is_none() {
        kill_and_reap_bounded(pid);
        return Err(SpawnError::ExecStopFailed);
    }
    let _ = seg_mark("wait_stopped_exec_reap", t);

    // The rest of the flow runs under a scope that kills the child on
    // any failure.
    let r = finish_spawn(
        pid, elf, &header, load_min, base_size, argv, env, cwd, proc_name, stdio, extra_fds,
    );
    match r {
        Ok(()) => Ok(pid),
        Err(e) => {
            // Try to detach with SIGKILL so the child is torn down.
            let _ = with_parent_elevated(|| unsafe {
                libc::ptrace(libc::PT_DETACH, pid, core::ptr::null_mut(), libc::SIGKILL)
            });
            kill_and_reap_bounded(pid);
            Err(e)
        }
    }
}

/// How long the error path tries to reap a SIGKILLed child (#41.6 F5).
const ERR_REAP_MS: u64 = 500;
/// Poll step for that bounded reap.
const ERR_REAP_STEP_MS: u64 = 10;

/// Error-path teardown: SIGKILL `pid`, then reap it with a bounded
/// `WNOHANG` poll, as `child::kill_and_reap` does (#41.6 F5). A blocking
/// `waitpid` here ran under `SPAWN_LOCK` with the caller's stdio slots
/// still open, so a child the kernel never let go would pin both and
/// block every later spawn. Past the bound the child is left for the
/// caller's own reaping (or stays a zombie); the lock is released.
fn kill_and_reap_bounded(pid: libc::pid_t) {
    // SAFETY: plain syscall.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let end = std::time::Instant::now() + std::time::Duration::from_millis(ERR_REAP_MS);
    loop {
        let mut status: c_int = 0;
        // SAFETY: plain syscall with a live out-param.
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        let eintr = w < 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR);
        // Reaped (w == pid) or nothing left to reap (w < 0, e.g. ECHILD).
        if (w != 0 && !eintr) || std::time::Instant::now() >= end {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(ERR_REAP_STEP_MS));
    }
}

/// ITEM-034 34.2: klog one line for the elapsed time since `last`, under
/// `label`, and return `now()` as the new mark -- a running-clock segment
/// timer for `finish_spawn`'s named phases. The `Instant` chain itself is
/// always kept (cheap, and callers rely on the returned mark); the klog
/// WRITE is gated behind `spawn-seg-timing-off` (34.4c: with that feature
/// on, this one write -- and `CapGuard::drop`'s below -- compile out, so
/// an uninstrumented build can re-check `spawn_to_running` (the driver's
/// own outer Instant pair, unaffected either way) without these writes'
/// own cost potentially inflating it.
fn seg_mark(label: &str, last: std::time::Instant) -> std::time::Instant {
    let now = std::time::Instant::now();
    if cfg!(not(feature = "spawn-seg-timing-off")) {
        ps5::klog::log(&format!(
            "procspawn case(d) seg={} us={}",
            label,
            now.duration_since(last).as_micros()
        ));
    }
    now
}

/// Everything after the exec-stop up to `PT_DETACH`. Factored out so
/// the error path above can kill the child uniformly.
#[allow(clippy::too_many_arguments)]
fn finish_spawn(
    pid: libc::pid_t,
    elf: &[u8],
    header: &super::elf::ElfHeader,
    load_min: u64,
    base_size: usize,
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    proc_name: &str,
    stdio: [c_int; 3],
    extra_fds: &[(c_int, c_int)],
) -> Result<(), SpawnError> {
    // ITEM-034 34.2: running-clock segment timer, started at the top of
    // this function (fork + exec-stop reap already happened in do_spawn,
    // before finish_spawn is called, so those two are not in this
    // breakdown -- see docs/records/loader-performance-34.md
    // for the live read once 34.3 runs this).
    let mut t = std::time::Instant::now();

    // 3. Resolve libkernel `getpid` in the child -> syscall-thunk addr.
    let getpid_addr = match resolve_nid(pid, NID_GETPID) {
        Some(a) => a,
        None => {
            dynlib_diag(&format!("getpid resolve_nid failed (child pid={pid})"));
            return Err(SpawnError::DynlibResolveFailed);
        }
    };
    let syscall_insn = (getpid_addr as i64 + SYSCALL_THUNK_INSIDE_GETPID as i64) as u64;
    t = seg_mark("dynlib_resolve_getpid", t);

    // 4. Run rtld's needed-and-relocate pass inside the child.
    let r = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: SYS_DYNLIB_PROCESS_NEEDED_AND_RELOCATE as u64,
            rdi: 0,
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        },
    )
    .ok_or(SpawnError::DynlibRelocateFailed)?;
    if r != 0 {
        return Err(SpawnError::DynlibRelocateFailed);
    }
    t = seg_mark("dynlib_relocate", t);

    // 4.5. Bump the libc heap ceiling IMMEDIATELY after the relocate
    //      syscall returns -- the same point where elfldr breaks at
    //      libkernel_entry+15 and calls elfldr_set_heap_size(-1). Run 12
    //      proved step 6.5 (after the entry+58 breakpoint) is too late:
    //      the arena stays 3 MiB there, while a reactor-elfldr-launched
    //      payload allocates 64 MiB. The libc sizes its arena in the
    //      window between the relocate return and main.
    bump_libc_heap(pid, syscall_insn)?;
    t = seg_mark("heap_bump", t);

    // 5. Breakpoint at entry + 58.
    //
    // Reads/writes at the breakpoint use `PT_READ_D` / `PT_WRITE_D`
    // (32-bit word, spec section 4.1), NOT `PT_IO`: on the 29.5 live
    // run, `PT_IO(PIOD_READ_D)` of a single byte at `entry+58` returned
    // EFAULT on every attempt (errno=14), while entry and offset were
    // correct (`0x400070`, `0x4000aa`). `PT_READ_D` is the request the
    // spec lists (section 8.2 also cites it for the pipe-fd readback).
    //
    // And the **child's** capability blob is elevated BEFORE the
    // breakpoint reads too, not only around the ELF-loading phase as
    // spec section 6 describes: on 13.60, with only the per-call parent
    // authid swap in effect, PT_READ_D at `entry+58` returns ENOMEM
    // (the kernel's VM lookup refuses the child-side read) on every
    // attempt. Elevating the child's caps first lets the read reach
    // the mapping. The same elevation then covers the ELF-loading
    // phase that would otherwise elevate again (a second call would
    // save the already-elevated blob as "original"), so this is done
    // ONCE here and restored at detach.
    //
    // Each failure branch below emits one klog line naming the branch
    // (B1..B7) with the decisive value, with errno captured INSIDE the
    // elevated window so `restore_parent`'s cred-set helpers cannot
    // clobber it before we observe it (29.5's pre-fix run misled with
    // EFAULT as the restore_parent-side mix).
    let saved_child_caps = elevate_child_caps(pid);
    t = seg_mark("authid_elevate", t);
    // ITEM-034 34.2: `CapGuard` brackets the whole authid-swap window --
    // the original Fix direction's "narrow the authid-swap window"
    // candidate -- from elevate (just above) to restore (its `Drop`,
    // which runs at every exit path of this function, success or `?`
    // early-return). Logs the window's total elapsed time and the
    // restore call's own cost separately.
    struct CapGuard<'a> {
        pid: libc::pid_t,
        caps: &'a super::authid::ChildCaps,
        elevated_at: std::time::Instant,
    }
    impl Drop for CapGuard<'_> {
        fn drop(&mut self) {
            let window_us = self.elevated_at.elapsed().as_micros();
            let t0 = std::time::Instant::now();
            restore_child_caps(self.pid, self.caps);
            let restore_us = t0.elapsed().as_micros();
            // 34.4c: this write (and the "procspawn bp probe" write below, found
            // by the --diff review) are per-spawn klog writes `seg_mark`'s
            // own cfg-gate (above) does not cover, since neither call is
            // through `seg_mark`. Same gate.
            if cfg!(not(feature = "spawn-seg-timing-off")) {
                ps5::klog::log(&format!(
                    "procspawn case(d) seg=authid_swap_window us={} seg=authid_restore us={}",
                    window_us, restore_us
                ));
            }
        }
    }
    let _cg = CapGuard { pid, caps: &saved_child_caps, elevated_at: std::time::Instant::now() };

    let entry = unsafe { ps5_sys::kernel_dynlib_entry_addr(pid, 0) };
    let mapbase = unsafe { ps5_sys::kernel_dynlib_mapbase_addr(pid, 0) };
    if entry == 0 {
        ps5::klog::log(&format!(
            "procspawn bp B1: entry==0 from kernel_dynlib_entry_addr(pid={},0) mapbase={:#x}",
            pid, mapbase as u64
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    // Spec section 3.2 provenance: `kernel_dynlib_entry_addr(pid, 0)`
    // returned `0x400070` on 13.60 and the breakpoint at `0x4000aa`
    // (`= 0x400070 + 58`) hit. The probe above confirmed that is a VA,
    // not a module-relative offset: on 13.60, `mapbase == 0x400000`
    // (ET_EXEC loaded at the FreeBSD default base) and `entry ==
    // 0x400070`, so `entry` already is the absolute VA. The composite
    // `mapbase + entry = 0x800070` falls outside the eboot's mapping,
    // was tried, and also EFAULT/ENOMEM'd.
    let bp_addr = (entry as i64 + BREAKPOINT_OFFSET_13_60 as i64) as u64;
    // Use the SDK's `kernel_proc_getchar` / `kernel_proc_setchar` byte
    // helpers for the breakpoint install, not `PT_READ_D` / `PT_IO`:
    // on 13.60, both ptrace memory primitives returned ENOMEM at
    // `entry+58` on every attempt, with and without the child's caps
    // elevated. The kernel-helper path reaches the mapping through a
    // different code path in the hypervisor-side kernel; it is listed
    // in `ps5/kernel.h` alongside the ptrace helpers the spec cites
    // and is used elsewhere in the clean module for small reads/
    // writes (e.g. `kernel_overlap_sockets` family).
    // `kernel_proc_getchar` returns the byte directly; the SDK does
    // not document an out-of-band failure signal, so we also probe
    // the aligned word via `kernel_proc_getint` for visibility.
    let probe_word = unsafe { ps5_sys::kernel_proc_getint(pid, (bp_addr & !0x3u64) as _) };
    let orig_byte = unsafe { ps5_sys::kernel_proc_getchar(pid, bp_addr as _) };
    // 34.4c (ask-claude.sh --diff review): this write runs unconditionally
    // on every spawn, success or not -- a 23rd always-on write inside the
    // spawn_to_running window the review found `seg_mark`'s own gate (above)
    // does not cover, since this call is direct, not through `seg_mark`.
    // Same gate.
    if cfg!(not(feature = "spawn-seg-timing-off")) {
        ps5::klog::log(&format!(
            "procspawn bp probe: pid={} entry={:#x} mapbase={:#x} bp_addr={:#x} word@aligned={:#x} orig_byte={:#x}",
            pid, entry as u64, mapbase as u64, bp_addr, probe_word, orig_byte
        ));
    }
    if orig_byte != CALL_REL32_OPCODE {
        // Spec section 3.2: should be `call rel32` = 0xe8 on 13.60.
        // A read that reaches an unmapped address typically reports 0
        // or 0xff; either way, that's a B3 fail and the probe word in
        // the previous line tells whether the helper even reached the
        // mapping.
        ps5::klog::log(&format!(
            "procspawn bp B3: orig_byte={:#x} expected={:#x} bp_addr={:#x} entry={:#x} probe_word={:#x}",
            orig_byte, CALL_REL32_OPCODE, bp_addr, entry as u64, probe_word
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    // Write 0xcc at the breakpoint byte.
    let set_rc = unsafe { ps5_sys::kernel_proc_setchar(pid, bp_addr as _, INT3_OPCODE as i8) };
    if set_rc != 0 {
        ps5::klog::log(&format!(
            "procspawn bp B4: kernel_proc_setchar INT3 failed bp_addr={:#x} rc={}",
            bp_addr, set_rc
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    // ITEM-034 34.2 (pi-deepseek review, 2026-11-30): split out from the
    // single "bp_probe_install_wait_restore" bracket a first pass bundled
    // -- this segment is only the kernel-helper calls above
    // (kernel_dynlib_entry_addr/mapbase_addr, kernel_proc_getint/getchar,
    // one kernel_proc_setchar), the per-byte burst the original Fix
    // direction's hypothesis actually meant.
    t = seg_mark("bp_probe_and_install", t);
    if !cont(pid, 0) {
        let e = unsafe { *libc::__error() };
        ps5::klog::log(&format!(
            "procspawn bp B5: PT_CONTINUE failed pid={} errno={}",
            pid, e
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    let bp_status = wait_stopped(pid);
    if bp_status.is_none() {
        let e = unsafe { *libc::__error() };
        ps5::klog::log(&format!(
            "procspawn bp B6: wait_stopped None pid={} errno={}",
            pid, e
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    // The PT_CONTINUE + wait_stopped round trip for the SIGTRAP: the
    // CHILD running its own code until the trap hits, not a kernel-helper
    // cost -- kept as its own segment so a live read can tell this apart
    // from the per-byte kernel helper calls on either side of it.
    t = seg_mark("bp_cont_and_wait_trap", t);
    let restore_rc = unsafe { ps5_sys::kernel_proc_setchar(pid, bp_addr as _, orig_byte as i8) };
    if restore_rc != 0 {
        ps5::klog::log(&format!(
            "procspawn bp B7: kernel_proc_setchar restore failed bp_addr={:#x} orig={:#x} rc={} status={:#x}",
            bp_addr, orig_byte, restore_rc, bp_status.unwrap_or(0) as u32
        ));
        return Err(SpawnError::BreakpointFailed);
    }
    t = seg_mark("bp_restore", t);

    // 6. Child caps are already elevated from before step 5 (see the
    // comment there); the `_cg` drop guard above runs at detach and
    // restores the saved pre-step-5 blob.

    // 6.5. (Bump moved to step 4.5 -- Run 12 proved step 6.5 is still
    //      too late.)

    // 7. Allocate the payload image in the child.
    let base_addr = inject_mmap(pid, syscall_insn, 0, base_size)?;

    // 7.5. The caller's argv, in a scratch page private to the child. The
    //      page is allocated before the image copy because the patch of
    //      the image's crt1 call sequence (step 8) needs its address.
    let argv_scratch = inject_mmap(pid, syscall_insn, 0, PAGE_SIZE)?;
    let argv_buf = match super::argv_hijack::build_argv_buffer(argv_scratch, argv, PAGE_SIZE) {
        Ok(b) => b,
        Err(e) => {
            ps5::klog::log(&format!(
                "procspawn argv: build_argv_buffer err={:?} argc={}",
                e,
                argv.len()
            ));
            return Err(SpawnError::PrepFailed);
        }
    };

    // 8. Build the mirror image parent-side and PT_IO it in.
    //    `base_size` can exceed the libc heap's ceiling
    //    (coreutils.elf: base_size ~3.7 MiB; sh.elf: ~6.1 MiB), so
    //    the mirror must not live on the libc heap -- same reason
    //    the ELF-read buffer must not (ITEM-057 3c). Backed by an
    //    anonymous RW mmap; munmaps on every exit path via RAII.
    let mut mirror = match super::mmap_elf::MmapAnon::new(base_size) {
        Ok(m) => m,
        Err(e) => {
            ps5::klog::log(&format!(
                "procspawn elf: mirror mmap failed err={:?} base_size={}",
                e, base_size
            ));
            return Err(SpawnError::IoFailed);
        }
    };
    if let Err(e) = apply_image(elf, header, load_min, mirror.as_mut_bytes(), base_addr) {
        ps5::klog::log(&format!(
            "procspawn elf: apply_image failed err={:?} base_addr={:#x} base_size={} load_min={:#x}",
            e, base_addr, base_size, load_min
        ));
        return Err(SpawnError::BadElf);
    }
    // 8.5. Deliver the caller's argv by rewriting the image's OWN crt1
    //      `getargc`/`getargv` call sequence in the mirror (#240): no
    //      library text is written, so no other process sees it. An image
    //      without the SDK v0.45 signature keeps its crt's argv.
    match super::argv_hijack::patch_crt1_argv(
        mirror.as_mut_bytes(),
        argv.len() as u32,
        argv_buf.argv_ptr_addr,
    ) {
        super::argv_hijack::PatchOutcome::Patched(_) => {}
        other => ps5::klog::log(&format!(
            "procspawn argv: crt1 signature {:?}; the child keeps its crt's argv",
            other
        )),
    }
    if !write_bytes(pid, base_addr, mirror.as_bytes()) {
        return Err(SpawnError::IoFailed);
    }
    drop(mirror);
    if !write_bytes(pid, argv_scratch, &argv_buf.bytes) {
        return Err(SpawnError::IoFailed);
    }
    t = seg_mark("elf_image_alloc_and_copy", t);

    // 9. Apply protections per PT_LOAD. PROT_EXEC must go through
    //    kernel_mprotect (userland mprotect refuses it on 13.60).
    let segs_iter = match load_segments(elf, header) {
        Ok(it) => it,
        Err(e) => {
            ps5::klog::log(&format!(
                "procspawn elf: load_segments failed err={:?}",
                e
            ));
            return Err(SpawnError::BadElf);
        }
    };
    for seg in segs_iter {
        let seg = match seg {
            Ok(s) => s,
            Err(e) => {
                ps5::klog::log(&format!(
                    "procspawn elf: segment iter failed err={:?}",
                    e
                ));
                return Err(SpawnError::BadElf);
            }
        };
        if seg.p_memsz == 0 {
            continue;
        }
        let addr = base_addr + (seg.p_vaddr - load_min);
        let len = round_up_page(seg.p_memsz as usize);
        let prot = prot_from_pflags(seg.p_flags);
        apply_prot(pid, syscall_insn, addr, len, prot, seg.p_flags & super::elf::PF_X != 0)?;
    }
    t = seg_mark("elf_protect_segments", t);

    // 10. Allocate the args page in the child.
    let args_page_addr = inject_mmap(pid, syscall_insn, 0, PAGE_SIZE)?;
    t = seg_mark("args_page_alloc", t);

    // Build the args page parent-side.
    let mut args_page = vec![0u8; PAGE_SIZE];

    // 10a. The pipe (kernel-rw). Injected into the child as a libkernel
    //      function call -- spec section 8.2.
    let pipe_entry = match resolve_nid(pid, NID_PIPE) {
        Some(a) => a,
        None => {
            dynlib_diag(&format!("pipe resolve_nid failed (child pid={pid})"));
            return Err(SpawnError::DynlibResolveFailed);
        }
    };
    // The pipe() libkernel call writes two ints into a buffer we pass
    // in `rdi`. We point `rdi` at args_page + ARGS_PIPE_BLOCK (child-side).
    let pipe_buf_addr = args_page_addr + ARGS_PIPE_BLOCK as u64;
    let pipe_ret = rpc_func(
        pid,
        pipe_entry,
        &FuncArgs {
            rdi: pipe_buf_addr,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            r8: 0,
            r9: 0,
        },
    )
    .ok_or(SpawnError::PipeFailed)?;
    // #41.5 (audit F6): the call's own result counts, not just the
    // ptrace round trip. `pipe` is an `int` function returning 0 or -1
    // (pipe(2)), so only the low 32 bits of `rax` are its value.
    if pipe_ret as u32 as i32 != 0 {
        ps5::klog::log(&format!(
            "procspawn: child pipe() failed pid={} ret={:#x}",
            pid, pipe_ret
        ));
        return Err(SpawnError::PipeFailed);
    }
    // Read back the two fds (for both the args page mirror and later use).
    let mut pipe_fds = [0u8; 8];
    if !read_bytes(pid, pipe_buf_addr, &mut pipe_fds) {
        return Err(SpawnError::PipeFailed);
    }
    let pipe0 = i32::from_le_bytes([pipe_fds[0], pipe_fds[1], pipe_fds[2], pipe_fds[3]]);
    let pipe1 = i32::from_le_bytes([pipe_fds[4], pipe_fds[5], pipe_fds[6], pipe_fds[7]]);
    // Two distinct, valid descriptors, or the payload gets bogus ones
    // (the args page starts zeroed, so an unwritten buffer reads 0, 0).
    if pipe0 < 0 || pipe1 < 0 || pipe0 == pipe1 {
        ps5::klog::log(&format!(
            "procspawn: child pipe() gave bad fds pid={} fds={},{}",
            pid, pipe0, pipe1
        ));
        return Err(SpawnError::PipeFailed);
    }
    write_pipe_fds(&mut args_page, pipe0, pipe1);
    t = seg_mark("pipe_setup", t);

    // 10b. The overlapped sockets (kernel-rw socket pair). Spec section
    //      8.1 names the exact byte layout.
    let master = inject_syscall(
        pid,
        syscall_insn,
        SYS_SOCKET as u64,
        libc::AF_INET6 as u64,
        libc::SOCK_DGRAM as u64,
        libc::IPPROTO_UDP as u64,
        0,
        0,
        0,
    )? as i32;
    let victim = inject_syscall(
        pid,
        syscall_insn,
        SYS_SOCKET as u64,
        libc::AF_INET6 as u64,
        libc::SOCK_DGRAM as u64,
        libc::IPPROTO_UDP as u64,
        0,
        0,
        0,
    )? as i32;
    // #41.5 (audit F6): test both socket() results, as the other
    // injected syscalls here are tested (`< 0` is a failure), before
    // either fd reaches setsockopt or the payload's args page.
    if master < 0 || victim < 0 {
        ps5::klog::log(&format!(
            "procspawn: child socket() failed pid={} master={} victim={}",
            pid, master, victim
        ));
        return Err(SpawnError::SocketsFailed);
    }
    // Use the shared 24-byte scratch at the sock block.
    let mut cmsg_buf = [0u8; SHARED_BUF_LEN];
    fill_master_cmsg(&mut cmsg_buf);
    let scratch_addr = args_page_addr + ARGS_SOCK_BLOCK as u64 + 0x20;
    if !write_bytes(pid, scratch_addr, &cmsg_buf) {
        return Err(SpawnError::SocketsFailed);
    }
    if inject_syscall(
        pid,
        syscall_insn,
        SYS_SETSOCKOPT as u64,
        master as u64,
        IPPROTO_IPV6 as u64,
        IPV6_2292PKTOPTIONS as u64,
        scratch_addr,
        MASTER_CMSG_LEN as u64,
        0,
    )? != 0
    {
        return Err(SpawnError::SocketsFailed);
    }
    fill_victim_cmsg(&mut cmsg_buf);
    if !write_bytes(pid, scratch_addr, &cmsg_buf[..VICTIM_CMSG_LEN]) {
        return Err(SpawnError::SocketsFailed);
    }
    if inject_syscall(
        pid,
        syscall_insn,
        SYS_SETSOCKOPT as u64,
        victim as u64,
        IPPROTO_IPV6 as u64,
        IPV6_PKTINFO as u64,
        scratch_addr,
        VICTIM_CMSG_LEN as u64,
        0,
    )? != 0
    {
        return Err(SpawnError::SocketsFailed);
    }
    if unsafe { ps5_sys::kernel_overlap_sockets(pid, master, victim) } != 0 {
        return Err(SpawnError::SocketsFailed);
    }
    write_rwpair_fds(&mut args_page, master, victim);
    t = seg_mark("sockets_setup", t);

    // 10c. kpipe_addr: kernel-side address of the pipe's file structure.
    let kpipe_addr = unsafe { ps5_sys::kernel_get_proc_file(pid, pipe0) };

    // 10d. kdata_base propagated from our own payload_args.
    let kdata_base = unsafe { ps5_sys::KERNEL_ADDRESS_DATA_BASE } as u64;

    // 10e. The six `payload_args` fields.
    let args_layout = ArgsLayout {
        syscall_thunk: getpid_addr,
        rwpipe_ptr: args_page_addr + ARGS_PIPE_BLOCK as u64,
        rwpair_ptr: args_page_addr + ARGS_SOCK_BLOCK as u64,
        kpipe_addr: kpipe_addr as u64,
        kdata_base,
        payload_out_ptr: args_page_addr + ARGS_PAYLOAD_OUT as u64,
    };
    write_payload_args(&mut args_page, &args_layout);
    clear_payload_out(&mut args_page);

    // Copy the args page to the child.
    if !write_bytes(pid, args_page_addr, &args_page) {
        return Err(SpawnError::IoFailed);
    }
    t = seg_mark("kpipe_addr_and_args_write", t);

    // 11. Install stdio: exactly fds 0/1/2 (NEVER fd 3). Spec section 9.
    setup_stdio(pid, syscall_insn, stdio)?;
    t = seg_mark("stdio_setup", t);

    // 11.5. Install any extra (child_fd, parent_fd) pairs beyond the
    //       stdio triple (ITEM-048 #48.3, spec section 9.1 mechanism
    //       (i)). Empty for every call site except `spawn_with_extra_fds`
    //       (and, through it, `process.rs`'s `spawn_ps5` once a caller's
    //       `Command::extra_fds` is non-empty). Whether any number above
    //       2 actually survives past this point is answered in
    //       `docs/records/extra-descriptors-48.md` ("Extra descriptors
    //       (#48.4)"): the proven-safe set is {10, 1023}; fds 3 and 5
    //       crash the hijack vehicle; fd 4 is broken two ways at two call
    //       sites -- #48.4's spawn installs it without ever delivering
    //       data to the child, and #136's spawn (this call site) hangs
    //       permanently in `prep_child_identity`'s `rpc_func` setenv call
    //       and never reaches `identity_prep`
    //       (`docs/records/emulated-pty-107.md` "136.4"/"136.5"). Neither
    //       root cause is explained (see ITEM-139); psshd's own
    //       `CONTROL_FD` (src/main.rs) is 10, not 4, because of this. A
    //       successful install here is necessary, not sufficient.
    // The seg_mark is INSIDE this guard (ask-claude.sh --diff review,
    // 2026-12-01): every existing call site passes an empty extra_fds,
    // and an unconditional mark here would add a new seg= token to
    // every spawn's klog output -- changing the fixed per-spawn segment
    // count tools/fork-probe/extract-34-3-segments.py's own extractor
    // assumes (34.4a: "a real case (d) spawn is 26 seg= tokens"), not
    // just adding dead weight to cases a-g's own klog.
    //
    // `log_xfd` (ITEM-136 #136.1): the same `extra_fds` non-empty guard,
    // reused below to gate the `procspawn xfd ...` instrumentation lines
    // around `kernel_set_ucred_uid` and inside `prep_child_identity` --
    // never a `seg=` token, so extract-34-3-segments.py's 26-token count
    // for a plain case (d) spawn (no extra fds) is unchanged.
    let log_xfd = !extra_fds.is_empty();
    if log_xfd {
        install_extra_fds(pid, syscall_insn, extra_fds)?;
        t = seg_mark("extra_fds_setup", t);
    }

    // 12. Root uid.
    if log_xfd {
        ps5::klog::log(&format!("procspawn xfd ucred_uid before pid={}", pid));
    }
    let _ = unsafe { ps5_sys::kernel_set_ucred_uid(pid, 0) };
    if log_xfd {
        ps5::klog::log(&format!("procspawn xfd ucred_uid after pid={}", pid));
    }

    // 13. Set process name, environment, cwd via injected syscalls.
    //     Environment and cwd need backing pages in the child; we
    //     allocate one scratch page and write the bytes we need into it.
    prep_child_identity(pid, syscall_insn, argv, env, cwd, proc_name, log_xfd, bp_addr)?;
    t = seg_mark("identity_prep", t);

    // 14. (Bump moved to step 6.5 -- Run 11 proved it must run before
    //      the image/args/stdio work, as elfldr does.)

    // 15. Build the SysV-AMD64 initial-stack image (spec section 7.5).
    //     Env already reaches the payload through the rtld-exported
    //     `environ` write in `prep_child_identity`; argv now reaches
    //     the payload through the crt1 patch of step 8.5.
    //     Step 15 still sets up the SysV ret slot and `rsp` alignment
    //     so a non-SDK crt1 compiled against the same payload ABI
    //     remains well-formed. Then set rip to the payload entry, rdi
    //     to the args-page address, rsp into the new stack image, and
    //     PT_DETACH.
    //     ITEM-245: the image is the top page of a real stack with a
    //     guard page at its low end. A lone page had no room below `rsp`,
    //     so every spawned ELF ran in the mappings under it.
    let stack = StackRegion { base: inject_mmap(pid, syscall_insn, 0, StackRegion::MAP_LEN)? };
    apply_prot(pid, syscall_insn, stack.base, MAIN_STACK_GUARD, libc::PROT_NONE, false)?;
    let stack_page = stack.image_addr();
    // Same 34.4c gate as `seg_mark`: a per-spawn write.
    if cfg!(not(feature = "spawn-seg-timing-off")) {
        ps5::klog::log(&format!(
            "procspawn stack: pid={} guard={:#x} low={:#x} top={:#x}",
            pid,
            stack.base,
            stack.base + MAIN_STACK_GUARD as u64,
            stack_page
        ));
    }
    let mut regs = match getregs(pid) {
        Some(r) => r,
        None => {
            let e = unsafe { *libc::__error() };
            ps5::klog::log(&format!(
                "procspawn detach D1: getregs failed pid={} errno={}",
                pid, e
            ));
            return Err(SpawnError::DetachFailed);
        }
    };
    let cur_rip = get_u64(&regs, REG_OFF_RIP);
    let image = match build_initial_stack_image(stack_page, cur_rip, argv, PAGE_SIZE) {
        Ok(i) => i,
        Err(e) => {
            ps5::klog::log(&format!(
                "procspawn stack: build_initial_stack_image failed err={:?} argc={} argv_total_bytes={}",
                e,
                argv.len(),
                argv.iter().map(|a| a.len() + 1).sum::<usize>()
            ));
            return Err(match e {
                InitStackError::TooManyArgs | InitStackError::EmbeddedNul => {
                    SpawnError::PrepFailed
                }
                InitStackError::Overflow => SpawnError::PrepFailed,
            });
        }
    };
    if !write_bytes(pid, stack_page, &image.bytes) {
        return Err(SpawnError::IoFailed);
    }
    let entry_rip = base_addr + header.e_entry;
    set_u64(&mut regs, REG_OFF_RIP, entry_rip);
    set_u64(&mut regs, REG_OFF_RDI, args_page_addr);
    set_u64(&mut regs, REG_OFF_RSP, image.rsp_addr);
    if !setregs(pid, &regs) {
        let e = unsafe { *libc::__error() };
        ps5::klog::log(&format!(
            "procspawn detach D2: setregs failed pid={} rip={:#x} rdi={:#x} rsp={:#x} errno={}",
            pid, entry_rip, args_page_addr, image.rsp_addr, e
        ));
        return Err(SpawnError::DetachFailed);
    }

    // Spec section 10 defensive workaround retired here (#35, 2026-11-20):
    // the GPL-port parent-SIGSEGV heisenbug did not reproduce on the
    // clean build across the #32 follow-up matrix runs, and the
    // post-retirement live matrix on 13.60 re-confirmed that (see
    // `docs/spawn-mechanism.md` section 10 and
    // `docs/clean-room/spawn-acceptance.md` #32 follow-up #7). If it
    // ever returns, a new workaround is a separate item -- do not
    // revive this one blindly.

    t = seg_mark("stack_build_and_regs", t);

    if !detach(pid, 0) {
        let e = unsafe { *libc::__error() };
        ps5::klog::log(&format!(
            "procspawn detach D3: PT_DETACH failed pid={} errno={}",
            pid, e
        ));
        return Err(SpawnError::DetachFailed);
    }
    let _ = seg_mark("detach", t);
    Ok(())
}

// --- helpers ---------------------------------------------------------

/// Resolve `nid` against the child's libkernel. Spec section 4.3: prefer
/// handle `0x1`, fall back to `0x2001`.
/// Write one self-describing line about a dynlib resolve failure to a
/// file under /data/psshd (klog on 3232 is unreliable, #62), plus a klog
/// line. Used while diagnosing the fork-server externals failure (#64.13).
pub(crate) fn dynlib_diag(msg: &str) {
    use std::io::Write as _;
    let line = format!("pid={} {}", unsafe { libc::getpid() }, msg);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/data/psshd/forkd-dynlib.txt")
    {
        let _ = writeln!(f, "{line}");
    }
    ps5::klog::log(&format!("forkd-dynlib: {line}"));
}

fn resolve_nid(pid: libc::pid_t, nid: &[u8]) -> Option<u64> {
    for handle in [0x1u32, DYNLIB_HANDLE_FALLBACK] {
        let addr = unsafe {
            ps5_sys::kernel_dynlib_resolve(pid, handle, nid.as_ptr() as *const _)
        };
        if addr != 0 {
            return Some(addr as u64);
        }
    }
    None
}

/// Resolve `sym` (a plain symbol name, not a NID) against a specific
/// loaded library in the child, looked up by sprx basename. Returns the
/// symbol's address, or `None`. `basename` and `sym` must be
/// NUL-terminated.
fn dlsym_in_lib(
    pid: libc::pid_t,
    basename_nul: &[u8],
    sym_nul: &[u8],
) -> Option<u64> {
    let mut handle: u32 = 0;
    let rc = unsafe {
        ps5_sys::kernel_dynlib_handle(
            pid,
            basename_nul.as_ptr() as *const _,
            &mut handle as *mut u32,
        )
    };
    if rc != 0 || handle == 0 {
        return None;
    }
    let addr = unsafe {
        ps5_sys::kernel_dynlib_dlsym(pid, handle, sym_nul.as_ptr() as *const _)
    };
    if addr <= 0 {
        None
    } else {
        Some(addr as u64)
    }
}

/// Inject an `mmap(0, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0)`.
fn inject_mmap(
    pid: libc::pid_t,
    syscall_insn: u64,
    addr: u64,
    len: usize,
) -> Result<u64, SpawnError> {
    let r = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: SYS_MMAP as u64,
            rdi: addr,
            rsi: len as u64,
            rdx: (libc::PROT_READ | libc::PROT_WRITE) as u64,
            r10: (libc::MAP_PRIVATE | libc::MAP_ANON) as u64,
            r8: (-1_i64) as u64,
            r9: 0,
        },
    )
    .ok_or(SpawnError::AllocFailed)?;
    if r < 0 || r == libc::MAP_FAILED as i64 {
        return Err(SpawnError::AllocFailed);
    }
    Ok(r as u64)
}

/// Inject a general six-argument syscall.
#[allow(clippy::too_many_arguments)]
fn inject_syscall(
    pid: libc::pid_t,
    syscall_insn: u64,
    nr: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    r10: u64,
    r8: u64,
    r9: u64,
) -> Result<i64, SpawnError> {
    rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr,
            rdi,
            rsi,
            rdx,
            r10,
            r8,
            r9,
        },
    )
    .ok_or(SpawnError::PrepFailed)
}

/// Apply protection to one `PT_LOAD` segment. PROT_EXEC pages go
/// through `kernel_mprotect` (spec section 7.3); other pages go through
/// an injected userspace `mprotect`.
fn apply_prot(
    pid: libc::pid_t,
    syscall_insn: u64,
    addr: u64,
    len: usize,
    prot: i32,
    is_x: bool,
) -> Result<(), SpawnError> {
    if is_x {
        let r = unsafe {
            ps5_sys::kernel_mprotect(pid, addr as _, len as _, prot as _)
        };
        if r != 0 {
            return Err(SpawnError::ProtectFailed);
        }
    } else {
        let r = rpc_syscall(
            pid,
            syscall_insn,
            &SyscallArgs {
                nr: SYS_MPROTECT as u64,
                rdi: addr,
                rsi: len as u64,
                rdx: prot as u64,
                r10: 0,
                r8: 0,
                r9: 0,
            },
        )
        .ok_or(SpawnError::ProtectFailed)?;
        if r != 0 {
            return Err(SpawnError::ProtectFailed);
        }
    }
    Ok(())
}

/// Install exactly three fds (0/1/2) in the child. Never a fourth: spec
/// section 9 bisects fd-3 setup as the trigger of a child SIGILL.
fn setup_stdio(
    pid: libc::pid_t,
    syscall_insn: u64,
    parent_fds: [c_int; 3],
) -> Result<(), SpawnError> {
    let parent_pid = unsafe { libc::getpid() };
    for (target, fd) in parent_fds.iter().enumerate() {
        install_one_fd(pid, syscall_insn, parent_pid, target as c_int, *fd, false)?;
    }
    Ok(())
}

/// Install extra (child_fd, parent_fd) pairs beyond the stdio triple
/// (ITEM-048 #48.3, spec section 9.1 mechanism (i)). Runs AFTER
/// `setup_stdio` so every existing caller's 0/1/2 install is unchanged
/// when `extra` is empty. Callers above this layer
/// (`process.rs`'s `validate_extra_fds`) already reject a `child_fd <=
/// 2` or a duplicate `child_fd`; this function trusts its input and
/// does not re-check those bounds.
fn install_extra_fds(
    pid: libc::pid_t,
    syscall_insn: u64,
    extra: &[(c_int, c_int)],
) -> Result<(), SpawnError> {
    let parent_pid = unsafe { libc::getpid() };
    for &(target, fd) in extra {
        install_one_fd(pid, syscall_insn, parent_pid, target, fd, true)?;
    }
    Ok(())
}

/// The shared per-fd install (spec section 9, steps 1-3): `rdup(
/// parent_pid, fd)` into the child; if the returned fd is not already
/// `target`, `close(target)` then `dup2(returned, target)` then
/// `close(returned)`. Shared by `setup_stdio` (targets 0/1/2) and
/// `install_extra_fds` (ITEM-048 #48.3, targets above 2) because the
/// install mechanism is identical -- only the caller decides which fd
/// numbers to run it for, and for which numbers above 2 that is safe is
/// exactly #48.4's open question (spec section 9.1).
///
/// `log_xfd` (ITEM-136 #136.1): true only for an `install_extra_fds`
/// call (never for `setup_stdio`'s 0/1/2 install), so the `procspawn
/// xfd install ...` line below is emitted under the same condition as
/// the existing `extra_fds_setup` seg_mark -- `extra_fds` non-empty --
/// without a second, duplicated check of that slice here.
fn install_one_fd(
    pid: libc::pid_t,
    syscall_insn: u64,
    parent_pid: libc::pid_t,
    target: c_int,
    fd: c_int,
    log_xfd: bool,
) -> Result<(), SpawnError> {
    let returned = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: super::constants::SYS_RDUP as u64,
            rdi: parent_pid as u64,
            rsi: fd as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        },
    )
    .ok_or(SpawnError::StdioFailed)?;
    if returned < 0 {
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd install target={} fd={} rdup={} branch=rdup_failed",
                target, fd, returned
            ));
        }
        return Err(SpawnError::StdioFailed);
    }
    if returned as i32 == target {
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd install target={} fd={} rdup={} branch=already",
                target, fd, returned
            ));
        }
        return Ok(());
    }
    // close(target); dup2(returned, target); close(returned).
    let _ = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: SYS_CLOSE as u64,
            rdi: target as u64,
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        },
    );
    let dup2_rc = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: SYS_DUP2 as u64,
            rdi: returned as u64,
            rsi: target as u64,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        },
    )
    .ok_or(SpawnError::StdioFailed)?;
    if log_xfd {
        ps5::klog::log(&format!(
            "procspawn xfd install target={} fd={} rdup={} branch=dup2 dup2_rc={}",
            target, fd, returned, dup2_rc
        ));
    }
    if dup2_rc < 0 {
        return Err(SpawnError::StdioFailed);
    }
    let _ = rpc_syscall(
        pid,
        syscall_insn,
        &SyscallArgs {
            nr: SYS_CLOSE as u64,
            rdi: returned as u64,
            rsi: 0,
            rdx: 0,
            r10: 0,
            r8: 0,
            r9: 0,
        },
    );
    Ok(())
}

/// Install argv, env, cwd and the process name in the child. Allocates
/// one scratch page in the child for the backing bytes; writes the C
/// strings through PT_IO; injects `chdir` and `thr_set_name`; writes the
/// `environ` pointer the rtld exports.
///
/// `log_xfd` (ITEM-136 #136.1): passed in from `finish_spawn`'s own
/// `extra_fds.is_empty()` check rather than re-derived here, so this
/// function stays agnostic of `extra_fds` -- it gates a `procspawn xfd
/// identity ...` line before and after each step below, under the same
/// condition as the `extra_fds_setup` seg_mark.
#[allow(clippy::too_many_arguments)]
fn prep_child_identity(
    pid: libc::pid_t,
    syscall_insn: u64,
    argv: &[&str],
    env: &[&str],
    cwd: &str,
    proc_name: &str,
    log_xfd: bool,
    bp_addr: u64,
) -> Result<(), SpawnError> {
    // Allocate one page for scratch strings.
    if log_xfd {
        ps5::klog::log(&format!("procspawn xfd identity inject_mmap before pid={}", pid));
    }
    let scratch = inject_mmap(pid, syscall_insn, 0, PAGE_SIZE)?;
    if log_xfd {
        ps5::klog::log(&format!(
            "procspawn xfd identity inject_mmap after pid={} scratch={:#x}",
            pid, scratch
        ));
    }

    // chdir(cwd).
    if !cwd.is_empty() {
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity chdir before pid={} cwd={}",
                pid, cwd
            ));
        }
        let mut buf = Vec::with_capacity(cwd.len() + 1);
        buf.extend_from_slice(cwd.as_bytes());
        buf.push(0);
        if !write_bytes(pid, scratch, &buf) {
            return Err(SpawnError::PrepFailed);
        }
        let r = rpc_syscall(
            pid,
            syscall_insn,
            &SyscallArgs {
                nr: SYS_CHDIR as u64,
                rdi: scratch,
                rsi: 0,
                rdx: 0,
                r10: 0,
                r8: 0,
                r9: 0,
            },
        )
        .ok_or(SpawnError::PrepFailed)?;
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity chdir after pid={} rc={:#x}",
                pid, r
            ));
        }
        // #30: the clean loader's chdir takes (live, 2026-11-19: the
        // child reads back the requested cwd). A non-zero return is
        // logged, not fatal, as before.
        if r != 0 {
            ps5::klog::log(&format!(
                "procspawn: child chdir failed pid={} cwd={} rc={:#x}",
                pid, cwd, r
            ));
        }
    }

    // thr_set_name (process-name slot).
    if !proc_name.is_empty() {
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity thr_set_name before pid={}",
                pid
            ));
        }
        let mut name = Vec::with_capacity(proc_name.len() + 1);
        name.extend_from_slice(proc_name.as_bytes());
        name.push(0);
        if !write_bytes(pid, scratch, &name) {
            return Err(SpawnError::PrepFailed);
        }
        let _ = rpc_syscall(
            pid,
            syscall_insn,
            &SyscallArgs {
                nr: SYS_THR_SET_NAME as u64,
                rdi: (-1_i64) as u64,
                rsi: scratch,
                rdx: 0,
                r10: 0,
                r8: 0,
                r9: 0,
            },
        );
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity thr_set_name after pid={}",
                pid
            ));
        }
    }

    // environ: write env strings end-to-end into scratch, build a
    // vector of char* pointers at the end. Note we rebuild scratch
    // layout here; a real payload shares with chdir+name because they
    // happen earlier. Keep the environment at `scratch + env_off`.
    //
    // For simplicity (and bounded size), require env to fit in half a
    // page and pointer table in the other half.
    let mut env_buf = Vec::<u8>::new();
    let mut offsets = Vec::<u64>::new();
    for e in env {
        offsets.push(env_buf.len() as u64);
        env_buf.extend_from_slice(e.as_bytes());
        env_buf.push(0);
    }
    if !env_buf.is_empty() {
        // #52.6 (2026-11-20, third attempt): the previous mechanism wrote
        // `envp_addr` into libkernel's `environ` (the only exported copy
        // by NID / by name across libkernel_sys, libkernel_web and
        // libSceLibcInternal, per the live probe logged in
        // `docs/records/exec-crash-52.md` "#52.6 probe"). libSceLibcInternal.sprx's
        // own `environ` is private (NID lookup returned None, dlsym by
        // `environ`/`__environ`/`_environ` all returned None), and
        // Rust's `std::sys::env::unix::getenv` binds to
        // libSceLibcInternal.sprx::getenv -- which reads that private
        // copy, not the libkernel one the previous write touched. Fix:
        // call libSceLibcInternal.sprx::setenv in the child via
        // `rpc_func` once per env var, which routes through libc's own
        // machinery and sets up the private `environ` correctly. Falls
        // back to the libkernel write only if `setenv` cannot be
        // resolved (so a loader-parented regression stays identical to
        // before).
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity setenv_dlsym before pid={}",
                pid
            ));
        }
        let setenv_entry =
            dlsym_in_lib(pid, b"libSceLibcInternal.sprx\0", b"setenv\0");
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity setenv_dlsym after pid={} found={}",
                pid,
                setenv_entry.is_some()
            ));
        }
        if let Some(setenv_addr) = setenv_entry {
            // Build a NUL-pair layout in scratch: for each "KEY=VALUE",
            // write "KEY\0VALUE\0" with the '=' replaced by '\0'.
            // Record the offsets so we can pass pointers to setenv.
            let mut buf = Vec::<u8>::new();
            let mut pairs = Vec::<(u64, u64)>::new();
            for e in env {
                let bytes = e.as_bytes();
                let eq = match bytes.iter().position(|&b| b == b'=') {
                    Some(i) => i,
                    None => continue, // malformed "KEY" with no '='
                };
                let name_off = buf.len() as u64;
                buf.extend_from_slice(&bytes[..eq]);
                buf.push(0);
                let val_off = buf.len() as u64;
                buf.extend_from_slice(&bytes[eq + 1..]);
                buf.push(0);
                pairs.push((name_off, val_off));
            }
            if buf.len() < PAGE_SIZE {
                if !write_bytes(pid, scratch, &buf) {
                    return Err(SpawnError::PrepFailed);
                }
                // ITEM-164: run each `setenv` to a return trap at the
                // step-5 breakpoint byte instead of single-stepping it
                // (`rpc_trap.rs`). The `int3` goes back in ONCE for the
                // whole loop and comes out after it; a failure to place
                // it keeps the single-step path for every call.
                let fast = unsafe {
                    ps5_sys::kernel_proc_setchar(pid, bp_addr as _, INT3_OPCODE as i8)
                } == 0;
                let loop_t0 = std::time::Instant::now();
                let mut fast_calls = 0usize;
                let res = setenv_loop(pid, setenv_addr, scratch, &pairs, bp_addr, fast, log_xfd, &mut fast_calls);
                if fast {
                    // The original byte is `call rel32`: step 5's B3 check
                    // refused the spawn otherwise.
                    let restore_rc = unsafe {
                        ps5_sys::kernel_proc_setchar(pid, bp_addr as _, CALL_REL32_OPCODE as i8)
                    };
                    if restore_rc != 0 {
                        ps5::klog::log(&format!(
                            "procspawn env: trap byte restore failed pid={} bp_addr={:#x} rc={}",
                            pid, bp_addr, restore_rc
                        ));
                        return Err(SpawnError::PrepFailed);
                    }
                }
                // Same 34.4c gate as `seg_mark`: a per-spawn write.
                if cfg!(not(feature = "spawn-seg-timing-off")) {
                    ps5::klog::log(&format!(
                        "procspawn env setenv pid={} n={} trap_calls={} us={}",
                        pid,
                        pairs.len(),
                        fast_calls,
                        loop_t0.elapsed().as_micros()
                    ));
                }
                res?;
            } else {
                ps5::klog::log(&format!(
                    "procspawn env: setenv buffer too large ({} bytes), pid={}",
                    buf.len(),
                    pid
                ));
            }
        } else if env_buf.len() < PAGE_SIZE / 2 {
            // Fallback: no setenv -- fall back to the pre-#52.6 envp
            // table + `environ` variable write (libkernel only).
            if log_xfd {
                ps5::klog::log(&format!(
                    "procspawn xfd identity environ_fallback before pid={}",
                    pid
                ));
            }
            while env_buf.len() % 8 != 0 {
                env_buf.push(0);
            }
            let ptr_table_off = env_buf.len();
            for off in &offsets {
                let addr = scratch + off;
                env_buf.extend_from_slice(&addr.to_le_bytes());
            }
            env_buf.extend_from_slice(&0u64.to_le_bytes());
            if !write_bytes(pid, scratch, &env_buf) {
                return Err(SpawnError::PrepFailed);
            }
            let environ_addr_opt = resolve_nid(pid, NID_ENVIRON);
            if let Some(environ_addr) = environ_addr_opt {
                let envp_addr = scratch + ptr_table_off as u64;
                if !write_bytes(pid, environ_addr, &envp_addr.to_le_bytes())
                {
                    return Err(SpawnError::PrepFailed);
                }
            }
            if log_xfd {
                ps5::klog::log(&format!(
                    "procspawn xfd identity environ_fallback after pid={} resolved={}",
                    pid,
                    environ_addr_opt.is_some()
                ));
            }
        }
    }

    // argv is reached by the payload through its own crt's parsing of
    // the kernel-provided `AT_EXECFN` + argv area, which SceSpZeroConf's
    // own execve already populated. A clean implementation targeting
    // the console's `std` payload may rebuild argv through the standard
    // "set the stack image at entry" pattern; this loader leaves
    // argv in the hands of the crt because the payload acceptance
    // matrix item (e) only exercises argv alongside env (spec 11.e),
    // and env has the authoritative channel. a wider
    // argv parity pass is added only if a case needs it.
    let _ = argv;

    Ok(())
}

/// ITEM-164: the ptrace side of `rpc_trap::TrapTracee` for one stopped
/// child.
struct PtraceTracee {
    pid: libc::pid_t,
}

/// Bound on one trapped `setenv` call. It returns in microseconds; a call
/// still running after this is stuck, and the spawn fails.
const SETENV_TRAP_TIMEOUT_MS: u64 = 2000;

impl super::rpc_trap::TrapTracee for PtraceTracee {
    type Regs = super::tracer::RegBuf;
    fn get_regs(&mut self) -> Option<Self::Regs> {
        getregs(self.pid)
    }
    fn set_regs(&mut self, r: &Self::Regs) -> bool {
        setregs(self.pid, r)
    }
    fn rsp(r: &Self::Regs) -> u64 {
        get_u64(r, REG_OFF_RSP)
    }
    fn rip(r: &Self::Regs) -> u64 {
        get_u64(r, REG_OFF_RIP)
    }
    fn rax(r: &Self::Regs) -> u64 {
        get_u64(r, super::tracer::REG_OFF_RAX)
    }
    fn with_call(r: &Self::Regs, entry: u64, rsp: u64, args: [u64; 6]) -> Self::Regs {
        use super::tracer::{REG_OFF_R8, REG_OFF_R9, REG_OFF_RCX, REG_OFF_RDX, REG_OFF_RSI};
        let mut c = r.clone();
        set_u64(&mut c, REG_OFF_RIP, entry);
        set_u64(&mut c, REG_OFF_RSP, rsp);
        set_u64(&mut c, REG_OFF_RDI, args[0]);
        set_u64(&mut c, REG_OFF_RSI, args[1]);
        set_u64(&mut c, REG_OFF_RDX, args[2]);
        set_u64(&mut c, REG_OFF_RCX, args[3]);
        set_u64(&mut c, REG_OFF_R8, args[4]);
        set_u64(&mut c, REG_OFF_R9, args[5]);
        c
    }
    fn write_u64(&mut self, addr: u64, v: u64) -> bool {
        write_bytes(self.pid, addr, &v.to_le_bytes())
    }
    fn cont(&mut self) -> bool {
        cont(self.pid, 0)
    }
    fn try_wait(&mut self) -> Option<Option<i32>> {
        let mut status: c_int = 0;
        // SAFETY: plain syscall with a live out-param.
        let w = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if w == self.pid {
            Some(Some(status))
        } else if w == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            // Not stopped yet, or interrupted: poll again.
            Some(None)
        } else {
            None
        }
    }
    fn pause(&mut self) -> u64 {
        // Sleeps what it reports, so `SETENV_TRAP_TIMEOUT_MS` really is
        // milliseconds (Fable review); a trapped call is reaped on the
        // first poll or after one 1 ms sleep.
        std::thread::sleep(std::time::Duration::from_millis(1));
        1
    }
}

/// ITEM-164: call `setenv(name, value, 1)` once per pair. With `fast`
/// (the `int3` is in place at `bp_addr`) each call runs to the return
/// trap (`rpc_trap::call_to_trap`); a call whose setup failed before the
/// child ran falls back to the single-step `rpc_func` for that call.
/// `fast_calls` counts the trapped calls, for the summary klog line.
#[allow(clippy::too_many_arguments)]
fn setenv_loop(
    pid: libc::pid_t,
    setenv_addr: u64,
    scratch: u64,
    pairs: &[(u64, u64)],
    bp_addr: u64,
    fast: bool,
    log_xfd: bool,
    fast_calls: &mut usize,
) -> Result<(), SpawnError> {
    let mut tracee = PtraceTracee { pid };
    for (idx, (name_off, val_off)) in pairs.iter().enumerate() {
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity setenv_call before pid={} idx={}",
                pid, idx
            ));
        }
        // const char *name, const char *value, int overwrite.
        let argv6 = [scratch + name_off, scratch + val_off, 1, 0, 0, 0];
        let mut r: Option<u64> = None;
        let mut trapped = false;
        if fast {
            match super::rpc_trap::call_to_trap(
                &mut tracee,
                setenv_addr,
                argv6,
                bp_addr,
                SETENV_TRAP_TIMEOUT_MS,
            ) {
                Ok(rax) => {
                    r = Some(rax);
                    trapped = true;
                    *fast_calls += 1;
                }
                Err(e) if e.fallback_ok() => {}
                Err(e) => {
                    ps5::klog::log(&format!(
                        "procspawn env setenv trap FAILED pid={} idx={} err={:?}",
                        pid, idx, e
                    ));
                    return Err(SpawnError::PrepFailed);
                }
            }
        }
        if !trapped {
            let args = FuncArgs {
                rdi: argv6[0],
                rsi: argv6[1],
                rdx: argv6[2],
                rcx: 0,
                r8: 0,
                r9: 0,
            };
            r = rpc_func(pid, setenv_addr, &args);
        }
        if log_xfd {
            ps5::klog::log(&format!(
                "procspawn xfd identity setenv_call after pid={} idx={} rc={:?} trapped={}",
                pid, idx, r, trapped
            ));
        }
        // `setenv` is an `int` function: only the low 32 bits of `rax`
        // are its value.
        if r.map(|v| v as u32 as i32) != Some(0) {
            ps5::klog::log(&format!(
                "procspawn env setenv FAILED pid={} name_off={:#x} rc={:?}",
                pid, name_off, r
            ));
            return Err(SpawnError::PrepFailed);
        }
    }
    Ok(())
}

/// The heap-size value written at `*(libc_param+16)`'s target. `-1` is
/// elfldr's "unlimited" sentinel. ITEM-057 Run 9 showed a concrete 8 MiB
/// here does NOT lift the child's arena ceiling either, so the value is
/// not the lever; keep `-1` (the elfldr choice) until the real read path
/// is found.
const BUMP_HEAP_SIZE: u64 = (-1_i64) as u64;

/// Bump the libc heap ceiling (spec section 7.5, ITEM-057). The pure
/// field-writing logic lives in `super::heap_bump`; this function wires
/// the child-AS reads/writes to `tracer::read_bytes` / `write_bytes`
/// and logs the outcome.
fn bump_libc_heap(pid: libc::pid_t, syscall_insn: u64) -> Result<(), SpawnError> {
    // Resolve the libkernel function that returns the proc_param page.
    let proc_param_entry =
        resolve_nid(pid, NID_SCE_KERNEL_GET_PROC_PARAM).ok_or(SpawnError::PrepFailed)?;
    let proc_param = rpc_func(
        pid,
        proc_param_entry,
        &FuncArgs {
            rdi: 0,
            rsi: 0,
            rdx: 0,
            rcx: 0,
            r8: 0,
            r9: 0,
        },
    )
    .ok_or(SpawnError::PrepFailed)?;

    // The caller is one step before PT_DETACH; there is no more
    // syscall injection to do. Silence the unused-import warning
    // for `syscall_insn` the same way the pre-ITEM-057 code did.
    let _ = syscall_insn;

    let ops = bump_libc_heap_mem(
        proc_param,
        BUMP_HEAP_SIZE,
        |addr| {
            let mut buf = [0u8; 8];
            if read_bytes(pid, addr, &mut buf) {
                Some(u64::from_le_bytes(buf))
            } else {
                None
            }
        },
        |addr, val| write_bytes(pid, addr, &val.to_le_bytes()),
    );

    // Log every bump, unconditionally, so `psshd -> sh` and
    // `sh -> grandchild` are distinguishable from klog alone
    // (ITEM-057: the loader used to klog only the failing-write path,
    // so a silently ignored success write at the wrong address was
    // invisible). Observation only -- no behavior change.
    ps5::klog::log(&format!(
        "procspawn heap bump pid={} proc_param={:#x} libc_param={:#x} \
         heap_size_addr={:#x} size={:#x} need={:#x} wrote_heap={} wrote_mirror={}",
        pid,
        ops.proc_param,
        ops.libc_param,
        ops.heap_size_addr,
        BUMP_HEAP_SIZE,
        ops.need_value,
        ops.heap_size_written,
        ops.mirror_written,
    ));
    Ok(())
}

/// Round `n` up to the next multiple of `PAGE_SIZE`. Repeated here from
/// `constants::round_up_page` so the tracer-side view of alignment is
/// local; the two constants agree (unit test in `constants.rs`).
#[inline]
fn round_up_page(n: usize) -> usize {
    (n + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}
