//! Reset the console's per-process accounting limit in a freshly forked
//! child (CLAUDE.md "Child-process scheme": `budget_set(0)` first), and
//! read snapshot counters for the ITEM-066 residue probe: the console's
//! current per-resource budget table (`budget_get`, syscall 0x23a) and
//! the system-pool resident flexible-memory page counts
//! (`get_resident_fmem_count`, syscall 0x267).
//!
//! `budget_set` shape matches zsshd `tools/rust-rfork-probe/src/main.rs:
//! 225-228`: `libc::syscall(0x23b, 0i64)`, non-zero return is failure.
//! The `0` is a budget ID (SceSpZeroConf), not a byte limit (ITEM-066
//! 66.4 research, Checked from rpcsx
//! `kernel/orbis/src/sys/sys_sce.cpp`). The parameter is named
//! `budget_id` to reflect that.
//!
//! `budget_get` shape (ITEM-066 66.4, Checked from rpcsx
//! `kernel/orbis/include/orbis/sys/sysproto.hpp:710`): `int
//! sys_budget_get(int id, struct budget_info *info, int *count)`.
//! `count` is the capacity of `info` as input (entries) and the number
//! the kernel wrote as output; the kernel caps it at 10 for a
//! process-type budget. Each entry is a 24-byte `BudgetInfo { u32
//! resource_id, u32 flags, u64 total, u64 used }` (`BudgetResource`
//! enum: Dmem=1, Vmem=2, Fmem=3; `flags` 0x81000000 = over-budget,
//! 0x82000000 = invalid resource id).
//!
//! `get_resident_fmem_count` shape (ITEM-066 66.4, Checked from
//! MihawkOS `src/pw_memory_helper.c`, a PS5 payload caller): `int
//! sys_get_resident_fmem_count(int pid, uint64_t *resident, uint64_t
//! *mapped)`. BOTH pointers are required; a missing second pointer
//! returns EFAULT and writes neither. Counts are in 16 KiB pages (the
//! pair SceShellCore prints as its per-process `FMEM used/max`).
//!
//! All three are safe from the child side of `rfork_thread` / `fork`:
//! one raw syscall + one `__error()` TLS deref on failure, fixed-size
//! stack buffers, no heap, no std lock.

/// Sony syscall number for `budget_set` (zsshd `src/app/shell.c`;
/// PSDevWiki https://www.psdevwiki.com/ps5/Syscalls).
#[cfg(target_vendor = "sie")]
const SYS_BUDGET_SET: libc::c_int = 0x23b;

/// Sony syscall number for `budget_get` (PSDevWiki; signature from
/// ITEM-066 66.4, Checked from rpcsx).
#[cfg(target_vendor = "sie")]
const SYS_BUDGET_GET: libc::c_int = 0x23a;

/// Sony syscall number for `get_resident_fmem_count` (PSDevWiki;
/// signature from ITEM-066 66.4, Checked from MihawkOS
/// `pw_memory_helper.c`).
#[cfg(target_vendor = "sie")]
const SYS_GET_RESIDENT_FMEM_COUNT: libc::c_int = 0x267;

/// FreeBSD 11 `__sysctl` syscall number (ITEM-066 66.7, Checked from
/// the PS5 SDK `target/include/sys/syscall.h`: `#define SYS___sysctl
/// 202`). The PS5 kernel inherits FreeBSD's sysctl path, so a
/// `KERN_PROC_VMMAP` query reads this process's vm_map entries. The
/// per-entry record is `struct kinfo_vmentry` (Checked from the SDK
/// `target/include/sys/user.h`): first 4 bytes = `kve_structsize`
/// (variable size of this record), 4 bytes `kve_type`, u64 `kve_start`,
/// u64 `kve_end`, ... trailing `kve_path[PATH_MAX]`. We walk the reply
/// by `kve_structsize` so a record longer than the current `sizeof`
/// still skips the right number of bytes.
#[cfg(target_vendor = "sie")]
const SYS_SYSCTL: libc::c_int = 202;

/// `CTL_KERN` top-level sysctl identifier (ITEM-066 66.7, Checked from
/// `target/include/sys/sysctl.h`).
#[cfg(target_vendor = "sie")]
const CTL_KERN: libc::c_int = 1;

/// `KERN_PROC` level-2 sysctl identifier (ITEM-066 66.7, Checked from
/// the SDK `target/include/sys/sysctl.h`).
#[cfg(target_vendor = "sie")]
const KERN_PROC: libc::c_int = 14;

/// `KERN_PROC_VMMAP` level-3 sysctl identifier (ITEM-066 66.7, Checked
/// from the SDK `target/include/sys/sysctl.h` `#define KERN_PROC_VMMAP
/// 32`). The mib ends with the target pid as level 4.
#[cfg(target_vendor = "sie")]
const KERN_PROC_VMMAP: libc::c_int = 32;

/// Scratch buffer the fork-child vmmap reader allocates on its stack.
/// Sized so it fits the TIGHTEST stack this function may run on:
/// `src/platform/child.rs::CHILD_STACK_SIZE = 64 KiB`, the fixed
/// stack a `rfork_thread(RFPROC | RFCFDG)` applet child runs on
/// (pi review, 2026-11-22). 128 KiB would have walked below
/// `CHILD_STACK` into the adjacent `.bss` on every rfork-arm applet
/// child; the plain-fork applet child (inherits the parent's 8 MiB
/// stack) and the parent self-test would have been fine. 16 KiB is
/// deliberate headroom: it leaves ~48 KiB for the rest of the rfork
/// child's frames, signal handling, and the fmem snapshot write
/// path. Each `struct kinfo_vmentry` is ~200 bytes after the console
/// truncates the trailing `kve_path[PATH_MAX]` (SDK `sys/user.h`:
/// "Truncated before copyout in sysctl"), so 16 KiB holds ~60-80
/// records. A larger vm_map returns ENOMEM in errno and sysctl still
/// writes up to `oldlenp` bytes; `vm_map_stats` walks the partial
/// reply even on ENOMEM so the Run-1-vs-Run-2 diff stays meaningful,
/// with the errno labelled on the wire so a reader sees the
/// truncation.
#[cfg(target_vendor = "sie")]
const VMMAP_SCRATCH: usize = 16 * 1024;

/// One entry of `sys_budget_get`'s out-array: a PS5 budget line for
/// one resource. 24 bytes (`sizeof == 0x18`); layout Checked from
/// rpcsx `kernel/orbis/include/orbis/Budget.hpp` (ITEM-066 66.4). The
/// field order and types match what the kernel writes, so a caller
/// can read the array directly.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct BudgetInfo {
    pub resource_id: u32,
    pub flags: u32,
    pub total: u64,
    pub used: u64,
}

/// `BudgetResource` enum values from rpcsx `Budget.hpp` (ITEM-066
/// 66.4). Direct memory (Dmem) is `1`; virtual memory (Vmem) is `2`;
/// flexible memory (Fmem) is `3`. The probe reads Fmem as its
/// primary signal and includes Dmem/Vmem for context.
pub const BUDGET_RESOURCE_DMEM: u32 = 1;
pub const BUDGET_RESOURCE_VMEM: u32 = 2;
pub const BUDGET_RESOURCE_FMEM: u32 = 3;

/// Set this process's budget to the budget identified by `budget_id`.
/// `0` = the SceSpZeroConf system budget (ITEM-066 66.4, Checked from
/// rpcsx); that is the ID elfldr uses and the one every fork child in
/// this crate sets. `Ok(())` on success, `Err(errno)` otherwise
/// (`Err(-1)` when the kernel reports failure but errno is 0 /
/// unavailable). On non-PS5 builds there is no such syscall and this
/// always returns `Err(-1)`.
///
/// Async-signal-safe: one raw syscall + one `__error()` TLS deref on
/// failure. Safe to call from a fork child before it has set itself
/// up.
pub fn budget_set(budget_id: i64) -> Result<(), i32> {
    #[cfg(target_vendor = "sie")]
    {
        // SAFETY: a single raw syscall with one integer argument.
        let r = unsafe { libc::syscall(SYS_BUDGET_SET, budget_id) };
        if r == 0 {
            Ok(())
        } else {
            // SAFETY: `__error()` returns a valid thread-local pointer
            // on FreeBSD-family targets; no intervening libc call has
            // clobbered errno between the syscall above and this read.
            let e = unsafe { *libc::__error() };
            Err(if e == 0 { -1 } else { e })
        }
    }

    #[cfg(not(target_vendor = "sie"))]
    {
        let _ = budget_id;
        Err(-1)
    }
}

/// Call `sys_budget_get(id, info, &mut count)` with `info` as the
/// caller-owned out-array (capacity = `info.len()`). Returns `(rc,
/// errno, count_written)`: `rc` is the syscall return (0 on success,
/// negative on failure); `errno` is `*__error()` read when `rc` is
/// negative (0 otherwise); `count_written` is how many entries the
/// kernel populated (capped at 10 for a process-type budget). The
/// populated entries live in `info[..count_written]`; the caller
/// scans for the resource it wants by matching `BudgetInfo.resource_id`
/// against `BUDGET_RESOURCE_FMEM`/etc.
///
/// `id` convention (ITEM-066 66.4, Checked from rpcsx): `id >= 0` is a
/// budget id as returned by `sys_budget_create`, with `0` meaning the
/// SceSpZeroConf system budget. `id < 0` is a process-type selector
/// (`id = -2` BigApp, `-3` MiniApp, `-4` System, `-5`
/// NonGameMiniApp). The ITEM-066 residue probe passes `0` -- read
/// the budget the fork child is actually running under after
/// `budget_set(0)`.
///
/// Async-signal-safe: one raw syscall + (on failure) one `__error()`
/// TLS deref. No heap, no std lock. The caller's `info` slice can be
/// a fixed-size stack array.
pub fn budget_get(id: i32, info: &mut [BudgetInfo]) -> (i32, i32, i32) {
    #[cfg(target_vendor = "sie")]
    {
        let mut count: libc::c_int = info.len() as libc::c_int;
        // SAFETY: `info` is a valid mutable slice for its full length;
        // `&mut count` is a valid pointer to an int on the caller's
        // stack. One raw syscall with three integer-register arguments;
        // the amd64 variadic `libc::syscall` shim passes them through
        // to RDI/RSI/RDX/RCX as the kernel expects.
        let r = unsafe {
            libc::syscall(
                SYS_BUDGET_GET,
                id as libc::c_int,
                info.as_mut_ptr(),
                &mut count as *mut libc::c_int,
            )
        };
        let rc = r as i32;
        if rc < 0 {
            // SAFETY: `__error()` is a thread-local pointer deref; no
            // intervening libc call since the syscall above.
            let e = unsafe { *libc::__error() };
            // On failure the kernel did not populate the array, so
            // reset the returned count to 0 -- an un-reset `count`
            // still carries the input capacity and would mislabel the
            // wire line "10 entries populated" next to `budget_rc=-1`
            // (pi review 2026-11-22).
            (rc, if e == 0 { -1 } else { e }, 0)
        } else {
            (rc, 0, count as i32)
        }
    }

    #[cfg(not(target_vendor = "sie"))]
    {
        let _ = id;
        let _ = info;
        (-1, 0, 0)
    }
}

/// Call `sys_get_resident_fmem_count(pid, &resident, &mapped)`. Both
/// pointers are REQUIRED on the console (EFAULT otherwise, and the
/// kernel writes neither; MihawkOS `pw_memory_helper.c`). Returns
/// `(rc, errno, resident, mapped)`: counts are in 16 KiB pages;
/// `mapped` is the per-process FMEM max that SceShellCore prints,
/// `resident` is what the process currently holds resident. On a
/// negative `rc`, both counts are reported as 0.
///
/// `pid`: the target. The ITEM-066 residue probe passes `getpid()`
/// (self). A negative pid returns ESRCH on the console.
///
/// Async-signal-safe: one raw syscall + (on failure) one `__error()`
/// TLS deref. No heap, no std lock.
pub fn resident_fmem_count(pid: i32) -> (i32, i32, u64, u64) {
    #[cfg(target_vendor = "sie")]
    {
        let mut resident: u64 = 0;
        let mut mapped: u64 = 0;
        // SAFETY: both out-pointers are into the caller's stack; one
        // raw syscall with three integer-register arguments.
        let r = unsafe {
            libc::syscall(
                SYS_GET_RESIDENT_FMEM_COUNT,
                pid as libc::c_int,
                &mut resident as *mut u64,
                &mut mapped as *mut u64,
            )
        };
        let rc = r as i32;
        if rc < 0 {
            // SAFETY: `__error()` TLS pointer deref.
            let e = unsafe { *libc::__error() };
            (rc, if e == 0 { -1 } else { e }, 0, 0)
        } else {
            (rc, 0, resident, mapped)
        }
    }

    #[cfg(not(target_vendor = "sie"))]
    {
        let _ = pid;
        (-1, 0, 0, 0)
    }
}

/// Read this process's vm_map via `__sysctl(KERN_PROC_VMMAP, pid)`
/// and summarise it as `(rc, errno, entries, total_mapped_bytes)`.
/// `entries` is the vm_map entry count (FreeBSD `vm_map.nentries`,
/// the ITEM-066 Wall-1 rank-2 hypothesis target); `total_mapped_bytes`
/// is the sum of `kve_end - kve_start` across every entry (the
/// process's total mapped virtual address space). A `pid` of `-1` is
/// read as "self" by passing `getpid()` through the mib.
///
/// On a negative rc both counts are reported as 0 and the errno is
/// labelled on the wire so a reader can tell EPERM/EFAULT/ENOMEM
/// apart. On a probe target that refuses `KERN_PROC_VMMAP` the rc
/// surfaces instead of a silent zero.
///
/// Async-signal-safe: one raw syscall into a fixed-size
/// `VMMAP_SCRATCH`-byte stack buffer, one `__error()` TLS deref on
/// failure, a tight byte-level walk of the reply (no libc, no heap,
/// no std lock). Safe from the child side of `rfork_thread` / `fork`.
pub fn vm_map_stats(pid: i32) -> (i32, i32, u32, u64) {
    #[cfg(target_vendor = "sie")]
    {
        let real_pid: libc::c_int = if pid < 0 {
            // SAFETY: getpid is a plain syscall, async-signal-safe.
            unsafe { libc::getpid() }
        } else {
            pid as libc::c_int
        };
        let mib: [libc::c_int; 4] = [CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, real_pid];
        let mut buf: [u8; VMMAP_SCRATCH] = [0u8; VMMAP_SCRATCH];
        let mut len: libc::size_t = buf.len() as libc::size_t;
        // SAFETY: `__sysctl(name, namelen, oldp, oldlenp, newp,
        // newlen)` with newp = NULL: read-only. `mib.as_ptr()` is valid
        // for `mib.len()` c_ints, `buf` is a valid mutable byte slice
        // for `len` bytes, `&mut len` is a valid out-pointer to the
        // kernel's written-bytes count.
        let r = unsafe {
            libc::syscall(
                SYS_SYSCTL,
                mib.as_ptr(),
                mib.len() as libc::c_uint,
                buf.as_mut_ptr() as *mut libc::c_void,
                &mut len as *mut libc::size_t,
                core::ptr::null::<libc::c_void>(),
                0 as libc::size_t,
            )
        };
        let rc = r as i32;
        let errno = if rc < 0 {
            // SAFETY: `__error()` is a TLS pointer deref; no
            // intervening libc call since the syscall above. ENOMEM
            // here means the vm_map is larger than `VMMAP_SCRATCH`;
            // sysctl still copied out `oldlenp` bytes of the reply.
            // We walk the partial data below so a Run-1-vs-Run-2 diff
            // still sees the first ~60-80 entries, and we keep the
            // errno on the wire so a reader knows the result is
            // truncated.
            let e = unsafe { *libc::__error() };
            if e == 0 { -1 } else { e }
        } else {
            0
        };
        // On any rc other than the ENOMEM-but-partial-data case, do
        // not trust the written length. Errnos in that class for
        // KERN_PROC_VMMAP: EPERM (restricted), EFAULT (bad user
        // pointer -- should not happen here), ESRCH (dead pid).
        if rc < 0 && errno != libc::ENOMEM {
            return (rc, errno, 0, 0);
        }
        // Walk the reply: each `struct kinfo_vmentry` is prefixed by
        // its own `kve_structsize` (a 4-byte LE i32), with `kve_start`
        // at offset 8 and `kve_end` at offset 16, both 8-byte LE u64.
        // A structsize below the fields we read (24) or non-positive
        // is a corrupted/truncated record; stop rather than loop
        // forever or straddle a record boundary.
        let bytes = (len as usize).min(buf.len());
        let mut entries: u32 = 0;
        let mut total: u64 = 0;
        let mut off: usize = 0;
        while off + 24 <= bytes {
            let structsize = i32::from_le_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
            ]);
            // structsize must cover at least the fields we read
            // (kve_structsize + kve_type + kve_start + kve_end = 24
            // bytes) and the record must fit in what the kernel
            // wrote; otherwise we are reading into either a corrupt
            // or truncated record boundary.
            if structsize < 24 {
                break;
            }
            let es = structsize as usize;
            if off + es > bytes {
                break;
            }
            let start = u64::from_le_bytes([
                buf[off + 8],
                buf[off + 9],
                buf[off + 10],
                buf[off + 11],
                buf[off + 12],
                buf[off + 13],
                buf[off + 14],
                buf[off + 15],
            ]);
            let end = u64::from_le_bytes([
                buf[off + 16],
                buf[off + 17],
                buf[off + 18],
                buf[off + 19],
                buf[off + 20],
                buf[off + 21],
                buf[off + 22],
                buf[off + 23],
            ]);
            if end > start {
                total = total.saturating_add(end - start);
            }
            entries = entries.saturating_add(1);
            off += es;
        }
        // On an ENOMEM-but-partial-data walk, keep the negative rc so
        // the wire's `vm_errno` can tell a reader the count/mapped
        // pair is partial.
        (rc, errno, entries, total)
    }

    #[cfg(not(target_vendor = "sie"))]
    {
        let _ = pid;
        (-1, 0, 0, 0)
    }
}

/// Fill a `proto::FMEM_SNAPSHOT_LEN`-byte snapshot buffer from the
/// current process's `sys_budget_get(0, ...)` and
/// `sys_get_resident_fmem_count(getpid(), ...)` readings. Shared by
/// the async-signal-safe fork-child pipe writer in `contrib/sh/src/
/// forkd.rs` and `platform::forkd::client::log_sh_fmem_if_forked`, so
/// one layout definition covers every call site. The buffer must be
/// zero-initialized by the caller; an absent resource stays zeroed so
/// the decoder renders `=absent`.
///
/// Async-signal-safe: a 10-entry stack scratch for `BudgetInfo` (240
/// bytes), two syscalls, up to two `__error()` TLS derefs on failure,
/// no heap, no std lock.
///
/// The `budget_get(0, ...)` call reads the SceSpZeroConf budget the
/// fork child is running under after `budget_set(0)` (ITEM-066 66.4,
/// Checked from rpcsx: `0` is a budget id, not a byte limit). The
/// Dmem/Vmem/Fmem entries are picked out of the reply by `resource_id`
/// match, so entries outside that set stay zero-filled. Errnos are
/// labelled so a reader can tell EPERM/NOSYS/EFAULT apart from the
/// garbled-arg `-1` that 66.2 saw (ITEM-066 docs/records/wall-1-66-71.md "Syscall
/// calling conventions (66.4)").
pub fn fill_fmem_snapshot(buf: &mut [u8; crate::platform::forkd::proto::FMEM_SNAPSHOT_LEN]) {
    use crate::platform::forkd::proto::{
        FMEM_OFF_BUDGET_COUNT, FMEM_OFF_BUDGET_ERRNO, FMEM_OFF_BUDGET_RC, FMEM_OFF_DMEM,
        FMEM_OFF_FMEM, FMEM_OFF_MAPPED, FMEM_OFF_RESIDENT, FMEM_OFF_RESIDENT_ERRNO,
        FMEM_OFF_RESIDENT_RC, FMEM_OFF_VMEM, FMEM_OFF_VM_ENTRIES, FMEM_OFF_VM_ERRNO,
        FMEM_OFF_VM_MAPPED, FMEM_OFF_VM_RC,
    };
    // 10-entry stack scratch -- the kernel caps a process-type budget
    // at 10 entries, so one call is enough.
    let mut info = [BudgetInfo::default(); 10];
    let (b_rc, b_errno, b_count) = budget_get(0, &mut info);

    buf[FMEM_OFF_BUDGET_RC..FMEM_OFF_BUDGET_RC + 4].copy_from_slice(&b_rc.to_le_bytes());
    buf[FMEM_OFF_BUDGET_ERRNO..FMEM_OFF_BUDGET_ERRNO + 4].copy_from_slice(&b_errno.to_le_bytes());
    buf[FMEM_OFF_BUDGET_COUNT..FMEM_OFF_BUDGET_COUNT + 4].copy_from_slice(&b_count.to_le_bytes());

    // Pick Dmem/Vmem/Fmem entries from the kernel's reply. A missing
    // resource leaves the wire slot zero (decoder prints `absent`).
    let count = b_count.max(0) as usize;
    let count = count.min(info.len());
    for entry in info.iter().take(count) {
        let off = match entry.resource_id {
            BUDGET_RESOURCE_DMEM => FMEM_OFF_DMEM,
            BUDGET_RESOURCE_VMEM => FMEM_OFF_VMEM,
            BUDGET_RESOURCE_FMEM => FMEM_OFF_FMEM,
            _ => continue,
        };
        buf[off..off + 4].copy_from_slice(&entry.resource_id.to_le_bytes());
        buf[off + 4..off + 8].copy_from_slice(&entry.flags.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&entry.total.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&entry.used.to_le_bytes());
    }

    // SAFETY: getpid is a plain syscall; async-signal-safe. On the
    // host build it still returns this process's pid.
    let pid = unsafe { libc::getpid() };
    let (r_rc, r_errno, resident, mapped) = resident_fmem_count(pid);
    buf[FMEM_OFF_RESIDENT_RC..FMEM_OFF_RESIDENT_RC + 4].copy_from_slice(&r_rc.to_le_bytes());
    buf[FMEM_OFF_RESIDENT_ERRNO..FMEM_OFF_RESIDENT_ERRNO + 4]
        .copy_from_slice(&r_errno.to_le_bytes());
    buf[FMEM_OFF_RESIDENT..FMEM_OFF_RESIDENT + 8].copy_from_slice(&resident.to_le_bytes());
    buf[FMEM_OFF_MAPPED..FMEM_OFF_MAPPED + 8].copy_from_slice(&mapped.to_le_bytes());

    // ITEM-066 66.7: vm_map stats via `__sysctl(KERN_PROC_VMMAP, pid)`.
    // One sysctl reads the whole table; we summarise it on the fly as
    // the entry count (vm_map.nentries) and the total mapped bytes
    // (sum of `kve_end - kve_start`). Both land next to the budget
    // reading on every forkd klog line, so a Run 1 / Run 2 diff on
    // one boot can reject or sharpen the vmspace/pmap COW leak
    // hypothesis (ITEM-066 Wall 1 rank 2).
    let (v_rc, v_errno, v_entries, v_mapped) = vm_map_stats(pid);
    buf[FMEM_OFF_VM_RC..FMEM_OFF_VM_RC + 4].copy_from_slice(&v_rc.to_le_bytes());
    buf[FMEM_OFF_VM_ERRNO..FMEM_OFF_VM_ERRNO + 4].copy_from_slice(&v_errno.to_le_bytes());
    buf[FMEM_OFF_VM_ENTRIES..FMEM_OFF_VM_ENTRIES + 4].copy_from_slice(&v_entries.to_le_bytes());
    buf[FMEM_OFF_VM_MAPPED..FMEM_OFF_VM_MAPPED + 8].copy_from_slice(&v_mapped.to_le_bytes());
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn host_stub_reports_failure_for_budget_set() {
        assert_eq!(budget_set(0), Err(-1));
    }

    #[test]
    fn host_stub_budget_get_returns_minus_one() {
        // The host build has no PS5 syscall; the wrapper returns
        // (rc=-1, errno=0, count=0) and does not touch `info`. The
        // residue reader decodes the on-wire snapshot either way.
        let mut info = [BudgetInfo::default(); 10];
        let (rc, errno, count) = budget_get(0, &mut info);
        assert_eq!((rc, errno, count), (-1, 0, 0));
        // info left untouched by the host stub.
        assert_eq!(info[0], BudgetInfo::default());
    }

    #[test]
    fn host_stub_resident_fmem_count_returns_minus_one() {
        let (rc, errno, resident, mapped) = resident_fmem_count(0);
        assert_eq!((rc, errno, resident, mapped), (-1, 0, 0, 0));
    }

    #[test]
    fn host_stub_vm_map_stats_returns_minus_one() {
        // Host build: no PS5 sysctl path, so the wrapper reports a
        // failed call. A reader decodes the on-wire shape either way.
        let (rc, errno, entries, mapped) = vm_map_stats(0);
        assert_eq!((rc, errno, entries, mapped), (-1, 0, 0, 0));
        let (rc2, _e2, _n2, _m2) = vm_map_stats(-1);
        assert_eq!(rc2, -1);
    }

    #[test]
    fn budget_info_layout_is_24_bytes() {
        // ITEM-066 66.4, Checked from rpcsx `Budget.hpp`: sizeof == 0x18.
        // The kernel writes entries at this stride; a wrong layout
        // would scramble every entry past index 0.
        assert_eq!(std::mem::size_of::<BudgetInfo>(), 24);
        assert_eq!(std::mem::align_of::<BudgetInfo>(), 8);
    }

    #[test]
    fn budget_resource_constants_match_rpcsx() {
        assert_eq!(BUDGET_RESOURCE_DMEM, 1);
        assert_eq!(BUDGET_RESOURCE_VMEM, 2);
        assert_eq!(BUDGET_RESOURCE_FMEM, 3);
    }

    #[test]
    fn fill_fmem_snapshot_writes_host_stub_shape() {
        // Host build: both wrappers return rc=-1 and leave counts at
        // 0; the fill writes those into the buffer and every
        // BudgetInfo slot stays zero (absent). The forkd decoder
        // reads the same bytes and renders `budget_rc=-1 ...
        // dmem=absent ... resident_rc=-1 ...`, so a host test
        // exercises the end-to-end shape without the PS5 syscalls.
        use crate::platform::forkd::proto::{
            decode_fmem_snapshot, FMEM_SNAPSHOT_LEN,
        };
        let mut buf = [0u8; FMEM_SNAPSHOT_LEN];
        fill_fmem_snapshot(&mut buf);
        let snap = decode_fmem_snapshot(&buf);
        assert_eq!(snap.budget_rc, -1);
        assert_eq!(snap.budget_errno, 0);
        assert_eq!(snap.budget_count, 0);
        assert_eq!(snap.dmem.resource_id, 0);
        assert_eq!(snap.vmem.resource_id, 0);
        assert_eq!(snap.fmem.resource_id, 0);
        assert_eq!(snap.resident_rc, -1);
        assert_eq!(snap.resident_errno, 0);
        assert_eq!(snap.resident, 0);
        assert_eq!(snap.mapped, 0);
        // vm_map_stats host-stub shape: rc=-1, counts zero. ITEM-066
        // 66.7 (added 2026-11-22).
        assert_eq!(snap.vm_rc, -1);
        assert_eq!(snap.vm_errno, 0);
        assert_eq!(snap.vm_entries, 0);
        assert_eq!(snap.vm_mapped, 0);
    }
}
