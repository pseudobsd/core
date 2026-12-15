// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Per-call credential swap (`docs/spawn-mechanism.md` section 6).
//!
//! Around each `ptrace` syscall the loader runs, the parent's authid and
//! capability blob are swapped to the privileged values so the kernel
//! accepts the request, then restored immediately after. The spec is
//! explicit: elevating the parent process-wide (keeping the privileged
//! values in place across the call) freezes the console when a missed
//! breakpoint lets SceSpZeroConf run as itself.
//!
//! There is a second, coarser elevation window (the ELF-loading phase)
//! that elevates the **child's** caps rather than the parent's; see
//! `elevate_child_caps` / `restore_child_caps` below.

#![cfg(target_vendor = "sie")]

use core::mem::MaybeUninit;

use super::constants::{PTRACE_AUTHID, PTRACE_CAPS};

/// Snapshot of the parent's credentials, held across a scoped privilege
/// window.
#[derive(Debug, Clone, Copy)]
pub struct ParentCreds {
    pub authid: u64,
    pub caps: [u8; 16],
}

/// Snapshot of the child's capability blob. Only `caps` is swapped during
/// the loader's ELF-loading phase.
#[derive(Debug, Clone, Copy)]
pub struct ChildCaps {
    pub caps: [u8; 16],
}

/// Elevate the parent's authid and caps to the privileged values. Returns
/// the saved snapshot so the caller can restore it. The spec requires
/// this to be scoped to a single `ptrace` syscall.
pub fn elevate_parent() -> ParentCreds {
    let pid = unsafe { libc::getpid() };
    let authid = unsafe { ps5_sys::kernel_get_ucred_authid(pid) };
    let mut caps = [0u8; 16];
    let _ = unsafe { ps5_sys::kernel_get_ucred_caps(pid, caps.as_mut_ptr()) };
    // Set the privileged values.
    let _ = unsafe { ps5_sys::kernel_set_ucred_authid(pid, PTRACE_AUTHID) };
    let _ = unsafe { ps5_sys::kernel_set_ucred_caps(pid, PTRACE_CAPS.as_ptr()) };
    ParentCreds { authid, caps }
}

/// Restore the parent's authid and caps from a snapshot. Spec order:
/// restore caps first, authid last (section 6 steps 6-7).
pub fn restore_parent(saved: &ParentCreds) {
    let pid = unsafe { libc::getpid() };
    let _ = unsafe { ps5_sys::kernel_set_ucred_caps(pid, saved.caps.as_ptr()) };
    let _ = unsafe { ps5_sys::kernel_set_ucred_authid(pid, saved.authid) };
}

/// Elevate the child's caps for the ELF-loading phase window. Returns
/// the saved snapshot. The parent's own authid stays unprivileged
/// throughout this window.
pub fn elevate_child_caps(child_pid: libc::pid_t) -> ChildCaps {
    let mut caps = MaybeUninit::<[u8; 16]>::zeroed();
    let _ = unsafe {
        ps5_sys::kernel_get_ucred_caps(child_pid, caps.as_mut_ptr() as *mut u8)
    };
    let caps = unsafe { caps.assume_init() };
    let _ = unsafe {
        ps5_sys::kernel_set_ucred_caps(child_pid, PTRACE_CAPS.as_ptr())
    };
    ChildCaps { caps }
}

/// Restore the child's original caps at the end of the ELF-loading phase.
pub fn restore_child_caps(child_pid: libc::pid_t, saved: &ChildCaps) {
    let _ = unsafe { ps5_sys::kernel_set_ucred_caps(child_pid, saved.caps.as_ptr()) };
}

/// Run `f` under the parent-side privilege window. Spec section 6: the
/// swap is scoped to exactly the single `ptrace` call inside `f`.
///
/// Returns `f`'s return value; the restore happens on the unwind path
/// too (via a drop guard) so a panic cannot leave the parent elevated.
pub fn with_parent_elevated<R>(f: impl FnOnce() -> R) -> R {
    struct Guard(ParentCreds);
    impl Drop for Guard {
        fn drop(&mut self) {
            restore_parent(&self.0);
        }
    }
    let _g = Guard(elevate_parent());
    f()
}
