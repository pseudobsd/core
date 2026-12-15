// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! libc functions brush needs that the PS5 SDK's libc does not export
//! (the same four contrib/sh stubs for ITEM-027 #27.3, found by #28's
//! Probe 3, `docs/records/cross-build-28.md` "Probe 3 result"). Without them linking
//! forkd-probe (which links brush-core for the `sh` applet) fails with
//! exactly these undefined symbols. Each fails the way its brush caller
//! already handles it.
//!
//! PS5 target only: on a host these would shadow the real libc, so this
//! module is only included by the forkd-probe bin under `target_vendor =
//! "sie"`.

use libc::{c_char, c_int, c_void, size_t};

fn set_errno(e: c_int) {
    // SAFETY: __error() returns this thread's errno slot (FreeBSD libc).
    unsafe { *libc::__error() = e };
}

/// `ttyname_r`: not a tty. brush's prompt `\l` expands empty.
///
/// # Safety
/// Never touches its arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ttyname_r(_fd: c_int, _buf: *mut c_char, _len: size_t) -> c_int {
    libc::ENOTTY
}

/// `confstr`: no value. brush falls back to its default `PATH`.
///
/// # Safety
/// Never touches its arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn confstr(_name: c_int, _buf: *mut c_char, _len: size_t) -> size_t {
    set_errno(libc::EINVAL);
    0
}

/// `getgrouplist`: no supplementary groups.
///
/// # Safety
/// `ngroups`, when not null, must point to a writable `c_int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn getgrouplist(
    _name: *const c_char,
    _basegid: libc::gid_t,
    _groups: *mut libc::gid_t,
    ngroups: *mut c_int,
) -> c_int {
    if !ngroups.is_null() {
        // SAFETY: caller's contract above.
        unsafe { *ngroups = 0 };
    }
    -1
}

/// `waitid`: not supported. brush's job control stays off.
///
/// # Safety
/// Never touches its arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn waitid(
    _idtype: c_int,
    _id: libc::id_t,
    _infop: *mut c_void,
    _options: c_int,
) -> c_int {
    set_errno(libc::ENOSYS);
    -1
}
