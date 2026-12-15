// SPDX-License-Identifier: GPL-3.0-or-later
//
//! libc functions brush needs that the PS5 SDK's libc does not export
//! (ITEM-027 #27.3; found by #28's Probe 3, `docs/records/cross-build-28.md` "Probe 3
//! result"). Without them the link fails with exactly these four
//! undefined symbols. Each one fails the way its caller already handles:
//!
//! | Symbol | Stub | brush caller and effect |
//! |---|---|---|
//! | `ttyname_r` | `ENOTTY` | prompt `\l` expands empty |
//! | `confstr` | 0, `errno` `EINVAL` | `_CS_PATH` lookup: brush's fallback default `PATH` |
//! | `getgrouplist` | -1, `*ngroups` 0 | the user's group list: empty |
//! | `waitid` | -1, `errno` `ENOSYS` | job control's stopped-child poll, which stays off |
//!
//! PS5 target only: on a host these would shadow the real libc.

use libc::{c_char, c_int, c_void, size_t};

fn set_errno(e: c_int) {
    // SAFETY: __error() returns this thread's errno slot (FreeBSD libc).
    unsafe { *libc::__error() = e };
}

/// # Safety
/// Never touches its arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ttyname_r(_fd: c_int, _buf: *mut c_char, _len: size_t) -> c_int {
    libc::ENOTTY
}

/// # Safety
/// Never touches its arguments.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn confstr(_name: c_int, _buf: *mut c_char, _len: size_t) -> size_t {
    set_errno(libc::EINVAL);
    0
}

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
