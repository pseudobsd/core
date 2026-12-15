//! `rdup(ppid, fd)`: pull a descriptor out of another process's table.
//!
//! After `rfork_thread(RFPROC | RFCFDG)` the child's descriptor table is
//! empty, so the child fetches the pipe ends the parent chose with this
//! Sony syscall. Shape matches zsshd `tools/rust-rfork-probe/src/main.rs:
//! 155-180` (`child_rdup`): `libc::syscall(0x25b, ppid, fd)`, then
//! `fcntl(F_DUPFD, 3)` to move the result above 0/1/2 (an empty-table
//! child gets those numbers first and a stdio stream opened on them fails
//! on the console), then close the original. No heap, no std lock: safe
//! on the child side of the fork.

/// Sony syscall number for `rdup` (zsshd `src/app/shell.c`).
#[cfg(target_vendor = "sie")]
const SYS_RDUP: libc::c_int = 0x25b;

/// Duplicate `fd` of process `ppid` into the calling process, at a
/// descriptor number >= 3. Returns the new descriptor, or -1 on failure.
/// On non-PS5 builds there is no such syscall and this always returns -1.
///
/// # Safety
/// Raw syscall plus fd manipulation; the caller must be in the fork
/// child (or otherwise own the descriptor numbers it passes).
#[cfg(target_vendor = "sie")]
#[inline]
pub unsafe fn rdup(ppid: libc::pid_t, fd: libc::c_int) -> libc::c_int {
    let r = libc::syscall(SYS_RDUP, ppid, fd);
    if r < 0 {
        return -1;
    }
    let r = r as libc::c_int;
    let d = libc::fcntl(r, libc::F_DUPFD, 3);
    libc::close(r);
    if d < 0 {
        -1
    } else {
        d
    }
}

/// Host stub: see the PS5 version above.
///
/// # Safety
/// Always safe on the host (does nothing); `unsafe` only to keep the
/// signature identical to the PS5 version.
#[cfg(not(target_vendor = "sie"))]
#[inline]
pub unsafe fn rdup(_ppid: libc::pid_t, _fd: libc::c_int) -> libc::c_int {
    -1
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn host_stub_reports_failure() {
        assert_eq!(unsafe { rdup(1, 0) }, -1);
    }
}
