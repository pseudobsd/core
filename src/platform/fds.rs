//! Parent-side open-descriptor count (ITEM-004 #4.9).
//!
//! The console has no `/proc` and zsshd has no `fstat`-style builtin, so
//! psshd counts its own open descriptors and klogs the number (`fds=<n>`)
//! at boot and after each builtin reap / channel finish. A count that
//! keeps rising across sessions is a descriptor leak.
//!
//! Parent only: never call this from the child side of `rfork_thread`
//! (it is cheap and allocation-free, but the child has no reason to).
//!
//! `getdtablesize` and `fcntl` are both exported by the console's
//! `libkernel_web` (checked with `llvm-nm` against SDK v0.45's
//! `target/lib/libkernel_web.so`), which psshd already links.

/// Number of descriptors open in this process right now: every fd in
/// `0..getdtablesize()` for which `fcntl(fd, F_GETFD)` succeeds. No
/// allocation, no lock.
pub fn open_fd_count() -> usize {
    // SAFETY: getdtablesize takes no arguments and only reads a limit.
    let max = unsafe { libc::getdtablesize() };
    let mut n = 0usize;
    for fd in 0..max.max(0) {
        // SAFETY: F_GETFD only reads the descriptor's flags; an fd that
        // is not open returns -1 (EBADF) and nothing else happens.
        if unsafe { libc::fcntl(fd, libc::F_GETFD) } != -1 {
            n += 1;
        }
    }
    n
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    // Other tests in this binary run on parallel threads and open/close
    // descriptors of their own, so the count is sampled under a retry: a
    // pass needs one quiet window where pipe() moved it by exactly 2 and
    // close() moved it back.
    #[test]
    fn pipe_raises_by_two_and_close_restores() {
        let mut last = None;
        for _ in 0..50 {
            let before = open_fd_count();
            let mut p = [0 as libc::c_int; 2];
            // SAFETY: p has room for the two descriptors pipe() writes.
            assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
            let during = open_fd_count();
            // SAFETY: both fds were just opened by pipe() above.
            unsafe {
                libc::close(p[0]);
                libc::close(p[1]);
            }
            let after = open_fd_count();
            if during == before + 2 && after == before {
                return;
            }
            last = Some((before, during, after));
        }
        panic!("never saw a clean +2/-2 window: last (before, during, after) = {:?}", last);
    }

    #[test]
    fn counts_stdio() {
        // The test harness keeps 0, 1 and 2 open.
        assert!(open_fd_count() >= 3);
    }
}
