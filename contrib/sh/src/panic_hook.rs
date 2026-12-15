// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #74.2: fork-child panic hook.
//!
//! The forked `sh` child (ForkSh / ForkApplet / forkd-test applet-probe
//! bodies) can enter `std::panicking::panic_with_hook` with its
//! `std::panicking::HOOK` static in an unexpected state. #74.1b (clean
//! known-good boot, trimmed sh -c loop repro, 2026-11-23) caught a
//! nested-sh SIGSEGV at `panic_with_hook`'s `callq *0x28(%r14)` with
//! fault address 0x0 (Checked via THREAD_REG_INFO entry[1] + disasm);
//! r14 is loaded from `HOOK+0x10` (the fat-pointer data slot of the
//! `Hook::Custom` enum variant), and `0x28` is the `Fn::call` vtable
//! slot. So the fork child's HOOK enum tag was `Custom` with a
//! garbage vtable -- consistent with the "seeded boot: libstd .bss
//! COW residue" shape that #69/#71 established for similar fork-child
//! state inconsistencies. The crash is in the panic REPORTING path,
//! not the original panic trigger (which went unrecorded).
//!
//! Fix: install a null-safe hook in every fork-child entry point
//! right after the fork, BEFORE any work that could panic. The hook
//! writes the panic info to fd 2 with raw `libc::write` (best-effort;
//! #165.8 moved it off `std::io::stderr()`), then raises SIGABRT
//! via `std::process::abort()`. Syscore reaps the signaled crash so
//! the parent sees `raw=0` + no status byte, which
//! `proto::decode_status(0, None)` classifies as `ExitStatus::Crashed`
//! (contrib/sh/src/forkd.rs reap path's expected shape). `set_hook`'s
//! `Box::new` allocates ONCE at install time in the fork child
//! (single-threaded at every fork point per CLAUDE.md "Child-process
//! scheme"); no alloc in the hook body itself.
//!
//! Pi review 2026-11-23 20:35 PST ranked this the top fix: it
//! overwrites the corrupted enum tag + box with a fresh, valid
//! `Hook::Custom(valid_box)` that short-circuits the default_hook's
//! formatting/backtrace path entirely. Compared to the alternatives:
//! `panic = "abort"` is already set in Cargo.toml but does NOT skip
//! the hook (`panic_with_hook` runs the hook first, then `__rust_start_panic`),
//! and `std::rt::init` does not set the hook at all.
//!
//! Pi review 2026-11-23 20:40 PST (post-diff) corrected: use
//! `std::process::abort()` for SIGABRT (NOT `_exit(134)` -- that
//! would decode as `Exited(134)`, not `Crashed`, and silently
//! downgrade the server's 65.16/65.17 safety-net observations).
//!
//! Host-portable (no PS5-specific calls) so the host test in
//! host-tests/tests/forkd_panic_hook.rs can drive it from a plain
//! `libc::fork()` child.

/// Install a null-safe panic hook that writes the panic info to
/// fd 2 (raw `libc::write`, best-effort) and raises SIGABRT via `std::process::abort()`.
/// Safe to call multiple times (each call replaces the previous hook).
pub fn install_fork_child_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        // ITEM-079 #79.10: klog FIRST, before the stderr write, so a
        // dead/full/redirected stderr pipe does not hide the panic
        // (79.9's `pid=118` fork child exited after iter 1 with no
        // stderr line, so stderr is not a reliable sole channel).
        // The klog line carries the panic location + message; its
        // allocation/format risk is identical to the writeln! below,
        // so moving it earlier adds no new failure mode. `forkd-test
        // + target_vendor=sie` gated so production builds are
        // unaffected.
        #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
        {
            let loc = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "?".to_string());
            let msg = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_else(|| format!("{}", info));
            psshd::platform::klog(&format!(
                "forkd: child-panic pid={} loc={} msg={}",
                unsafe { libc::getpid() },
                loc,
                msg,
            ));
        }
        // Best-effort write of the panic location + message to fd 2,
        // formatted into a fixed stack buffer and written with raw
        // `libc::write` -- never through `std::io::stderr()`.
        //
        // #165.8 (2026-12-08): the std path lost a panic. A forked
        // `cp --version` (uutils 0.13.0) panicked while std's stderr
        // `RefCell` was already borrowed; this hook's own
        // `stderr().lock()` + `writeln!` then hit `borrow_mut`
        // (pinned nightly std/src/io/stdio.rs:1089:20, `BorrowMutError`)
        // and std aborted with "thread panicked while processing
        // panic", so the first panic's location and message never
        // reached the session. Raw fd 2 touches no std lock or
        // `RefCell` and cannot panic in the hook. The buffer truncates
        // a message longer than it; no allocation in the hook body.
        //
        // NOTE on a FULL pipe: a blocking write would stall here
        // before reaching abort(), which would turn a clean crash into
        // a hang (pi review 2026-11-23 20:40 PST). The fork-child's
        // stderr is the client-connected pipe from
        // `src/platform/forkd/plan.rs`; the client is expected to
        // drain it (and on a crash, the client closes the pipe, which
        // turns our write into EPIPE, not a block). Same blocking risk
        // the std path had.
        {
            use std::fmt::Write as _;
            let mut buf = StackBuf::new();
            let _ = write!(buf, "fork-child panic: {}", info);
            buf.write_line_to_fd(2);
        }
        // Abort via SIGABRT. The fork server's
        // `proto::decode_status(0, None)` classifies this as
        // `ExitStatus::Crashed` (the exact shape the 65.16/65.17
        // safety-net rows look for). Do NOT replace with `_exit(N)`:
        // that decodes as `Exited(N)`, not `Crashed`, and the server
        // would silently stop flipping the applet-fork-disabled flag
        // on these crashes.
        std::process::abort();
    }));
}

/// Fixed-size, allocation-free `fmt::Write` sink for the panic hook.
/// Text past `CAP - 1` bytes is dropped (one byte stays for the
/// newline); a cut may split a UTF-8 sequence, which is harmless on a
/// diagnostic line.
struct StackBuf {
    buf: [u8; StackBuf::CAP],
    len: usize,
}

impl StackBuf {
    const CAP: usize = 1024;

    fn new() -> Self {
        StackBuf { buf: [0; StackBuf::CAP], len: 0 }
    }

    /// Append a newline and write the whole buffer to `fd` with raw
    /// `libc::write`, retrying on EINTR and short writes, giving up
    /// silently on any other error.
    fn write_line_to_fd(&mut self, fd: libc::c_int) {
        self.buf[self.len] = b'\n';
        let total = self.len + 1;
        let mut off = 0;
        while off < total {
            // SAFETY: the pointer and length stay inside `self.buf`.
            let n = unsafe {
                libc::write(fd, self.buf[off..total].as_ptr() as *const libc::c_void, total - off)
            };
            if n > 0 {
                off += n as usize;
            } else if n < 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
            {
                continue;
            } else {
                return;
            }
        }
    }
}

impl std::fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let room = StackBuf::CAP - 1 - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Host-only sanity: the hook is installable without panicking and
    // the installation itself doesn't abort. Not a repro of the fork-
    // child bug; the full test is in host-tests/tests/forkd_panic_hook.rs
    // which fork()s a child and asserts the child's exit shape.
    #[test]
    fn install_is_safe_to_call() {
        // Save and restore the prior hook so parallel host tests are
        // not affected by this one's side effect.
        let prior = std::panic::take_hook();
        install_fork_child_panic_hook();
        let _ = std::panic::take_hook();
        std::panic::set_hook(prior);
    }
}
