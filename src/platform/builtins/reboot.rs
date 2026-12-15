//! `reboot` rescue builtin, ported from zsshd `cmd_reboot` /
//! `power_builtin` / `power_request` (`src/app/shell.c`) and
//! `reboot_parse` (`src/app/reboot.c`), MIT.
//!
//! `reboot` asks the console to reboot through
//! `sceSystemServiceRequestReboot()` from `libSceSystemService`.
//! `reboot --check` raises and restores the privileges the request needs
//! and makes no request: the safe pre-check for a live run. Any other
//! operand prints the usage line and makes no request.
//!
//! # Why `reboot` runs in the parent, not in the rfork child
//!
//! Unlike every other builtin, `reboot` is NOT a child builtin: it is in
//! `super::PARENT_BUILTINS` and runs in the psshd process itself (on a
//! blocking thread), the way zsshd runs `reboot` in its session process.
//! The child cannot do it:
//!
//!   - The library has to be loaded with `dlopen`, which allocates and
//!     takes the runtime linker's lock. The rfork child must allocate
//!     nothing and take no lock (CLAUDE.md "Child-process scheme"): it is
//!     a copy of a multithreaded process, so a lock another thread held at
//!     the fork stays held forever in the child.
//!   - The request needs the system authid and full capabilities. The
//!     SDK's `kernel_set_ucred_*` calls work through descriptors the
//!     payload inherits from its loader, and an `RFCFDG` child starts with
//!     an empty descriptor table (zsshd `power_builtin`: "children make no
//!     kernel read or write").
//!
//! Loading `libSceSystemService` into the long-lived psshd process has a
//! cost of its own: a child started after the library is loaded freezes
//! the whole console when it exits (zsshd 2026-11-01; CLAUDE.md "PS5 SDK
//! rules"). So, as zsshd does with its `syssvc_lock`:
//!
//!   - the load runs inside `child::with_children_blocked`, which holds
//!     the spawn lock (no child is mid-fork during the load) and first
//!     sets the sticky "system service loaded" flag -- set before the
//!     `dlopen`, since even a failed load may leave the library mapped;
//!   - from then on `child::spawn_builtin` refuses every child
//!     (`SpawnError::SystemServiceLoaded`) until psshd restarts.
//!
//! A reboot that works takes the console down, so the refusal only shows
//! after a request that returned (failed). `reboot --check` never loads
//! the library and never sets the flag. The library is never linked:
//! `llvm-readelf -d build/psshd.elf` NEEDED must not list it, and the name
//! appears in the ELF only as the `dlopen` string below.
//!
//! The privilege window: like zsshd, the process's own authid and caps are
//! raised to the system values just around the request and put back on
//! every path that returns, so psshd does not run every session elevated.
//! While the window is open it covers the whole process (every thread),
//! as zsshd's does.
//!
//! On the host (`target_vendor` not `sie`) there is no console: the
//! request and `--check` print `reboot: only on the console` and return 1
//! without touching the flag. Only the argument handling is host-tested;
//! the request itself is checked live (ITEM-038 row 38.6).

use std::io::Write;

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
pub enum RebootAction {
    /// No operands: make the reboot request.
    Reboot,
    /// `--check`: raise and restore the privileges, no request.
    Check,
    /// Anything else: print the usage line, no request.
    Usage,
}

/// zsshd `reboot_parse`: no operands is a reboot, exactly `--check` is a
/// check, anything else is a usage error.
pub fn reboot_parse(args: &[&str]) -> RebootAction {
    match args {
        [] => RebootAction::Reboot,
        ["--check"] => RebootAction::Check,
        _ => RebootAction::Usage,
    }
}

/// The `reboot` builtin. Parent side (see the module doc): std is fine
/// here. Returns the exit status: 0 for a check that passed or a request
/// that returned success, 1 otherwise.
pub fn do_reboot(out: &mut dyn Write, args: &[&str]) -> i32 {
    match reboot_parse(args) {
        RebootAction::Usage => {
            let _ = out.write_all(b"reboot: usage: reboot [--check]\n");
            1
        }
        RebootAction::Check => console::check(out),
        RebootAction::Reboot => console::request(out),
    }
}

#[cfg(target_vendor = "sie")]
mod console {
    use core::ffi::{c_char, c_int};
    use std::io::Write;

    use super::super::super::child;

    /// The authid a process needs for a system service request like a
    /// reboot: zsshd `REBOOT_SYSTEM_AUTHID` (PS5), from the ps5-payload-sdk
    /// privilege sample (samples/test_privileges).
    const REBOOT_SYSTEM_AUTHID: u64 = 0x4800_0000_0001_0003;
    /// A full capability set, as in zsshd `reboot_elevate`.
    const FULL_CAPS: [u8; 16] = [0xff; 16];

    /// Not linked (module doc): opened by name at the point of use, as
    /// zsshd's `power_request` does.
    const SYSSVC_LIB: &[u8] = b"libSceSystemService.sprx\0";
    const REBOOT_SYM: &[u8] = b"sceSystemServiceRequestReboot\0";

    struct Saved {
        authid: u64,
        caps: [u8; 16],
    }

    /// zsshd `reboot_elevate`: save this process's authid and caps, then
    /// raise them. On a partial failure, put back whatever took.
    fn elevate(pid: libc::pid_t) -> Option<Saved> {
        let mut caps = [0u8; 16];
        // SAFETY: SDK kernel helpers on our own pid; `caps` is 16 bytes.
        let authid = unsafe { ps5_sys::kernel_get_ucred_authid(pid) };
        if authid == 0 || unsafe { ps5_sys::kernel_get_ucred_caps(pid, caps.as_mut_ptr()) } != 0 {
            return None;
        }
        let saved = Saved { authid, caps };
        // SAFETY: as above.
        let ok = unsafe {
            ps5_sys::kernel_set_ucred_authid(pid, REBOOT_SYSTEM_AUTHID) == 0
                && ps5_sys::kernel_set_ucred_caps(pid, FULL_CAPS.as_ptr()) == 0
        };
        if !ok {
            restore(pid, &saved);
            return None;
        }
        Some(saved)
    }

    /// zsshd `reboot_restore`. True when both calls succeeded.
    fn restore(pid: libc::pid_t, saved: &Saved) -> bool {
        // SAFETY: SDK kernel helpers on our own pid; `caps` is 16 bytes.
        let a = unsafe { ps5_sys::kernel_set_ucred_authid(pid, saved.authid) };
        let c = unsafe { ps5_sys::kernel_set_ucred_caps(pid, saved.caps.as_ptr()) };
        a == 0 && c == 0
    }

    /// `reboot --check`: confirm the elevation takes, then restore. Loads
    /// nothing.
    pub fn check(out: &mut dyn Write) -> i32 {
        // SAFETY: plain syscall.
        let pid = unsafe { libc::getpid() };
        let Some(saved) = elevate(pid) else {
            let _ = out.write_all(b"reboot: privilege elevation failed\n");
            return 1;
        };
        // SAFETY: SDK kernel helper on our own pid.
        let elevated = unsafe { ps5_sys::kernel_get_ucred_authid(pid) } == REBOOT_SYSTEM_AUTHID;
        let restored = restore(pid, &saved);
        if !elevated {
            let _ = out.write_all(b"reboot: check failed (authid did not elevate)\n");
            return 1;
        }
        if !restored {
            let _ = out.write_all(b"reboot: check failed (could not restore privileges)\n");
            return 1;
        }
        let _ = out.write_all(b"reboot: check ok (privileges elevate and restore; not rebooting)\n");
        0
    }

    /// zsshd `power_request` for reboot: `dlopen` the library, `dlsym` the
    /// call, make it. -1 when the library or the symbol cannot be
    /// resolved. Runs with child spawns blocked and the sticky flag set
    /// (module doc).
    fn request_reboot() -> i32 {
        child::with_children_blocked(|| {
            // SAFETY: NUL-terminated names; the resolved symbol has the
            // prototype zsshd calls it by, `int (void)`.
            unsafe {
                let lib = ps5_sys::dlopen(SYSSVC_LIB.as_ptr() as *const c_char, ps5_sys::RTLD_LAZY as c_int);
                if lib.is_null() {
                    return -1;
                }
                let sym = ps5_sys::dlsym(lib, REBOOT_SYM.as_ptr() as *const c_char);
                if sym.is_null() {
                    return -1;
                }
                let f: extern "C" fn() -> c_int = core::mem::transmute(sym);
                f()
            }
        })
    }

    /// `reboot`: elevate, make the request, restore on every path that
    /// returns. A request that works takes the console down, so it may
    /// not return.
    pub fn request(out: &mut dyn Write) -> i32 {
        // SAFETY: plain syscall.
        let pid = unsafe { libc::getpid() };
        let Some(saved) = elevate(pid) else {
            let _ = out.write_all(b"reboot: privilege elevation failed\n");
            return 1;
        };
        let rc = request_reboot();
        restore(pid, &saved);
        if rc != 0 {
            let _ = writeln!(out, "reboot: err 0x{:08x}", rc as u32);
            return 1;
        }
        let _ = out.write_all(b"reboot: requested\n");
        0
    }
}

#[cfg(not(target_vendor = "sie"))]
mod console {
    use std::io::Write;

    /// Host: no console to reboot. The flag is left alone.
    pub fn check(out: &mut dyn Write) -> i32 {
        let _ = out.write_all(b"reboot: only on the console\n");
        1
    }

    /// Host: no console to reboot. The flag is left alone.
    pub fn request(out: &mut dyn Write) -> i32 {
        let _ = out.write_all(b"reboot: only on the console\n");
        1
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use super::super::super::child::system_service_loaded;

    #[test]
    fn reboot_parse_actions() {
        assert_eq!(reboot_parse(&[]), RebootAction::Reboot);
        assert_eq!(reboot_parse(&["--check"]), RebootAction::Check);
        assert_eq!(reboot_parse(&["now"]), RebootAction::Usage);
        assert_eq!(reboot_parse(&["--check", "x"]), RebootAction::Usage);
        assert_eq!(reboot_parse(&["-check"]), RebootAction::Usage);
        assert_eq!(reboot_parse(&[""]), RebootAction::Usage);
    }

    #[test]
    fn reboot_refuses_operands_with_usage() {
        for args in [&["now"][..], &["-f"], &["--check", "--check"]] {
            let mut out = Vec::new();
            assert_eq!(do_reboot(&mut out, args), 1);
            assert_eq!(out, b"reboot: usage: reboot [--check]\n");
        }
        assert!(!system_service_loaded());
    }

    #[test]
    fn reboot_on_host_makes_no_request_and_sets_no_flag() {
        for args in [&[][..], &["--check"]] {
            let mut out = Vec::new();
            assert_eq!(do_reboot(&mut out, args), 1);
            assert_eq!(out, b"reboot: only on the console\n");
        }
        assert!(!system_service_loaded());
    }
}
