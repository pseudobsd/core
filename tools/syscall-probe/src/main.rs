// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! syscall-probe -- ITEM-091. Raw-syscall probe of the PS5 kernel's
//! numbers for `wait6` (677), `pipe2` (687), `procctl` (689) and
//! `ppoll` (690) -- the FreeBSD 11 additions PSDevWiki says live in
//! the 677-694 range (the SDK `sys/syscall.h` puts them at 532-545
//! instead, which if the wiki is right reach `regmgr_call` /
//! `evf_set` / `evf_clear`). Plus two controls both sources agree on:
//! `pipe` (42) and `wait4` (7).
//!
//! Every call goes through `libc::syscall(number, ...)`. The SDK libc's
//! own `wait6` / `procctl` / `ppoll` stubs (which call 0x214 / 0x220 /
//! 0x221) are NEVER called from this payload -- Decision 1 in ITEM-091
//! forbids invoking 532, 544 or 545.
//!
//! Output is unbuffered and goes to stdout AND
//! `/data/psshd/syscall-probe-result.txt` (same tee pattern as
//! `contrib/heap-probe`). One klog line per case on the PS5 target so
//! the wrapper's klog capture has independent evidence. Firmware
//! version is recorded via `ps5::fw_version()`.

// Link the std runtime glue on the PS5 target (see Cargo.toml).
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

use std::ffi::c_int;
use std::io::{self, Write};
use std::process::ExitCode;

/// PS5 kernel syscall numbers tested (PSDevWiki, 2026-09-13 snapshot).
const SYS_WAIT6:   c_int = 677;
const SYS_PIPE2:   c_int = 687;
const SYS_PROCCTL: c_int = 689;
const SYS_PPOLL:   c_int = 690;

/// Controls (agreed between the SDK header and the wiki).
const SYS_PIPE:    c_int = 42;
const SYS_WAIT4:   c_int = 7;

/// `wait6`/`procctl` idtype `P_PID`.
const P_PID: c_int = 0;

/// `wait6` options: `WNOHANG | WEXITED`.
const WNOHANG: c_int = 1;
const WEXITED: c_int = 4;

/// `pipe2` / `fcntl` flags (FreeBSD 11).
const O_CLOEXEC:  c_int = 0x0010_0000;
const FD_CLOEXEC: c_int = 1;

/// `procctl` command `PROC_REAP_STATUS` (FreeBSD 11 `sys/procctl.h`).
const PROC_REAP_STATUS: c_int = 4;

/// Expected errno (FreeBSD): 10 `ECHILD`.
const ECHILD: c_int = 10;

/// FreeBSD 11 `struct procctl_reaper_status`:
///   u_int rs_flags; u_int rs_children; u_int rs_descendants;
///   pid_t rs_reaper; pid_t rs_pid;      u_int rs_pad0[15];
#[repr(C)]
struct ProcctlReaperStatus {
    rs_flags: u32,
    rs_children: u32,
    rs_descendants: u32,
    rs_reaper: i32,
    rs_pid: i32,
    rs_pad0: [u32; 15],
}

/// FreeBSD `struct timespec` (64-bit `tv_sec`, 64-bit `tv_nsec` on PS5).
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

/// FreeBSD `struct pollfd`.
#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

const POLLIN: i16 = 0x0001;

/// Path the probe tees its full output to, so a standalone elfldr launch
/// (whose stdout goes to /dev/deci_stdout) can be read back over zsshd.
const RESULT_PATH: &str = "/data/psshd/syscall-probe-result.txt";

/// Writes to two sinks at once (stdout + the result file).
struct Tee<A: Write, B: Write> {
    a: A,
    b: B,
}

impl<A: Write, B: Write> Write for Tee<A, B> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.a.write(buf)?;
        self.b.write_all(buf)?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.a.flush()?;
        self.b.flush()
    }
}

#[cfg(target_vendor = "sie")]
fn klog(line: &str) {
    ps5::klog::log(line);
}

#[cfg(not(target_vendor = "sie"))]
fn klog(_line: &str) {}

#[cfg(target_vendor = "sie")]
fn fw_version_hex() -> String {
    format!("0x{:08x}", ps5::fw_version())
}

#[cfg(not(target_vendor = "sie"))]
fn fw_version_hex() -> String {
    "host-build (no console)".to_string()
}

fn errno_now() -> c_int {
    // FreeBSD libc: __error() returns a per-thread int*.
    unsafe { *libc::__error() }
}

/// Emit one case line and its klog line; `extra` carries case-specific
/// fields (post-call fd checks, reaper flags, etc.).
fn report(out: &mut impl Write, tag: &str, sysno: c_int, ret: i64, errno: c_int, extra: &str) {
    let line = format!(
        "syscall-probe: {tag} sysno={sysno} ret={ret} errno={errno} {extra}"
    );
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
    klog(&line);
}

/// Case 1: 677 wait6 of a non-existent pid. Expect -1 / ECHILD.
fn case_wait6(out: &mut impl Write) {
    let own = unsafe { libc::getpid() };
    // A pid very likely to be unused; we only want -1/ECHILD.
    let target = (own as i64).wrapping_add(1_000_000);
    let mut status: c_int = 0;
    let ret = unsafe {
        libc::syscall(
            SYS_WAIT6 as _,
            P_PID,
            target,
            &mut status as *mut _,
            WNOHANG | WEXITED,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };
    let verdict = if ret == -1 && errno == ECHILD {
        "verdict=wiki-confirmed(wait6)"
    } else if ret == 0 {
        "verdict=sdk-numbering-or-unexpected(ret==0; wait6 would not; SCE wiki would be regmgr_call)"
    } else {
        "verdict=unexpected"
    };
    report(
        out,
        "case1_wait6_677",
        SYS_WAIT6,
        ret,
        errno,
        &format!("target_pid={target} status_out={status} {verdict}"),
    );
}

/// Case 2: 687 pipe2(O_CLOEXEC). Expect 0 + two fds + FD_CLOEXEC set.
fn case_pipe2(out: &mut impl Write) {
    let mut fds: [c_int; 2] = [-1, -1];
    let ret = unsafe {
        libc::syscall(SYS_PIPE2 as _, fds.as_mut_ptr(), O_CLOEXEC)
    } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };

    let mut flag0: c_int = -1;
    let mut flag1: c_int = -1;
    if ret == 0 && fds[0] >= 0 && fds[1] >= 0 {
        flag0 = unsafe { libc::fcntl(fds[0], libc::F_GETFD) };
        flag1 = unsafe { libc::fcntl(fds[1], libc::F_GETFD) };
    }

    let cloexec_ok = flag0 != -1 && flag1 != -1
        && (flag0 & FD_CLOEXEC) != 0
        && (flag1 & FD_CLOEXEC) != 0;

    let verdict = if ret == 0 && fds[0] >= 0 && fds[1] >= 0 && cloexec_ok {
        "verdict=wiki-confirmed(pipe2)"
    } else if ret == 0 && fds[0] >= 0 && fds[1] >= 0 {
        "verdict=call-succeeded-but-CLOEXEC-missing"
    } else {
        "verdict=unexpected"
    };

    report(
        out,
        "case2_pipe2_687",
        SYS_PIPE2,
        ret,
        errno,
        &format!(
            "fd0={} fd1={} F_GETFD0=0x{:x} F_GETFD1=0x{:x} {verdict}",
            fds[0], fds[1], flag0 as u32, flag1 as u32
        ),
    );

    // Clean up any fds we got, then keep going.
    if fds[0] >= 0 { unsafe { libc::close(fds[0]) }; }
    if fds[1] >= 0 { unsafe { libc::close(fds[1]) }; }
}

/// Case 3: 689 procctl(P_PID, getpid(), PROC_REAP_STATUS, &rs). Read-only.
fn case_procctl(out: &mut impl Write) {
    let own = unsafe { libc::getpid() };
    let mut rs: ProcctlReaperStatus = unsafe { std::mem::zeroed() };
    let ret = unsafe {
        libc::syscall(
            SYS_PROCCTL as _,
            P_PID,
            own as i64,
            PROC_REAP_STATUS,
            &mut rs as *mut _ as *mut libc::c_void,
        )
    } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };

    // ENOTTY (25) is the plausible read-only denial on some reaper
    // configurations; a straight 0 is what the wiki's PROC_REAP_STATUS
    // predicts. A non-zero non-errno "ret" would be anomalous.
    let verdict = if ret == 0 {
        "verdict=wiki-confirmed(procctl)"
    } else if ret == -1 {
        "verdict=call-ran-but-rejected(see-errno)"
    } else {
        "verdict=unexpected"
    };

    report(
        out,
        "case3_procctl_689",
        SYS_PROCCTL,
        ret,
        errno,
        &format!(
            "pid={own} rs_flags=0x{:x} rs_children={} rs_descendants={} rs_reaper={} rs_pid={} {verdict}",
            rs.rs_flags, rs.rs_children, rs.rs_descendants, rs.rs_reaper, rs.rs_pid
        ),
    );
}

/// Case 4: 690 ppoll of a fresh pipe's read end with zero timeout.
/// Expect 0 ready.
fn case_ppoll(out: &mut impl Write) {
    let mut fds: [c_int; 2] = [-1, -1];
    let pret = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if pret != 0 {
        report(
            out,
            "case4_ppoll_690",
            SYS_PPOLL,
            -1,
            errno_now(),
            "verdict=setup-failed(pipe)",
        );
        return;
    }

    let mut pfd = PollFd {
        fd: fds[0],
        events: POLLIN,
        revents: 0,
    };
    let ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    let ret = unsafe {
        libc::syscall(
            SYS_PPOLL as _,
            &mut pfd as *mut _,
            1u64,
            &ts as *const _,
            std::ptr::null::<libc::c_void>(),
        )
    } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };

    let verdict = if ret == 0 && pfd.revents == 0 {
        "verdict=wiki-confirmed(ppoll)"
    } else if ret == -1 {
        "verdict=call-ran-but-rejected(see-errno)"
    } else {
        "verdict=unexpected"
    };

    report(
        out,
        "case4_ppoll_690",
        SYS_PPOLL,
        ret,
        errno,
        &format!("revents=0x{:x} {verdict}", pfd.revents as u16),
    );

    unsafe { libc::close(fds[0]); libc::close(fds[1]); }
}

/// Control 1: 42 pipe. Expect 0 and two new fds. On FreeBSD 11 the
/// raw `pipe(2)` returns the two fds in `rax`/`rdx`, but the libc
/// wrapper writes the C-style int[2] through its own arg -- the
/// `libc::pipe()` call covers that. We just want to confirm 42 is a
/// live call: it already is (`libc::pipe` goes to 42 via the SDK).
fn case_pipe_control(out: &mut impl Write) {
    let mut fds: [c_int; 2] = [-1, -1];
    // libc::pipe is the SDK wrapper for syscall 42.
    let ret = unsafe { libc::pipe(fds.as_mut_ptr()) } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };
    let ok = ret == 0 && fds[0] >= 0 && fds[1] >= 0;
    let verdict = if ok {
        "verdict=control-pipe-ok"
    } else {
        "verdict=control-pipe-FAIL"
    };
    report(
        out,
        "control_pipe_42",
        SYS_PIPE,
        ret,
        errno,
        &format!("fd0={} fd1={} {verdict}", fds[0], fds[1]),
    );
    if fds[0] >= 0 { unsafe { libc::close(fds[0]) }; }
    if fds[1] >= 0 { unsafe { libc::close(fds[1]) }; }
}

/// Control 2: 7 wait4(-1, &status, WNOHANG, NULL). With no children,
/// expect -1 + ECHILD. Raw syscall(7, ...) -- the SDK libc's `wait4`
/// stub is exported only as `_wait4` (versioned symbol `wait4@FBSD_1.0`
/// is not provided), so the raw path is the only portable one.
fn case_wait4_control(out: &mut impl Write) {
    let mut status: c_int = 0;
    let ret = unsafe {
        libc::syscall(
            SYS_WAIT4 as _,
            -1i64,
            &mut status as *mut _,
            WNOHANG,
            std::ptr::null_mut::<libc::c_void>(),
        )
    } as i64;
    let errno = if ret == -1 { errno_now() } else { 0 };
    let verdict = if ret == -1 && errno == ECHILD {
        "verdict=control-wait4-ok(ECHILD)"
    } else if ret == 0 {
        "verdict=control-wait4-no-children-no-errno(unexpected-but-not-destructive)"
    } else {
        "verdict=control-wait4-FAIL"
    };
    report(
        out,
        "control_wait4_7",
        SYS_WAIT4,
        ret,
        errno,
        &format!("status_out={status} {verdict}"),
    );
}

fn run_probe(out: &mut impl Write) {
    let fw = fw_version_hex();
    let pid = unsafe { libc::getpid() };
    let _ = writeln!(out, "syscall-probe: start pid={pid} fw={fw}");
    let _ = out.flush();
    klog(&format!("syscall-probe: start pid={pid} fw={fw}"));

    // Decision 1: never invoke 532 / 544 / 545. This probe tests only
    // 677 / 687 / 689 / 690, plus controls 42 / 7.
    case_pipe_control(out);
    case_wait4_control(out);
    case_wait6(out);
    case_pipe2(out);
    case_procctl(out);
    case_ppoll(out);

    let _ = writeln!(out, "syscall-probe: done");
    let _ = out.flush();
    klog("syscall-probe: done");
}

fn main() -> ExitCode {
    let stdout = std::io::stdout();
    match std::fs::File::create(RESULT_PATH) {
        Ok(f) => {
            let mut out = Tee { a: stdout.lock(), b: f };
            run_probe(&mut out);
        }
        Err(e) => {
            let mut out = stdout.lock();
            let _ = writeln!(
                out,
                "syscall-probe: cannot create {RESULT_PATH}: {e} -- stdout-only"
            );
            run_probe(&mut out);
        }
    }
    ExitCode::SUCCESS
}
