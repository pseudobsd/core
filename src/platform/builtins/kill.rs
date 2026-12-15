//! `kill` rescue builtin, ported from zsshd `cmd_kill`
//! (`src/app/shell.c`) and `kill_parse` (`src/app/proc.c`), MIT.
//! Child-safe: see `super` (mod.rs) for the rules.
//!
//! `kill [-SIGNAL | -s SIGNAL] PID...` sends SIGNAL (default TERM) to each
//! PID; `kill -l` lists the signal names. SIGNAL is a number 0..=31 or a
//! name from `SIGNALS`, with or without `SIG`. Every operand is checked
//! before any signal is sent, so a bad PID late in the list sends
//! nothing. PIDs must be positive decimal numbers of at most 9 digits:
//! `0` and negative values (process groups, "every process") are refused.
//!
//! The parent of the builtin's child is the psshd daemon itself
//! (`rfork_thread` in `child.rs`), so `kill` refuses `getppid()`, as zsshd
//! refuses its daemon's pid: signalling it would end every session.
//!
//! On the console `kill` is a raw syscall (SDK `sys/syscall.h` `SYS_kill`
//! 37); on the host, `libc::kill`.

use std::io::{self, Write};

use super::sys::{fmt_u64, report};

/// zsshd's signal-name table, numbers from PS5 payload SDK v0.45
/// `target/include/sys/signal.h` (FreeBSD; macOS agrees for all of these).
pub const SIGNALS: &[(&str, i32)] = &[
    ("HUP", 1),
    ("INT", 2),
    ("QUIT", 3),
    ("ILL", 4),
    ("ABRT", 6),
    ("FPE", 8),
    ("KILL", 9),
    ("SEGV", 11),
    ("PIPE", 13),
    ("ALRM", 14),
    ("TERM", 15),
    ("USR1", 30),
    ("USR2", 31),
    ("STOP", 17),
    ("CONT", 19),
];

/// SIGTERM, the default.
pub const SIGTERM: i32 = 15;

/// What a `kill` command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum KillCmd {
    /// `kill -l`.
    List,
    /// Send `sig` to the PIDs at `args[first..]` (all already checked).
    Send { sig: i32, first: usize },
}

/// Why a `kill` command line was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum KillErr {
    BadSignal,
    BadPid,
    NoPid,
}

/// A plain decimal of 1..=9 digits (zsshd `parse_uint`).
fn parse_uint(s: &str) -> Option<i32> {
    if s.is_empty() || s.len() > 9 {
        return None;
    }
    let mut v: i32 = 0;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as i32;
    }
    Some(v)
}

/// A signal operand: `9`, `KILL` or `SIGKILL` (zsshd `parse_signal`).
pub fn parse_signal(s: &str) -> Option<i32> {
    if let Some(n) = parse_uint(s) {
        return if n <= 31 { Some(n) } else { None };
    }
    let name = s.strip_prefix("SIG").unwrap_or(s);
    SIGNALS.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// A PID operand: a positive decimal.
pub fn parse_pid(s: &str) -> Option<i32> {
    parse_uint(s).filter(|&p| p > 0)
}

/// Parse `kill`'s operands (no allocation: the PIDs stay in `args`).
pub fn parse_kill(args: &[&str]) -> Result<KillCmd, KillErr> {
    let mut i = 0;
    let mut sig = SIGTERM;
    match args.first() {
        Some(&"-l") => return Ok(KillCmd::List),
        Some(&"-s") => {
            sig = args.get(1).and_then(|s| parse_signal(s)).ok_or(KillErr::BadSignal)?;
            i = 2;
        }
        Some(a) if a.len() > 1 && a.starts_with('-') => {
            sig = parse_signal(a.get(1..).unwrap_or("")).ok_or(KillErr::BadSignal)?;
            i = 1;
        }
        _ => {}
    }
    let pids = args.get(i..).unwrap_or(&[]);
    if pids.is_empty() {
        return Err(KillErr::NoPid);
    }
    if pids.iter().any(|p| parse_pid(p).is_none()) {
        return Err(KillErr::BadPid);
    }
    Ok(KillCmd::Send { sig, first: i })
}

const USAGE: &[u8] = b"kill: usage: kill [-SIGNAL | -s SIGNAL] <pid>... | kill -l\n";

/// `kill`: status 0 if every signal was sent; 1 on a usage error, a
/// refused or failed PID (the others are still signalled), or a failed
/// write.
pub fn do_kill(out: &mut dyn Write, args: &[&str]) -> i32 {
    kill_impl(out, args).unwrap_or(1)
}

fn kill_impl(out: &mut dyn Write, args: &[&str]) -> io::Result<i32> {
    let (sig, first) = match parse_kill(args) {
        Ok(KillCmd::List) => {
            write_list(out)?;
            return Ok(0);
        }
        Ok(KillCmd::Send { sig, first }) => (sig, first),
        Err(e) => {
            match e {
                KillErr::BadSignal => out.write_all(b"kill: unknown signal\n")?,
                KillErr::BadPid => out.write_all(b"kill: pids must be positive numbers\n")?,
                KillErr::NoPid => {}
            }
            out.write_all(USAGE)?;
            return Ok(1);
        }
    };
    // SAFETY: plain syscall, async-signal-safe.
    let daemon = unsafe { libc::getppid() };
    let mut rc = 0;
    for a in args.get(first..).unwrap_or(&[]) {
        let Some(pid) = parse_pid(a) else {
            // parse_kill checked every operand; unreachable in practice.
            rc = 1;
            continue;
        };
        if pid == daemon {
            out.write_all(b"kill: ")?;
            out.write_all(a.as_bytes())?;
            out.write_all(b": refusing to signal this session's own daemon\n")?;
            rc = 1;
            continue;
        }
        if let Err(e) = send(pid, sig) {
            report(out, b"kill", a.as_bytes(), e)?;
            rc = 1;
        }
    }
    Ok(rc)
}

/// `%2d) SIG%s\n` per `SIGNALS` entry, as zsshd prints `kill -l`.
fn write_list(out: &mut dyn Write) -> io::Result<()> {
    let mut nb = [0u8; 20];
    for (name, num) in SIGNALS {
        let d = fmt_u64(&mut nb, *num as u64);
        if d.len() < 2 {
            out.write_all(b" ")?;
        }
        out.write_all(d)?;
        out.write_all(b") SIG")?;
        out.write_all(name.as_bytes())?;
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// `kill(pid, sig)`. `Err(errno)` on failure. pkill and killall send
/// through here too (`do_kill`).
fn send(pid: i32, sig: i32) -> Result<(), i32> {
    #[cfg(target_vendor = "sie")]
    {
        /// SDK `sys/syscall.h` `SYS_kill`.
        const SYS_KILL: core::ffi::c_int = 37;
        // SAFETY: plain syscall with two ints.
        let r = unsafe { libc::syscall(SYS_KILL, pid as core::ffi::c_int, sig as core::ffi::c_int) };
        if r != 0 {
            return Err(super::sys::errno());
        }
        Ok(())
    }
    #[cfg(not(target_vendor = "sie"))]
    {
        // SAFETY: plain syscall.
        if unsafe { libc::kill(pid, sig) } != 0 {
            return Err(super::sys::errno());
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    fn run(args: &[&str]) -> (i32, String) {
        let mut out = Vec::new();
        let rc = do_kill(&mut out, args);
        (rc, String::from_utf8(out).unwrap())
    }

    #[test]
    fn kill_parses_numeric_and_named_signals() {
        assert_eq!(parse_kill(&["-9", "42"]), Ok(KillCmd::Send { sig: 9, first: 1 }));
        assert_eq!(parse_kill(&["-TERM", "42"]), Ok(KillCmd::Send { sig: 15, first: 1 }));
        assert_eq!(parse_kill(&["-SIGKILL", "1", "2"]), Ok(KillCmd::Send { sig: 9, first: 1 }));
        assert_eq!(parse_kill(&["-s", "HUP", "7"]), Ok(KillCmd::Send { sig: 1, first: 2 }));
        assert_eq!(parse_kill(&["42"]), Ok(KillCmd::Send { sig: SIGTERM, first: 0 }));
        assert_eq!(parse_kill(&["-0", "42"]), Ok(KillCmd::Send { sig: 0, first: 1 }));
        assert_eq!(parse_kill(&["-l"]), Ok(KillCmd::List));
    }

    #[test]
    fn kill_refuses_bad_signals_and_pids() {
        assert_eq!(parse_kill(&["-32", "42"]), Err(KillErr::BadSignal));
        assert_eq!(parse_kill(&["-BOGUS", "42"]), Err(KillErr::BadSignal));
        assert_eq!(parse_kill(&["-s"]), Err(KillErr::BadSignal));
        assert_eq!(parse_kill(&["-9", "abc"]), Err(KillErr::BadPid));
        assert_eq!(parse_kill(&["0"]), Err(KillErr::BadPid));
        assert_eq!(parse_kill(&["42", "-1"]), Err(KillErr::BadPid));
        assert_eq!(parse_kill(&["1234567890"]), Err(KillErr::BadPid));
        // `kill -1` is signal 1 with no pid, never "every process".
        assert_eq!(parse_kill(&["-1"]), Err(KillErr::NoPid));
        assert_eq!(parse_kill(&[]), Err(KillErr::NoPid));
    }

    #[test]
    fn kill_bad_pid_is_status_1_with_usage() {
        let (rc, s) = run(&["-9", "abc"]);
        assert_eq!(rc, 1);
        assert_eq!(
            s,
            "kill: pids must be positive numbers\n\
             kill: usage: kill [-SIGNAL | -s SIGNAL] <pid>... | kill -l\n"
        );
        let (rc, s) = run(&["-NOPE", "5"]);
        assert_eq!(rc, 1);
        assert!(s.starts_with("kill: unknown signal\n"), "{s}");
        let (rc, s) = run(&[]);
        assert_eq!(rc, 1);
        assert_eq!(s, "kill: usage: kill [-SIGNAL | -s SIGNAL] <pid>... | kill -l\n");
    }

    #[test]
    fn kill_missing_process_is_status_1_with_reason() {
        // pid_max is 99999 on both FreeBSD and macOS: no such process.
        let (rc, s) = run(&["-0", "999999999"]);
        assert_eq!(rc, 1);
        assert_eq!(s, "kill: 999999999: no such process\n");
    }

    #[test]
    fn kill_refuses_the_daemon_pid() {
        // In the test process, getppid() plays the daemon's part.
        let ppid = unsafe { libc::getppid() }.to_string();
        let (rc, s) = run(&["-0", &ppid]);
        assert_eq!(rc, 1);
        assert_eq!(s, format!("kill: {ppid}: refusing to signal this session's own daemon\n"));
    }

    #[test]
    fn kill_sends_the_signal() {
        for (flag, want) in [("-9", 9), ("-TERM", 15)] {
            let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id().to_string();
            let (rc, s) = run(&[flag, &pid]);
            assert_eq!((rc, s.as_str()), (0, ""));
            let st = child.wait().unwrap();
            assert_eq!(st.signal(), Some(want), "{flag}");
        }
    }

    #[test]
    fn kill_list_prints_every_name() {
        let (rc, s) = run(&["-l"]);
        assert_eq!(rc, 0);
        assert!(s.starts_with(" 1) SIGHUP\n 2) SIGINT\n"), "{s}");
        assert!(s.contains(" 9) SIGKILL\n11) SIGSEGV\n"), "{s}");
        assert!(s.contains("15) SIGTERM\n"), "{s}");
        assert_eq!(s.lines().count(), SIGNALS.len());
    }
}
