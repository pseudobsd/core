//! `uptime [-s | -v]` rescue builtin (#159; `-v` #166.1), written from zsshd's `uptime`
//! behaviour (`src/app/shell.c` `cmd_uptime`, `src/app/timeutil.c`
//! `uptime_format`), not its code. Child-safe: see `super` (mod.rs) for the
//! rules. `clock_gettime` only, no heap, no `localtime`.
//!
//! - `uptime`: `up N min`, `up H:MM`, or `up D day(s), H:MM`, from
//!   `CLOCK_UPTIME`, which keeps counting through rest mode (zsshd's note:
//!   `kern.boottime` is moved forward by the time spent asleep).
//! - `uptime -s`: the boot time, `YYYY-MM-DD HH:MM:SS UTC`, as the console's
//!   clock (`CLOCK_REALTIME`) minus `CLOCK_UPTIME`, subtracted in
//!   nanoseconds and rounded to the second (whole seconds alone would flip
//!   between two values within one boot). `tools/console-run.sh` reads
//!   this line to tell boots apart (#88), within `CONSOLE_RUN_BOOT_TOL`
//!   (60 s), and parses it as UTC (`calendar.timegm`), so it is printed in
//!   UTC and says so: zsshd's reading has no zone (local time), and the tool
//!   tells the two apart by the ` UTC` (ITEM-161 review fix: readings through
//!   either maintenance shell are compared). It still moves if the console's
//!   clock is stepped.
//!
//! - `uptime -v` (#166.1): both raw sources, as zsshd prints them:
//!   `kern.boottime: S.UUUUUU (now - boottime = N s)` (the `(...)` only when
//!   the clock reads) or `kern.boottime: unavailable`, then
//!   `CLOCK_UPTIME: S.NNNNNNNNN s` or `CLOCK_UPTIME: unavailable`; status 1
//!   only when neither source answers. `kern.boottime` is one `__sysctl`
//!   into a stack `timeval`: still alloc-free and child-safe.
//!
//! Differences from zsshd: `-s` is always UTC (zsshd printed local
//! time, which needs `localtime_r`: a lock and a time-zone file read, not
//! allowed in a forked child); no `kern.boottime` fallback when the clock
//! cannot be read (an error instead).

use std::io::Write;

use super::sys::{errno, errno_text, Line};

/// The clock that counts since boot, rest mode included.
#[cfg(target_vendor = "sie")]
const UPTIME_CLOCK: libc::clockid_t = libc::CLOCK_UPTIME;
/// The Mac host has no `CLOCK_UPTIME`; tests only check the output's shape.
#[cfg(not(target_vendor = "sie"))]
const UPTIME_CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;

// PS5 payload SDK v0.45 `time.h`: `CLOCK_REALTIME` 0, `CLOCK_UPTIME` 5.
#[cfg(target_vendor = "sie")]
const _: () = assert!(libc::CLOCK_REALTIME == 0 && libc::CLOCK_UPTIME == 5);

/// `uptime [-s | -v]`. Status 0; 1 on a usage error, an unreadable clock
/// (for `-v`: neither source), or a failed write.
pub fn do_uptime(out: &mut dyn Write, args: &[&str]) -> i32 {
    let since = match args {
        [] => false,
        ["-s"] => true,
        ["-v"] => return verbose(out),
        _ => {
            let _ = out.write_all(b"uptime: usage: uptime [-s | -v]\n");
            return 1;
        }
    };
    let up = match clock(UPTIME_CLOCK) {
        Ok(t) => t,
        Err(e) => return clock_err(out, e),
    };
    let line = if since {
        let now = match clock(libc::CLOCK_REALTIME) {
            Ok(t) => t,
            Err(e) => return clock_err(out, e),
        };
        fmt_utc(boot_secs(now, up))
    } else {
        fmt_uptime(up.0)
    };
    match out.write_all(line.bytes()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// `uptime -v`: `kern.boottime` and `CLOCK_UPTIME` raw, zsshd's lines.
fn verbose(out: &mut dyn Write) -> i32 {
    let boot = boottime();
    let up = clock(UPTIME_CLOCK);
    let now = clock(libc::CLOCK_REALTIME);
    let (l1, l2) = fmt_verbose(boot, up.ok(), now.ok());
    if out.write_all(l1.bytes()).and_then(|_| out.write_all(l2.bytes())).is_err() {
        return 1;
    }
    if boot.is_none() && up.is_err() {
        let _ = out.write_all(b"uptime: cannot read boot time or uptime clock\n");
        return 1;
    }
    0
}

/// The two `-v` lines from `kern.boottime` (seconds, microseconds),
/// `CLOCK_UPTIME` and `CLOCK_REALTIME` (seconds, nanoseconds), each
/// `None` when it could not be read.
fn fmt_verbose(boot: Option<(i64, i64)>, up: Option<(i64, i64)>, now: Option<(i64, i64)>) -> (Line, Line) {
    let mut a = Line::new();
    a.push(b"kern.boottime: ");
    match boot {
        Some((s, us)) => {
            a.inum(s);
            a.push(b".");
            a.numw(us.max(0) as u64, 6);
            if let Some((n, _)) = now {
                a.push(b" (now - boottime = ");
                a.inum(n.saturating_sub(s));
                a.push(b" s)");
            }
        }
        None => a.push(b"unavailable"),
    }
    a.push(b"\n");
    let mut b = Line::new();
    b.push(b"CLOCK_UPTIME: ");
    match up {
        Some((s, ns)) => {
            b.inum(s);
            b.push(b".");
            b.numw(ns.max(0) as u64, 9);
            b.push(b" s");
        }
        None => b.push(b"unavailable"),
    }
    b.push(b"\n");
    (a, b)
}

/// `kern.boottime` (`{CTL_KERN, KERN_BOOTTIME}`, SDK `sys/sysctl.h` 1, 21)
/// as (seconds, microseconds); `None` when the kernel does not answer or
/// says 0 (zsshd's `read_boottime`). One raw `__sysctl` (SDK
/// `sys/syscall.h` `SYS___sysctl` 202) into a stack `timeval` (SDK
/// `sys/_timeval.h`: `time_t`, `long`, 16 bytes on amd64). The same
/// syscall number `ps.rs` already reads the process table with live.
#[cfg(target_vendor = "sie")]
fn boottime() -> Option<(i64, i64)> {
    #[repr(C)]
    struct Timeval {
        sec: i64,
        usec: i64,
    }
    const SYS___SYSCTL: libc::c_int = 202;
    let mib: [libc::c_int; 2] = [1, 21];
    let mut tv = Timeval { sec: 0, usec: 0 };
    let mut len: usize = core::mem::size_of::<Timeval>();
    // SAFETY: `mib` is live for 2 ints, `tv` is writable for `len` bytes,
    // `len` is a live usize; no new value is passed.
    let r = unsafe {
        libc::syscall(
            SYS___SYSCTL,
            mib.as_ptr(),
            2 as libc::c_uint,
            &mut tv as *mut Timeval,
            &mut len as *mut usize,
            core::ptr::null::<u8>(),
            0usize,
        )
    };
    if r != 0 || len < core::mem::size_of::<Timeval>() || tv.sec == 0 {
        return None;
    }
    Some((tv.sec, tv.usec))
}

/// Host stand-in: the host's own `kern.boottime` (`CTL_KERN` 1,
/// `KERN_BOOTTIME` 21 on macOS and FreeBSD alike).
#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn boottime() -> Option<(i64, i64)> {
    let mut mib: [libc::c_int; 2] = [1, 21];
    let mut tv = libc::timeval { tv_sec: 0, tv_usec: 0 };
    let mut len = core::mem::size_of::<libc::timeval>();
    // SAFETY: as the console version.
    let r = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            &mut tv as *mut libc::timeval as *mut libc::c_void,
            &mut len,
            core::ptr::null_mut(),
            0,
        )
    };
    if r != 0 || tv.tv_sec == 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some((tv.tv_sec as i64, tv.tv_usec as i64))
}

/// Any other host has no `kern.boottime`.
#[cfg(all(not(target_vendor = "sie"), not(any(target_os = "macos", target_os = "freebsd"))))]
fn boottime() -> Option<(i64, i64)> {
    None
}

/// Clock `id` as (seconds, nanoseconds).
fn clock(id: libc::clockid_t) -> Result<(i64, i64), i32> {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a writable timespec.
    if unsafe { libc::clock_gettime(id, &mut ts) } != 0 {
        return Err(errno());
    }
    #[allow(clippy::unnecessary_cast)] // tv_nsec is c_long: i64 here, not on every host
    Ok((ts.tv_sec, ts.tv_nsec as i64))
}

/// `now - up` in whole seconds, rounded to the nearest (half up).
fn boot_secs(now: (i64, i64), up: (i64, i64)) -> i64 {
    let ns = (now.0 - up.0) as i128 * 1_000_000_000 + (now.1 - up.1) as i128;
    (ns + 500_000_000).div_euclid(1_000_000_000) as i64
}

fn clock_err(out: &mut dyn Write, e: i32) -> i32 {
    let _ = out
        .write_all(b"uptime: cannot read the clock: ")
        .and_then(|_| out.write_all(errno_text(e)))
        .and_then(|_| out.write_all(b"\n"));
    1
}

/// `seconds` as zsshd's `uptime_format`, plus `\n`.
fn fmt_uptime(seconds: i64) -> Line {
    let mins = seconds.max(0) as u64 / 60;
    let (days, hours, rem) = (mins / (24 * 60), (mins / 60) % 24, mins % 60);
    let mut b = Line::new();
    b.push(b"up ");
    if days > 0 {
        b.num(days);
        b.push(if days == 1 { b" day, " } else { b" days, " });
        b.num(hours);
        b.push(b":");
        b.num2(rem);
    } else if hours > 0 {
        b.num(hours);
        b.push(b":");
        b.num2(rem);
    } else {
        b.num(rem);
        b.push(b" min");
    }
    b.push(b"\n");
    b
}

/// Unix time `t` as `YYYY-MM-DD HH:MM:SS UTC\n`. Dates before 1970
/// print as 1970-01-01 00:00:00 (a boot time is never that early).
fn fmt_utc(t: i64) -> Line {
    let t = t.max(0) as u64;
    let (days, secs) = (t / 86400, t % 86400);
    let (y, m, d) = civil_from_days(days);
    let mut b = Line::new();
    b.num(y);
    b.push(b"-");
    b.num2(m);
    b.push(b"-");
    b.num2(d);
    b.push(b" ");
    b.num2(secs / 3600);
    b.push(b":");
    b.num2(secs / 60 % 60);
    b.push(b":");
    b.num2(secs % 60);
    b.push(b" UTC\n");
    b
}

/// `(year, month, day)` of the day `days` after 1970-01-01 (proleptic
/// Gregorian): Howard Hinnant's `civil_from_days`, for days >= 0.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    fn up(s: i64) -> String {
        String::from_utf8(fmt_uptime(s).bytes().to_vec()).unwrap()
    }

    fn utc(t: i64) -> String {
        String::from_utf8(fmt_utc(t).bytes().to_vec()).unwrap()
    }

    #[test]
    fn boot_secs_rounds_instead_of_truncating() {
        // Same boot, read either side of a second boundary: one answer.
        assert_eq!(boot_secs((1000, 100), (10, 200)), 990);
        assert_eq!(boot_secs((1000, 900_000_000), (10, 0)), 991);
        assert_eq!(boot_secs((1001, 0), (10, 100_000_000)), 991);
        assert_eq!(boot_secs((1000, 400_000_000), (10, 950_000_000)), 989);
        assert_eq!(boot_secs((1000, 400_000_000), (10, 900_000_000)), 990);
    }

    #[test]
    fn uptime_format_matches_zsshd() {
        assert_eq!(up(0), "up 0 min\n");
        assert_eq!(up(-5), "up 0 min\n");
        assert_eq!(up(59 * 60 + 59), "up 59 min\n");
        assert_eq!(up(3600), "up 1:00\n");
        assert_eq!(up(105 * 60), "up 1:45\n");
        assert_eq!(up(86400 + 3 * 3600 + 7 * 60), "up 1 day, 3:07\n");
        assert_eq!(up(3 * 86400), "up 3 days, 0:00\n");
    }

    #[test]
    fn utc_format_matches_timegm() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC\n");
        // 2026-12-07 17:42:43 PST = 2026-12-08 01:42:43 UTC.
        assert_eq!(utc(1_796_694_163), "2026-12-08 01:42:43 UTC\n");
        // Leap day and the 2000 / 2100 century rules.
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC\n");
        assert_eq!(utc(4_107_542_400), "2100-03-01 00:00:00 UTC\n");
        assert_eq!(utc(1_709_251_199), "2024-02-29 23:59:59 UTC\n");
    }

    #[test]
    fn uptime_runs_and_rejects_bad_args() {
        let mut out = Vec::new();
        assert_eq!(do_uptime(&mut out, &[]), 0);
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("up ") && s.ends_with('\n'), "{s}");
        let mut out = Vec::new();
        assert_eq!(do_uptime(&mut out, &["-s"]), 0);
        let s = String::from_utf8(out).unwrap();
        // The shape tools/console-run.sh accepts (boot_parse): 19 bytes, " UTC".
        let b = s.trim_end().strip_suffix(" UTC").expect("says UTC").as_bytes();
        assert_eq!(b.len(), 19, "{s}");
        for (i, c) in b.iter().enumerate() {
            match i {
                4 | 7 => assert_eq!(*c, b'-'),
                10 => assert_eq!(*c, b' '),
                13 | 16 => assert_eq!(*c, b':'),
                _ => assert!(c.is_ascii_digit(), "{s}"),
            }
        }
        for bad in [&["-v", "-s"][..], &["-s", "-s"], &["x"]] {
            let mut out = Vec::new();
            assert_eq!(do_uptime(&mut out, bad), 1);
            assert_eq!(out, b"uptime: usage: uptime [-s | -v]\n");
        }
    }

    fn verbose_text(boot: Option<(i64, i64)>, up: Option<(i64, i64)>, now: Option<(i64, i64)>) -> String {
        let (a, b) = fmt_verbose(boot, up, now);
        let mut s = String::from_utf8(a.bytes().to_vec()).unwrap();
        s.push_str(std::str::from_utf8(b.bytes()).unwrap());
        s
    }

    #[test]
    fn verbose_format_matches_zsshd() {
        // zsshd cmd_uptime: "%lld.%06ld", " (now - boottime = %lld s)", "%lld.%09ld s".
        assert_eq!(
            verbose_text(Some((1_796_694_163, 42)), Some((3725, 5)), Some((1_796_697_888, 1))),
            "kern.boottime: 1796694163.000042 (now - boottime = 3725 s)\nCLOCK_UPTIME: 3725.000000005 s\n"
        );
        assert_eq!(
            verbose_text(Some((10, 999_999)), None, None),
            "kern.boottime: 10.999999\nCLOCK_UPTIME: unavailable\n"
        );
        assert_eq!(
            verbose_text(None, Some((0, 123_456_789)), Some((5, 0))),
            "kern.boottime: unavailable\nCLOCK_UPTIME: 0.123456789 s\n"
        );
    }

    #[test]
    fn verbose_runs_on_the_host() {
        let mut out = Vec::new();
        assert_eq!(do_uptime(&mut out, &["-v"]), 0);
        let s = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2, "{s}");
        assert!(lines[0].starts_with("kern.boottime: "), "{s}");
        assert!(lines[1].starts_with("CLOCK_UPTIME: ") && lines[1].ends_with(" s"), "{s}");
    }
}
