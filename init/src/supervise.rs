// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init's supervise loop (ITEM-046 #46.3): spawn psshd through the spawn
//! library, wait, feed the restart policy, sleep the backoff, klog one line
//! per restart, return on give-up. Plus the psshd path resolution
//! (decision 4). Design: docs/pseudobsd.md "The first init (#46, design
//! 2026-11-19)".
//!
//! Portable: logging and sleeping are parameters, so the host tests drive
//! the real loop against host executables with no waits.

use std::ffi::{CString, NulError};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::bootenv::LoadStats;
use crate::exec::CHILD_HOME;
use crate::platform::process::{self, Command, ExitStatus, Stdio};
use crate::policy::{Decision, Policy, LOOP_EXITS, LOOP_WINDOW};

/// psshd's path when no override file names one.
pub const DEFAULT_PSSHD: &str = concat!(crate::pseudobsd_prefix!(), "/bin/psshd");
/// The override: its first line, if an absolute path, replaces the default.
pub const OVERRIDE_FILE: &str = concat!(crate::pseudobsd_prefix!(), "/etc/init/psshd.path");

/// PseudoBSD's psshd settings file, passed as `--config` (ITEM-155). Its own
/// name, not psshd's arg-less default `etc/psshd/psshd.conf`, which belongs
/// to an instance started with no arguments (a payload sent by reactor,
/// #161's maintenance shell). A missing file means psshd's compiled
/// defaults, so init with no file behaves as before.
pub const PSSHD_CONFIG: &str = concat!(crate::pseudobsd_prefix!(), "/etc/psshd/pseudobsd.conf");
/// The boot-environment file (ITEM-095). One `KEY=VALUE` per line, merged
/// with the defaults from `exec.rs` at every spawn (`docs/pseudobsd.md`
/// "Boot environment (ITEM-095)"). Format and caps: see
/// `init/src/bootenv.rs`.
pub const ENV_FILE: &str = concat!(crate::pseudobsd_prefix!(), "/etc/init/env");
/// ITEM-096 Decision 2: how long `run_once` waits after SIGTERM, on a
/// restart-on-request, before it gives up and SIGKILLs.
pub const STOP_GRACE: Duration = Duration::from_secs(10);

/// ITEM-096 96.2: the signal that requests a restart (Decision 1), and
/// the flag its handler sets. Both live here, not in `main.rs`: a C
/// signal handler is a plain function pointer with no captured state,
/// so it must reach a fixed static directly, and keeping the static and
/// its handler in the same module that `host-tests/src/lib.rs` already
/// `#[path]`-includes is what makes 96.2's own host test possible (
/// `main.rs` is the init binary's entry point, never included there).
/// `main.rs` reads this same static by name when it calls `supervise`.
pub static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);

/// The signal name the banner line names (`init: up ... restart-on
/// <SIG>`), kept next to the handler installing it so the two can never
/// drift apart.
pub const RESTART_SIGNAL_NAME: &str = "SIGHUP";

// The actual handler: stores `true` into `RESTART_REQUESTED` and nothing
// else (Decision 4 -- async-signal-safe: an atomic store only, no
// allocation, no lock, no panic). `extern "C"` because `sigaction`
// expects a C-ABI function pointer.
extern "C" fn on_restart_signal(_sig: libc::c_int) {
    RESTART_REQUESTED.store(true, Ordering::SeqCst);
}

/// Installs the SIGHUP handler above with `SA_RESTART` (Decision 1: a
/// restart signal arriving mid-syscall should not fail that syscall with
/// EINTR). Call once, before the first spawn. Never panics; a
/// `sigaction` failure is reported through `log` and the process
/// continues without the handler installed (the crash-close pattern in
/// `src/platform/crash_close.rs` does the same for its own signals).
pub fn install_restart_handler(log: &mut dyn FnMut(&str)) {
    unsafe {
        let mut act: libc::sigaction = std::mem::zeroed();
        act.sa_sigaction = on_restart_signal as extern "C" fn(libc::c_int) as usize;
        act.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut act.sa_mask);
        if libc::sigaction(libc::SIGHUP, &act, std::ptr::null_mut()) != 0 {
            let errno = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(0);
            log(&format!(
                "init: sigaction({}) failed errno={}",
                RESTART_SIGNAL_NAME, errno
            ));
        }
    }
}

/// The override file's path: its first line, trimmed, when that is an
/// absolute path; `None` otherwise. The rest of the file is ignored.
pub fn parse_path_override(s: &str) -> Option<PathBuf> {
    let first = s.lines().next()?.trim();
    if first.starts_with('/') && !first.contains('\0') {
        Some(PathBuf::from(first))
    } else {
        None
    }
}

/// psshd's path: `override_file`'s when it parses, else `DEFAULT_PSSHD`.
/// A missing override file is the normal case and logs nothing; an
/// unreadable or malformed one logs one line and falls back.
pub fn resolve_psshd_path(override_file: &Path, log: &mut dyn FnMut(&str)) -> PathBuf {
    let default = PathBuf::from(DEFAULT_PSSHD);
    match fs::read_to_string(override_file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => default,
        Err(e) => {
            log(&format!(
                "init: {} unreadable ({}), using {}",
                override_file.display(),
                e,
                DEFAULT_PSSHD
            ));
            default
        }
        Ok(s) => match parse_path_override(&s) {
            Some(p) => p,
            None => {
                log(&format!(
                    "init: {} malformed (first line must be an absolute path), using {}",
                    override_file.display(),
                    DEFAULT_PSSHD
                ));
                default
            }
        },
    }
}

/// The spawn-library command for psshd at `path`: argv `[basename,
/// "--config", PSSHD_CONFIG]` (ITEM-155; a psshd from before ITEM-155
/// ignores arguments), cwd
/// `PREFIX/home`, and the caller-supplied env (95.2: the merged boot
/// environment from `bootenv::load`, whose defaults are the same
/// `PATH`/`HOME`/`SHELL` triple psshd gives its own children minus the
/// per-login `USER`/`LOGNAME`). `env` is cloned into the `Command`.
pub fn psshd_command(path: &Path, env: &[CString]) -> Result<Command, NulError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let mut c = Command::new(path.to_path_buf());
    c.argv = vec![
        CString::new(name)?,
        CString::new("--config")?,
        CString::new(PSSHD_CONFIG)?,
    ];
    c.env = env.to_vec();
    c.cwd = Some(PathBuf::from(CHILD_HOME));
    Ok(c)
}

/// What a per-spawn builder produces: the `Command` for one spawn plus
/// the `LoadStats` from the boot-env load that fed its env (ITEM-095
/// 95.2). The stats drive the env-diff klog line; the command drives
/// the spawn itself.
pub struct PsshdSpawn {
    pub cmd: Command,
    pub env_stats: LoadStats,
}

/// `ExitStatus` as the klog line spells it.
pub fn describe(st: ExitStatus) -> String {
    match st {
        ExitStatus::Exited(n) => format!("exited {}", n),
        ExitStatus::Signaled(s) => format!("signaled {}", s),
        ExitStatus::Crashed => "crashed".to_string(),
        ExitStatus::Stopped(s) => format!("stopped {}", s),
    }
}

// Run `cmd` once to its end; the "pid=<n> <status>" text for the log.
//
// The wait is a bounded-polling loop rather than a single blocking
// `wait()` because on the console, Sony's crash handler itself reaps
// an uncaught-SIGSEGV child's zombie before init's own `waitpid`
// returns; `waitpid(pid, _, 0)` then neither delivers a status nor
// returns ECHILD, blocking init forever (#51, 46.5 live run,
// 2026-11-19 PST). Two signals break out:
//
// 1. `wait_timeout(1 s)`: returns the status when the kernel does
//    deliver it (every host case and every SIGTERM/exit path on the
//    console).
// 2. Between polls, `libc::kill(pid, 0)` returning -1/ESRCH: the
//    pid is gone from the kernel (Syscore or the kernel's own
//    reaper took the zombie). Treat that as `ExitStatus::Crashed`
//    so the supervise loop progresses and the restart line is
//    logged.
//
// ITEM-096 96.1 (Decisions 2-4): the same 1 s poll also checks
// `restart_flag` -- signal-agnostic, whatever sets the flag (96.2's
// handler, or a test) looks the same from here. When set: clear it,
// klog the restart-requested line, SIGTERM the child, and wait up to
// `stop_grace` for it to exit; a timeout SIGKILLs. Either way the
// returned text still feeds the normal `Policy::on_exit` path exactly
// like any other exit (Decision 3).
fn run_once(
    cmd: &Command,
    restart_flag: &AtomicBool,
    stop_grace: Duration,
    log: &mut dyn FnMut(&str),
) -> String {
    let mut child = match process::spawn(cmd, Stdio::null()) {
        Ok(c) => c,
        Err(e) => return format!("spawn failed ({})", e),
    };
    let pid = child.pid();
    loop {
        match child.wait_timeout(Duration::from_secs(1)) {
            Ok(Some(st)) => return format!("pid={} {}", pid, describe(st)),
            Ok(None) => {
                if restart_flag.swap(false, Ordering::SeqCst) {
                    log(&format!("init: restart requested; stopping psshd pid={}", pid));
                    let _ = child.kill(libc::SIGTERM);
                    return match child.wait_timeout(stop_grace) {
                        Ok(Some(_)) => format!("pid={} stopped for restart", pid),
                        Ok(None) => {
                            let _ = child.kill(libc::SIGKILL);
                            // Bounded, not `child.wait()`: #51's blocking
                            // `waitpid` hang (a Syscore-reaped zombie
                            // delivers neither a status nor ECHILD) is
                            // exactly this call's own shape with flags=0;
                            // `wait_timeout` never makes that call.
                            let _ = child.wait_timeout(Duration::from_secs(1));
                            format!("pid={} killed after {} s", pid, stop_grace.as_secs())
                        }
                        Err(e) => {
                            let _ = child.kill(libc::SIGKILL);
                            let _ = child.wait_timeout(Duration::from_secs(1));
                            format!("pid={} wait failed ({}), killed", pid, e)
                        }
                    };
                }
                let r = unsafe { libc::kill(pid, 0) };
                if r != 0 {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() == Some(libc::ESRCH) {
                        return format!("pid={} {}", pid, describe(ExitStatus::Crashed));
                    }
                }
            }
            Err(e) => {
                // Never leave a live psshd behind before starting another.
                // Bounded, not `child.wait()` -- see the SIGKILL comment
                // in the restart-on-request branch above for why (#51).
                let _ = child.kill(libc::SIGKILL);
                let _ = child.wait_timeout(Duration::from_secs(1));
                return format!("pid={} wait failed ({}), killed", pid, e);
            }
        }
    }
}

/// Supervise psshd until the policy gives up, then return. `build` is
/// called before every spawn and produces the `Command` for that
/// iteration plus the `LoadStats` from the boot-env load that fed its
/// env (ITEM-095 95.2, Decision 4): every restart re-reads the file, so
/// a changed env takes effect at the next spawn. `build` is passed the
/// same log callback supervise uses, so cap-hit / unreadable lines from
/// `bootenv::load` reach klog too.
///
/// One log line per exit: `init: psshd pid=<old> <status>; restart #<n>
/// in <ms> ms`, or on the last exit `...; no restart` followed by the
/// give-up line. Every exit counts toward the crash-loop rule, exit 0,
/// builder failures and spawn failures included.
///
/// An additional `init: env <path> n=<entries> skipped=<lines>` line is
/// emitted exactly once whenever the merged env for a spawn differs
/// byte-for-byte from the previous spawn's (including the first spawn,
/// which has no previous). Steady state logs nothing.
///
/// ITEM-096 96.1: `restart_flag` and `stop_grace` are threaded straight
/// into `run_once` (Decision 4: the flag is read at `run_once`'s
/// existing 1 s poll, so a restart starts within about 1 s of whatever
/// sets the flag). Between runs -- while no child is spawned yet, which
/// is exactly the backoff sleep's duration -- a flag set there is
/// cleared with one `init: restart requested with no child running;
/// cleared` line and triggers no extra spawn: the next iteration's
/// spawn was already going to happen per the policy's own `Decision`,
/// and it re-reads the newest ELF regardless (Decision 3).
pub fn supervise<F>(
    mut build: F,
    policy: &mut Policy,
    log: &mut dyn FnMut(&str),
    sleep: &mut dyn FnMut(Duration),
    restart_flag: &AtomicBool,
    stop_grace: Duration,
) where
    F: FnMut(&mut dyn FnMut(&str)) -> Result<PsshdSpawn, String>,
{
    let mut prev_env: Option<Vec<CString>> = None;
    loop {
        if restart_flag.swap(false, Ordering::SeqCst) {
            log("init: restart requested with no child running; cleared");
        }
        let started = Instant::now();
        let what = match build(log) {
            Ok(spawn) => {
                if prev_env.as_ref() != Some(&spawn.cmd.env) {
                    log(&format!(
                        "init: env {} n={} skipped={}",
                        spawn.env_stats.path, spawn.env_stats.n, spawn.env_stats.skipped,
                    ));
                }
                prev_env = Some(spawn.cmd.env.clone());
                run_once(&spawn.cmd, restart_flag, stop_grace, log)
            }
            Err(e) => format!("spawn failed ({})", e),
        };
        let exited = Instant::now();
        match policy.on_exit(started, exited) {
            Decision::Restart { delay, n } => {
                log(&format!(
                    "init: psshd {}; restart #{} in {} ms",
                    what,
                    n,
                    delay.as_millis()
                ));
                sleep(delay);
            }
            Decision::GiveUp => {
                log(&format!("init: psshd {}; no restart", what));
                log(&format!(
                    "init: psshd crash loop ({} exits in {} s), giving up",
                    LOOP_EXITS,
                    LOOP_WINDOW.as_secs()
                ));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ITEM-027 #27.6: the layout's paths (docs/decisions/0002-filesystem-layout.md).
    #[test]
    fn path_constants_are_under_the_pseudobsd_prefix() {
        assert_eq!(DEFAULT_PSSHD, concat!(crate::pseudobsd_prefix!(), "/bin/psshd"));
        assert_eq!(OVERRIDE_FILE, concat!(crate::pseudobsd_prefix!(), "/etc/init/psshd.path"));
        assert_eq!(ENV_FILE, concat!(crate::pseudobsd_prefix!(), "/etc/init/env"));
        assert_eq!(crate::marker::MARKER_DIR, concat!(crate::pseudobsd_prefix!(), "/run"));
    }

    // ITEM-096 96.2: install the real handler, `raise` the signal
    // in-process, and see the flag set with the process still alive --
    // `assert!` below only runs because the default SIGHUP action
    // (terminate) did NOT fire, so reaching it is itself part of the
    // "process still alive" proof.
    #[test]
    fn sighup_sets_the_restart_flag_without_killing_the_process() {
        assert_eq!(RESTART_SIGNAL_NAME, "SIGHUP");

        let mut lines: Vec<String> = Vec::new();
        install_restart_handler(&mut |s: &str| lines.push(s.to_string()));
        assert!(lines.is_empty(), "sigaction should not fail: {:?}", lines);

        RESTART_REQUESTED.store(false, Ordering::SeqCst);
        unsafe {
            assert_eq!(libc::raise(libc::SIGHUP), 0);
        }
        assert!(RESTART_REQUESTED.swap(false, Ordering::SeqCst));
    }

    fn temp_file(tag: &str, contents: Option<&[u8]>) -> PathBuf {
        let p = std::env::temp_dir().join(format!("init-path-{}-{}", tag, std::process::id()));
        let _ = fs::remove_file(&p);
        if let Some(c) = contents {
            fs::write(&p, c).unwrap();
        }
        p
    }

    fn resolve(tag: &str, contents: Option<&[u8]>) -> (PathBuf, Vec<String>) {
        let p = temp_file(tag, contents);
        let mut lines = Vec::new();
        let got = resolve_psshd_path(&p, &mut |s: &str| lines.push(s.to_string()));
        let _ = fs::remove_file(&p);
        (got, lines)
    }

    #[test]
    fn override_first_line_absolute_only() {
        assert_eq!(parse_path_override("/data/x/psshd\n"), Some(PathBuf::from("/data/x/psshd")));
        assert_eq!(parse_path_override("  /data/x/psshd  \nignored\n"), Some(PathBuf::from("/data/x/psshd")));
        assert_eq!(parse_path_override("/a"), Some(PathBuf::from("/a")));
        assert_eq!(parse_path_override("relative/psshd\n"), None);
        assert_eq!(parse_path_override("\n/data/x/psshd\n"), None);
        assert_eq!(parse_path_override(""), None);
        assert_eq!(parse_path_override("/a\0b\n"), None);
    }

    #[test]
    fn missing_override_is_silent_default() {
        let (p, lines) = resolve("missing", None);
        assert_eq!(p, PathBuf::from(DEFAULT_PSSHD));
        assert!(lines.is_empty(), "{:?}", lines);
    }

    #[test]
    fn valid_override_is_used_silently() {
        let (p, lines) = resolve("valid", Some(concat!(crate::pseudobsd_prefix!(), "/bin/psshd\n").as_bytes()));
        assert_eq!(p, PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/psshd")));
        assert!(lines.is_empty(), "{:?}", lines);
    }

    #[test]
    fn malformed_override_logs_once_and_falls_back() {
        let (p, lines) = resolve("malformed", Some(b"psshd\n"));
        assert_eq!(p, PathBuf::from(DEFAULT_PSSHD));
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("malformed"), "{:?}", lines);
    }

    #[test]
    fn unreadable_override_logs_once_and_falls_back() {
        // Not UTF-8: read_to_string fails with InvalidData.
        let (p, lines) = resolve("unreadable", Some(&[0xff, 0xfe, b'\n']));
        assert_eq!(p, PathBuf::from(DEFAULT_PSSHD));
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("unreadable"), "{:?}", lines);
    }

    #[test]
    fn psshd_command_shape() {
        // 95.2: psshd_command now accepts the merged env as an argument.
        // The caller supplies the defaults (main.rs / bootenv::merge).
        let env = vec![
            CString::new(concat!("PATH=", crate::pseudobsd_prefix!(), "/bin")).unwrap(),
            CString::new(concat!("HOME=", crate::pseudobsd_prefix!(), "/home")).unwrap(),
            CString::new(concat!("SHELL=", crate::pseudobsd_prefix!(), "/bin/sh")).unwrap(),
        ];
        let c = psshd_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/psshd")), &env).unwrap();
        assert_eq!(c.path, PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/psshd")));
        assert_eq!(
            c.argv,
            vec![
                CString::new("psshd").unwrap(),
                CString::new("--config").unwrap(),
                CString::new(concat!(crate::pseudobsd_prefix!(), "/etc/psshd/pseudobsd.conf")).unwrap(),
            ]
        );
        assert_eq!(c.env, env);
        assert_eq!(c.cwd, Some(PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/home"))));
    }

    #[test]
    fn describe_spells_each_status() {
        assert_eq!(describe(ExitStatus::Exited(0)), "exited 0");
        assert_eq!(describe(ExitStatus::Exited(7)), "exited 7");
        assert_eq!(describe(ExitStatus::Signaled(9)), "signaled 9");
        assert_eq!(describe(ExitStatus::Crashed), "crashed");
    }

    // Drive the real loop (process.rs's host path) against `path`; no sleeps.
    // 95.2: supervise takes a builder closure now. These host tests don't
    // exercise bootenv, so the builder returns an empty env and a sentinel
    // `LoadStats { path: "", n: 0, skipped: 0 }` -- the env-diff logic logs
    // one "init: env ..." line on the first spawn and nothing after, which
    // `assert_give_up_after_five` filters out explicitly.
    fn drive(path: &str) -> (Vec<String>, Vec<Duration>) {
        use crate::bootenv::LoadStats;
        let path_owned = path.to_string();
        let build = move |_log: &mut dyn FnMut(&str)| {
            let mut c = Command::new(PathBuf::from(&path_owned));
            c.argv = vec![CString::new(path_owned.rsplit('/').next().unwrap()).unwrap()];
            Ok(PsshdSpawn {
                cmd: c,
                env_stats: LoadStats { path: String::new(), n: 0, skipped: 0 },
            })
        };
        let mut lines = Vec::new();
        let mut sleeps = Vec::new();
        let flag = AtomicBool::new(false);
        supervise(
            build,
            &mut Policy::new(),
            &mut |s: &str| lines.push(s.to_string()),
            &mut |d| sleeps.push(d),
            &flag,
            Duration::from_secs(10),
        );
        // Drop the single "init: env ..." line emitted on the first spawn
        // (every subsequent spawn's env is identical, so that is the only
        // env line the pre-95.2 give-up assertions should ignore).
        let lines: Vec<String> = lines
            .into_iter()
            .filter(|l| !l.starts_with("init: env "))
            .collect();
        (lines, sleeps)
    }

    fn assert_give_up_after_five(lines: &[String], status: &str) {
        assert_eq!(lines.len(), 6, "{:#?}", lines);
        for (i, ms) in [1000, 2000, 4000, 8000].iter().enumerate() {
            let want = format!("{}; restart #{} in {} ms", status, i + 1, ms);
            assert!(lines[i].starts_with("init: psshd "), "{}", lines[i]);
            assert!(lines[i].ends_with(&want), "line {}: {:?} !~ {:?}", i, lines[i], want);
        }
        assert!(lines[4].ends_with(&format!("{}; no restart", status)), "{}", lines[4]);
        assert_eq!(lines[5], "init: psshd crash loop (5 exits in 120 s), giving up");
    }

    #[test]
    fn host_loop_gives_up_after_five_fast_failures() {
        let (lines, sleeps) = drive("/usr/bin/false");
        assert_give_up_after_five(&lines, "exited 1");
        assert!(lines[0].starts_with("init: psshd pid="), "{}", lines[0]);
        let secs: Vec<u64> = sleeps.iter().map(|d| d.as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8]);
    }

    #[test]
    fn host_loop_counts_exit_zero_too() {
        let (lines, _) = drive("/usr/bin/true");
        assert_give_up_after_five(&lines, "exited 0");
    }

    #[test]
    fn host_loop_counts_spawn_failures() {
        let (lines, _) = drive("/nonexistent/init-test/psshd");
        assert_eq!(lines.len(), 6, "{:#?}", lines);
        assert!(lines[0].starts_with("init: psshd spawn failed ("), "{}", lines[0]);
        assert_eq!(lines[5], "init: psshd crash loop (5 exits in 120 s), giving up");
    }

    // --------------------------------------------------------------------
    // ITEM-096 96.1: restart-on-request in the supervise loop,
    // signal-agnostic (whatever sets `restart_flag` -- 96.2's handler on
    // the console, a test here -- looks the same from `run_once`).
    // --------------------------------------------------------------------

    // Drive the real loop against a build sequence: spawn 0 is a
    // long-lived host child (so a background thread has time to set the
    // flag while it is running); every spawn after that is a fast
    // `/usr/bin/false`, so the policy's existing 5-exits-in-120s give-up
    // still ends the test deterministically once the restart itself has
    // been exercised and counted as exit #1.
    fn drive_with_signal(first: (&str, &[&str]), flag_delay: Duration, stop_grace: Duration) -> Vec<String> {
        let counter = RefCell::new(0usize);
        let (first_path, first_args) = first;
        let first_path = first_path.to_string();
        let first_args: Vec<String> = first_args.iter().map(|s| s.to_string()).collect();
        let build = |_log: &mut dyn FnMut(&str)| {
            let mut i = counter.borrow_mut();
            let idx = *i;
            *i += 1;
            drop(i);
            let c = if idx == 0 {
                let mut c = Command::new(PathBuf::from(&first_path));
                let mut argv =
                    vec![CString::new(first_path.rsplit('/').next().unwrap()).unwrap()];
                argv.extend(first_args.iter().map(|a| CString::new(a.as_str()).unwrap()));
                c.argv = argv;
                c
            } else {
                let mut c = Command::new(PathBuf::from("/usr/bin/false"));
                c.argv = vec![CString::new("false").unwrap()];
                c
            };
            Ok(PsshdSpawn {
                cmd: c,
                env_stats: LoadStats { path: String::new(), n: 0, skipped: 0 },
            })
        };

        let flag = AtomicBool::new(false);
        let mut lines: Vec<String> = Vec::new();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(flag_delay);
                flag.store(true, Ordering::SeqCst);
            });
            supervise(
                build,
                &mut Policy::new(),
                &mut |s: &str| lines.push(s.to_string()),
                &mut |_d: Duration| {}, // no real backoff sleep needed here.
                &flag,
                stop_grace,
            );
        });
        lines.into_iter().filter(|l| !l.starts_with("init: env ")).collect()
    }

    #[test]
    fn signal_flag_stops_and_restarts_a_running_child_once() {
        // /bin/sleep does not ignore SIGTERM, so the stop completes well
        // inside the grace: the first exit is "stopped for restart", not
        // a kill.
        let lines = drive_with_signal(
            ("/bin/sleep", &["30"]),
            Duration::from_millis(300),
            Duration::from_secs(2),
        );

        // The restart-requested line, naming the running child's pid.
        let req = lines
            .iter()
            .find(|l| l.starts_with("init: restart requested; stopping psshd pid="))
            .unwrap_or_else(|| panic!("no restart-requested line: {:#?}", lines));
        let pid: &str = req
            .strip_prefix("init: restart requested; stopping psshd pid=")
            .unwrap();
        assert!(pid.parse::<i32>().is_ok(), "{:?}", req);

        // First exit line: stopped for restart, counted as restart #1 --
        // the policy treats it exactly like any other exit (Decision 3).
        assert!(
            lines[1].starts_with(&format!("init: psshd pid={} stopped for restart; restart #1 in", pid)),
            "{:#?}",
            lines
        );

        // The second spawn gets a genuinely new pid (a different child).
        let second_pid_line = lines
            .iter()
            .find(|l| l.starts_with("init: psshd pid=") && l.contains("exited 1"))
            .unwrap_or_else(|| panic!("no second-spawn exit line: {:#?}", lines));
        let second_pid = second_pid_line
            .strip_prefix("init: psshd pid=")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        assert_ne!(pid, second_pid, "restart should spawn a new pid: {:#?}", lines);

        // The crash-loop give-up still ends the run (5 exits total: the
        // signal-stop counts as exit #1, then 4 fast /usr/bin/false's).
        assert_eq!(lines.last().unwrap(), "init: psshd crash loop (5 exits in 120 s), giving up");
    }

    #[test]
    fn signal_flag_sigkills_a_child_that_ignores_sigterm_after_the_grace() {
        // `trap '' TERM` makes the shell ignore SIGTERM; `exec` replaces
        // the shell with `sleep` in place (same pid, no extra process to
        // leak once SIGKILL lands), and POSIX carries an ignored signal's
        // disposition across exec, so `sleep` ignores SIGTERM too. The
        // grace expires and run_once falls through to SIGKILL.
        let lines = drive_with_signal(
            ("/bin/sh", &["-c", "trap '' TERM; exec sleep 5"]),
            Duration::from_millis(300),
            Duration::from_secs(1),
        );

        assert!(
            lines.iter().any(|l| l.starts_with("init: restart requested; stopping psshd pid=")),
            "{:#?}",
            lines
        );
        assert!(
            lines[1].contains("killed after 1 s; restart #1 in"),
            "{:#?}",
            lines
        );
        assert_eq!(lines.last().unwrap(), "init: psshd crash loop (5 exits in 120 s), giving up");
    }

    #[test]
    fn flag_set_with_no_child_running_causes_no_extra_spawn() {
        // The sleep callback stands in for the backoff sleep: setting
        // the flag there is exactly "a flag set while no child runs".
        let flag = AtomicBool::new(false);
        let build = |_log: &mut dyn FnMut(&str)| {
            let mut c = Command::new(PathBuf::from("/usr/bin/false"));
            c.argv = vec![CString::new("false").unwrap()];
            Ok(PsshdSpawn {
                cmd: c,
                env_stats: LoadStats { path: String::new(), n: 0, skipped: 0 },
            })
        };
        let mut lines: Vec<String> = Vec::new();
        supervise(
            build,
            &mut Policy::new(),
            &mut |s: &str| lines.push(s.to_string()),
            &mut |_d: Duration| flag.store(true, Ordering::SeqCst),
            &flag,
            Duration::from_secs(10),
        );
        let lines: Vec<String> = lines.into_iter().filter(|l| !l.starts_with("init: env ")).collect();

        let cleared = lines
            .iter()
            .filter(|l| l.as_str() == "init: restart requested with no child running; cleared")
            .count();
        // 4 Restart decisions (exits 1-4) each sleep once; the 5th exit
        // is GiveUp, which never sleeps. So the flag is set, then
        // cleared with one line each, exactly 4 times.
        assert_eq!(cleared, 4, "{:#?}", lines);

        // No extra spawn: still exactly the ordinary 5-exit give-up
        // shape once the "cleared" lines are set aside.
        let psshd_lines: Vec<String> = lines
            .into_iter()
            .filter(|l| l.starts_with("init: psshd"))
            .collect();
        assert_give_up_after_five(&psshd_lines, "exited 1");
    }

    // --------------------------------------------------------------------
    // ITEM-095 95.2: boot env wired into the supervise loop.
    //
    // These tests drive the real supervise loop against a tiny host shell
    // child (`/bin/sh -c "env > OUTFILE; exit 0"`) whose environ dump lands
    // in a per-iteration temp file. The policy still gives up after five
    // fast exits, so each test runs through five spawns, enough to cover
    // "defaults alone", "merged with a file", and "the file changed between
    // restarts takes effect at the second spawn".
    // --------------------------------------------------------------------

    use std::cell::RefCell;
    use std::collections::HashMap;

    const DEFAULT_ENV: &[(&str, &str)] = &[
        ("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
        ("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
        ("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
    ];

    // A per-test playground: a tmpdir with an env-file path (may or may
    // not exist) and a Vec of per-iteration child-dump paths. Everything
    // is freed on Drop.
    struct Playground {
        dir: PathBuf,
        env_file: PathBuf,
        dumps: RefCell<Vec<PathBuf>>,
    }

    impl Playground {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "init-supervise-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            ));
            // Fresh directory.
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let env_file = dir.join("env");
            Self {
                dir,
                env_file,
                dumps: RefCell::new(Vec::new()),
            }
        }

        fn write_env_file(&self, contents: &[u8]) {
            fs::write(&self.env_file, contents).unwrap();
        }

        // Read the i-th child's environ dump as a KEY->VALUE map.
        fn dump_map(&self, i: usize) -> HashMap<String, String> {
            let p = self.dumps.borrow()[i].clone();
            let text = fs::read_to_string(&p).unwrap();
            let mut m = HashMap::new();
            for line in text.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    m.insert(k.to_string(), v.to_string());
                }
            }
            m
        }
    }

    impl Drop for Playground {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    // Drive the real supervise loop through `/bin/sh -c "env > out; exit 0"`
    // reading the env from `pg.env_file` via `bootenv::load`. Returns all
    // klog lines captured. No real sleeps.
    fn drive_bootenv(pg: &Playground) -> Vec<String> {
        let env_file_str = pg.env_file.to_str().unwrap().to_string();
        let dir = pg.dir.clone();
        let dumps_ref: &RefCell<Vec<PathBuf>> = &pg.dumps;
        let counter = RefCell::new(0usize);

        let build = |log: &mut dyn FnMut(&str)| -> Result<PsshdSpawn, String> {
            let mut i = counter.borrow_mut();
            let idx = *i;
            *i += 1;
            drop(i);
            let out = dir.join(format!("dump-{}.txt", idx));
            dumps_ref.borrow_mut().push(out.clone());

            let (env, stats) = crate::bootenv::load(&env_file_str, DEFAULT_ENV, |s| log(s));

            // Absolute path to `env`: our Command's PATH is the psshd
            // default (PREFIX/bin), which does not exist on the host,
            // so a shell `env` lookup would fail silently.
            let mut c = Command::new(PathBuf::from("/bin/sh"));
            c.argv = vec![
                CString::new("sh").unwrap(),
                CString::new("-c").unwrap(),
                CString::new(format!("/usr/bin/env > {} ; exit 0", out.display())).unwrap(),
            ];
            c.env = env;
            // cwd deliberately None: /bin/sh does not care, and the
            // default cwd PREFIX/home does not exist on the host.
            Ok(PsshdSpawn { cmd: c, env_stats: stats })
        };

        let mut lines: Vec<String> = Vec::new();
        let flag = AtomicBool::new(false);
        supervise(
            build,
            &mut Policy::new(),
            &mut |s: &str| lines.push(s.to_string()),
            &mut |_d: Duration| {}, // no real sleep: each iteration is a
                                    // fast /bin/sh; policy still gives up
                                    // after 5 exits-in-120 s.
            &flag,
            Duration::from_secs(10),
        );
        lines
    }

    fn env_lines(lines: &[String]) -> Vec<&String> {
        lines.iter().filter(|l| l.starts_with("init: env ")).collect()
    }

    #[test]
    fn bootenv_defaults_alone_without_env_file() {
        let pg = Playground::new("defaults");
        // No env file created.
        let lines = drive_bootenv(&pg);

        // Five spawns, each with the same env -> exactly one env line
        // (on the first spawn).
        let el = env_lines(&lines);
        assert_eq!(el.len(), 1, "env lines: {:#?}", lines);
        assert!(
            el[0].contains(pg.env_file.to_str().unwrap())
                && el[0].contains("n=0 skipped=0"),
            "first env line shape: {:?}",
            el[0]
        );

        // Every dump has exactly the three default keys and nothing else
        // (the /bin/sh child does not inherit init's PATH/HOME/SHELL, so
        // what it prints is exactly what was passed via Command.env).
        for i in 0..5 {
            let m = pg.dump_map(i);
            assert_eq!(m.get("PATH").map(|s| s.as_str()), Some(concat!(crate::pseudobsd_prefix!(), "/bin")), "dump {}: {:?}", i, m);
            assert_eq!(m.get("HOME").map(|s| s.as_str()), Some(concat!(crate::pseudobsd_prefix!(), "/home")), "dump {}: {:?}", i, m);
            assert_eq!(m.get("SHELL").map(|s| s.as_str()), Some(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "dump {}: {:?}", i, m);
            // Some shells inject _ or PWD / SHLVL internally; filter those out
            // and insist no extra KEY=VALUE from the loaded env is present.
            let extras: Vec<&String> = m
                .keys()
                .filter(|k| !matches!(k.as_str(), "PATH" | "HOME" | "SHELL" | "_" | "PWD" | "SHLVL" | "OLDPWD"))
                .collect();
            assert!(extras.is_empty(), "dump {} has extra keys from env load: {:?}", i, extras);
        }
    }

    #[test]
    fn bootenv_merged_with_file_override_and_append() {
        let pg = Playground::new("merged");
        // SHELL overridden, TZ appended, LANG appended, a comment line.
        pg.write_env_file(b"# header\nSHELL=/data/alt/sh\nTZ=UTC\nLANG=C\n");
        let lines = drive_bootenv(&pg);

        let el = env_lines(&lines);
        assert_eq!(el.len(), 1, "env lines: {:#?}", lines);
        assert!(el[0].contains("n=3 skipped=0"), "env line shape: {:?}", el[0]);

        for i in 0..5 {
            let m = pg.dump_map(i);
            // Override in place.
            assert_eq!(m.get("SHELL").map(|s| s.as_str()), Some("/data/alt/sh"), "dump {}: {:?}", i, m);
            // Appended in file order.
            assert_eq!(m.get("TZ").map(|s| s.as_str()), Some("UTC"), "dump {}: {:?}", i, m);
            assert_eq!(m.get("LANG").map(|s| s.as_str()), Some("C"), "dump {}: {:?}", i, m);
            // Defaults still present in their given positions.
            assert_eq!(m.get("PATH").map(|s| s.as_str()), Some(concat!(crate::pseudobsd_prefix!(), "/bin")), "dump {}: {:?}", i, m);
            assert_eq!(m.get("HOME").map(|s| s.as_str()), Some(concat!(crate::pseudobsd_prefix!(), "/home")), "dump {}: {:?}", i, m);
        }
    }

    #[test]
    fn bootenv_file_change_takes_effect_at_next_restart() {
        let pg = Playground::new("changed");

        // Spawn 0 reads the first file; before spawn 1 we rewrite it.
        pg.write_env_file(b"TZ=UTC\n");

        let env_file_str = pg.env_file.to_str().unwrap().to_string();
        let dir = pg.dir.clone();
        let dumps_ref: &RefCell<Vec<PathBuf>> = &pg.dumps;
        let counter = RefCell::new(0usize);
        let swap_before = 1usize; // after spawn 0 returns, before spawn 1.
        let pg_env_file = pg.env_file.clone();

        let build = |log: &mut dyn FnMut(&str)| -> Result<PsshdSpawn, String> {
            let mut i = counter.borrow_mut();
            let idx = *i;
            *i += 1;
            drop(i);
            if idx == swap_before {
                // Rewrite the file between spawn 0 and spawn 1.
                fs::write(&pg_env_file, b"TZ=UTC\nLANG=C\n").unwrap();
            }
            let out = dir.join(format!("dump-{}.txt", idx));
            dumps_ref.borrow_mut().push(out.clone());

            let (env, stats) = crate::bootenv::load(&env_file_str, DEFAULT_ENV, |s| log(s));

            let mut c = Command::new(PathBuf::from("/bin/sh"));
            c.argv = vec![
                CString::new("sh").unwrap(),
                CString::new("-c").unwrap(),
                CString::new(format!("/usr/bin/env > {} ; exit 0", out.display())).unwrap(),
            ];
            c.env = env;
            Ok(PsshdSpawn { cmd: c, env_stats: stats })
        };

        let mut lines: Vec<String> = Vec::new();
        let flag = AtomicBool::new(false);
        supervise(
            build,
            &mut Policy::new(),
            &mut |s: &str| lines.push(s.to_string()),
            &mut |_d: Duration| {},
            &flag,
            Duration::from_secs(10),
        );

        // Spawn 0: only TZ. Spawn 1..=4: TZ and LANG.
        let m0 = pg.dump_map(0);
        assert_eq!(m0.get("TZ").map(|s| s.as_str()), Some("UTC"), "{:?}", m0);
        assert!(!m0.contains_key("LANG"), "spawn 0 should not have LANG: {:?}", m0);

        for i in 1..5 {
            let m = pg.dump_map(i);
            assert_eq!(m.get("TZ").map(|s| s.as_str()), Some("UTC"), "dump {}: {:?}", i, m);
            assert_eq!(m.get("LANG").map(|s| s.as_str()), Some("C"), "dump {}: {:?}", i, m);
        }

        // Exactly TWO "init: env ..." lines: one at the first spawn, one
        // at the file-change spawn. Steady state after that logs nothing.
        let el = env_lines(&lines);
        assert_eq!(el.len(), 2, "env lines: {:#?}", lines);
        assert!(el[0].contains("n=1 skipped=0"), "first env line: {:?}", el[0]);
        assert!(el[1].contains("n=2 skipped=0"), "second env line: {:?}", el[1]);
    }
}
