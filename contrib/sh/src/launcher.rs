// SPDX-License-Identifier: GPL-3.0-or-later
//
//! The pure half of `sh`'s process launcher (ITEM-027 #27.3): how a
//! brush launch request becomes a spawn-library `Command` + `Stdio`, and
//! how the spawn library's `ExitStatus` becomes the shell's `$?`.
//!
//! Nothing here names brush, so `host-tests/` `#[path]`-includes this
//! file and runs its tests on the dev Mac. The brush side
//! (`brush_core::extensions::ProcessLauncher`) is `spawner.rs`, which
//! takes a `LaunchRequest` apart into plain values and calls these.
//!
//! Design: `docs/shell.md` "brush as a separate `sh` ELF: spawn
//! points and prior art (#27.1)". brush never forks: every external
//! command (alone, in a pipeline, in `( )`, `$( )`, `&`) reaches the
//! launcher with the descriptors it should start with. psshd's spawn
//! library installs the stdio triple (0-2) plus, per ITEM-048 #48.2/
//! #48.3/#48.4, a fixed set of extra `(child_fd, parent_fd)` pairs --
//! but only descriptor numbers live-confirmed to actually deliver data
//! (`SAFE_EXTRA_FDS`, currently `{10, 1023}`) are passed through. A
//! request naming any other descriptor above 2 (`3>file`, a process
//! substitution's `/dev/fd/N`, which this console does not even mount)
//! fails with a clear error instead of running with the descriptor
//! silently missing or, worse, silently not delivering what it wrote.

use std::ffi::CString;
use std::io;
use std::path::{Path, PathBuf};

use crate::platform::process::{Command, ExitStatus, Stdio, StdioFd};

/// FreeBSD's SIGSEGV. A `Crashed` child is, per the spawn library's
/// decode table, nearly always an uncaught SIGSEGV that Syscore reaped
/// (raw status 0), so the shell reports it the way a shell reports a
/// segfault: `128 + 11`.
pub const CRASH_SIGNAL: i32 = 11;

/// The shell status for a child's `ExitStatus`, as `$?` shows it:
///
/// | `ExitStatus`   | status |
/// |----------------|--------|
/// | `Exited(n)`    | `n` |
/// | `Signaled(s)`  | `128 + s` (for `1 <= s <= 127`; anything else 255) |
/// | `Crashed`      | `128 + CRASH_SIGNAL` = 139 |
pub fn shell_status(st: ExitStatus) -> u8 {
    match st {
        ExitStatus::Exited(n) => n,
        ExitStatus::Signaled(s) => signal_status(s),
        ExitStatus::Crashed => signal_status(CRASH_SIGNAL),
        // #224: a stopped job's status, 128 + the stop signal (FreeBSD sh,
        // bash). The console stop cannot be resumed, so `sh` goes on.
        ExitStatus::Stopped(s) => signal_status(s),
    }
}

fn signal_status(sig: i32) -> u8 {
    if (1..=127).contains(&sig) {
        (128 + sig) as u8
    } else {
        255
    }
}

/// What the launcher knows about one of the request's descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdSource {
    /// Open, as this raw descriptor in the shell's process.
    Open(i32),
    /// Not among the request's descriptors: closed for the child.
    Closed,
}

/// The stdio triple for a child whose fds 0, 1 and 2 are `fds`. A
/// closed standard descriptor gets `/dev/null` (brush's
/// `LaunchRequest::open_files` contract: a launcher that cannot start a
/// process with one closed gives it the null device).
pub fn stdio_for(fds: [FdSource; 3]) -> Stdio {
    let one = |s: FdSource| match s {
        FdSource::Open(fd) => StdioFd::Fd(fd),
        FdSource::Closed => StdioFd::Null,
    };
    Stdio { stdin: one(fds[0]), stdout: one(fds[1]), stderr: one(fds[2]) }
}

/// Descriptor numbers above 2 that psshd's spawn library actually
/// delivers to a child, per ITEM-048 #48.4's live result
/// (`docs/records/extra-descriptors-48.md` "Extra descriptors (#48.4)"):
/// the loader installs them, the child reaches `main()`, and the byte
/// written to them arrives at the parent. Every other number above 2
/// either crashes the loader's hijack vehicle before `main()` (3, 5) or
/// installs without ever delivering data (4, root cause not found); any
/// number outside `{3, 4, 5, 10, 1023}` is simply untested -- 48.1's own
/// candidate set was exactly those five.
pub const SAFE_EXTRA_FDS: &[i32] = &[10, 1023];

/// The first descriptor number above 2 in `fds` that is NOT in
/// `SAFE_EXTRA_FDS` (smallest, so the error is stable), or `None` when
/// every descriptor above 2 (if any) is safe.
pub fn unsafe_extra_fd(fds: impl IntoIterator<Item = i32>) -> Option<i32> {
    fds.into_iter()
        .filter(|&fd| fd > 2 && !SAFE_EXTRA_FDS.contains(&fd))
        .min()
}

/// ITEM-134 (Decision 2(a), 2026-12-04): whether `sh`'s own ambient
/// control descriptor -- `control_fd`, when `Some`, the live fd number
/// `PSSHD_PTY_FD` names for THIS `sh` process (ITEM-131, `docs/
/// terminal.md` "Emulated PTY (#107)" design call (c)) -- should be
/// carried into a child's `Command::extra_fds` too, as a pair alongside
/// `explicit`'s own (fd, raw_fd) entries. `None` when there is no
/// control descriptor this session (no `pty-req`, or the env var did
/// not parse / name a live fd), or when `explicit` already carries an
/// entry at that exact fd number -- a redirect THIS command's own
/// script line wrote (`cmd 10>file`) is the command's own explicit
/// intent for that descriptor number and wins, the same precedence an
/// explicit redirect already has over a merely-ambient one surviving
/// from an earlier bare `exec N>` (`exec_builtin.rs`'s own
/// `is_known_ambient`). The returned pair always carries the SAME
/// number on both sides (`(fd, fd)`): the child must see it at the same
/// `PSSHD_PTY_FD` number this process already passes through its
/// (unmodified) env, design call (c)'s own "the shim does not need to
/// distinguish which of the three fd numbers" reasoning extended to
/// this one reserved number. Pure (no real fd, no env lookup) so this
/// is host-testable without a live control descriptor.
pub fn ambient_control_forward(explicit: &[(i32, i32)], control_fd: Option<i32>) -> Option<(i32, i32)> {
    let fd = control_fd?;
    if explicit.iter().any(|&(f, _)| f == fd) {
        None
    } else {
        Some((fd, fd))
    }
}

/// Build `Command::extra_fds` from a request's already-resolved
/// `(fd, raw_fd)` pairs (the caller has already propagated any error
/// from borrowing each descriptor, and already refused via
/// `unsafe_extra_fd` if any `fd > 2` is not in `SAFE_EXTRA_FDS`, so
/// every pair this sees is expected to be safe). Fds 0-2 are skipped
/// (`stdio_for` installs those). Bounds-safe: an entry past the fixed
/// 8-pair capacity is dropped rather than panicking -- unreachable
/// today since `SAFE_EXTRA_FDS` has only 2 entries, but still correct
/// if that set ever grows past 8 without this function being revisited
/// (ask-claude.sh --diff review, 2026-12-01).
pub fn extra_fd_pairs(
    fds: impl IntoIterator<Item = (i32, i32)>,
) -> [Option<(i32, i32)>; 8] {
    let mut out: [Option<(i32, i32)>; 8] = [None; 8];
    let mut i = 0usize;
    for (fd, raw) in fds {
        if fd <= 2 || i >= out.len() {
            continue;
        }
        out[i] = Some((fd, raw));
        i += 1;
    }
    out
}

/// The error for a request that carries descriptor `fd` above 2 and not
/// in `SAFE_EXTRA_FDS`. Its kind is `Unsupported`, which brush reports
/// as "cannot execute" (status 126); never `NotFound` (127). The reason
/// text distinguishes ITEM-048 #48.4's three live-confirmed shapes (a
/// crash, a silent data loss, or simply untested) rather than naming one
/// blanket limit for every number.
pub fn extra_fd_error(program: &Path, fd: i32) -> io::Error {
    let why = match fd {
        3 | 5 => "crashes this console's loader before the child reaches main() (live #48.4)",
        4 => "installs, but the byte written to it never arrives at the parent, for a reason not yet found (live #48.4)",
        _ => "not confirmed safe on this console (#48.4 only tried 3, 4, 5, 10 and 1023)",
    };
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{}: cannot pass descriptor {} to a child: {}", program.display(), fd, why),
    )
}

/// The error for an argument or environment entry holding a NUL byte.
pub fn nul_error(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{what} contains a NUL byte"))
}

/// `program` as the spawn library should open it: brush resolves
/// commands on `PATH` itself, but a relative path (`./x`, `bin/x`) is
/// relative to the request's working directory, not to sh's own cwd.
pub fn resolve_program(program: &Path, working_dir: &Path) -> PathBuf {
    if program.is_absolute() {
        program.to_path_buf()
    } else {
        working_dir.join(program)
    }
}

/// argv for the child: `argv0` then `args`. A NUL byte anywhere is an
/// `InvalidInput` error (a C argv cannot carry it).
pub fn compose_argv(argv0: &str, args: &[String]) -> io::Result<Vec<CString>> {
    std::iter::once(argv0)
        .chain(args.iter().map(String::as_str))
        .map(|a| CString::new(a).map_err(|_| nul_error("an argument")))
        .collect()
}

/// `NAME=value` entries for the child's complete environment, in order.
pub fn compose_env(env: &[(String, String)]) -> io::Result<Vec<CString>> {
    env.iter()
        .map(|(k, v)| {
            CString::new(format!("{k}={v}")).map_err(|_| nul_error("an environment entry"))
        })
        .collect()
}

/// The spawn-library `Command` for a launch request's plain parts.
pub fn compose_command(
    program: &Path,
    argv0: &str,
    args: &[String],
    env: &[(String, String)],
    working_dir: &Path,
) -> io::Result<Command> {
    let mut cmd = Command::new(resolve_program(program, working_dir));
    cmd.argv = compose_argv(argv0, args)?;
    cmd.env = compose_env(env)?;
    cmd.cwd = Some(working_dir.to_path_buf());
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exited_is_its_own_status() {
        assert_eq!(shell_status(ExitStatus::Exited(0)), 0);
        assert_eq!(shell_status(ExitStatus::Exited(3)), 3);
        assert_eq!(shell_status(ExitStatus::Exited(127)), 127);
        assert_eq!(shell_status(ExitStatus::Exited(255)), 255);
    }

    #[test]
    fn signaled_is_128_plus_signal() {
        assert_eq!(shell_status(ExitStatus::Signaled(9)), 137);
        assert_eq!(shell_status(ExitStatus::Stopped(17)), 145);
        assert_eq!(shell_status(ExitStatus::Signaled(15)), 143);
        assert_eq!(shell_status(ExitStatus::Signaled(1)), 129);
        assert_eq!(shell_status(ExitStatus::Signaled(127)), 255);
    }

    #[test]
    fn out_of_range_signal_is_255() {
        assert_eq!(shell_status(ExitStatus::Signaled(0)), 255);
        assert_eq!(shell_status(ExitStatus::Signaled(-1)), 255);
        assert_eq!(shell_status(ExitStatus::Signaled(128)), 255);
    }

    #[test]
    fn crashed_reads_as_a_segfault() {
        assert_eq!(shell_status(ExitStatus::Crashed), 139);
        assert_eq!(shell_status(ExitStatus::Crashed), shell_status(ExitStatus::Signaled(11)));
    }

    #[test]
    fn stdio_maps_open_to_fd_and_closed_to_null() {
        let s = stdio_for([FdSource::Open(5), FdSource::Closed, FdSource::Open(2)]);
        assert_eq!(s.stdin, StdioFd::Fd(5));
        assert_eq!(s.stdout, StdioFd::Null);
        assert_eq!(s.stderr, StdioFd::Fd(2));
    }

    #[test]
    fn extra_fd_pairs_skips_0_1_2_and_maps_the_rest() {
        let out = extra_fd_pairs([(0, 100), (1, 101), (2, 102), (10, 55), (1023, 56)]);
        assert_eq!(out[0], Some((10, 55)));
        assert_eq!(out[1], Some((1023, 56)));
        assert_eq!(out[2], None);
    }

    #[test]
    fn extra_fd_pairs_empty_input_is_all_none() {
        assert_eq!(extra_fd_pairs([]), [None; 8]);
    }

    #[test]
    fn extra_fd_pairs_is_bounds_safe_past_eight_entries() {
        // Not reachable in practice (SAFE_EXTRA_FDS has only 2 entries, and
        // spawner.rs only ever feeds this already-safe pairs), but the pure
        // function itself must not panic if it ever is.
        let input: Vec<(i32, i32)> = (3..=12).map(|fd| (fd, fd * 10)).collect();
        let out = extra_fd_pairs(input);
        assert_eq!(out.len(), 8);
        assert_eq!(out[0], Some((3, 30)));
        assert_eq!(out[7], Some((10, 100)));
        // Entries for fd 11 and 12 were dropped, not panicked on.
    }

    #[test]
    fn unsafe_extra_fd_finds_the_smallest_above_two_excluding_the_safe_set() {
        assert_eq!(unsafe_extra_fd([0, 1, 2]), None);
        assert_eq!(unsafe_extra_fd([]), None);
        assert_eq!(unsafe_extra_fd([1, 63, 2, 3]), Some(3));
        // 10 and 1023 (ITEM-048 #48.4) are confirmed safe -- not flagged.
        assert_eq!(unsafe_extra_fd([10]), None);
        assert_eq!(unsafe_extra_fd([1023]), None);
        assert_eq!(unsafe_extra_fd([10, 1023]), None);
        // 4 is confirmed unsafe (silent data loss, not a crash) but still
        // flagged -- "safe" means "proven to deliver data", not "doesn't
        // crash".
        assert_eq!(unsafe_extra_fd([10, 4, 1023]), Some(4));
        // An untested number above 2 is unsafe by default.
        assert_eq!(unsafe_extra_fd([7]), Some(7));
    }

    #[test]
    fn ambient_control_forward_is_none_with_no_control_fd() {
        assert_eq!(ambient_control_forward(&[], None), None);
        assert_eq!(ambient_control_forward(&[(10, 55)], None), None);
    }

    #[test]
    fn ambient_control_forward_pairs_the_fd_with_itself_when_not_already_explicit() {
        assert_eq!(ambient_control_forward(&[], Some(10)), Some((10, 10)));
        assert_eq!(ambient_control_forward(&[(1023, 9)], Some(10)), Some((10, 10)));
    }

    #[test]
    fn ambient_control_forward_defers_to_an_explicit_redirect_at_the_same_number() {
        // The command's own script-level redirect at fd 10 (to some
        // other raw fd) already claims that number -- the ambient
        // forward must not add a second, conflicting entry for it.
        assert_eq!(ambient_control_forward(&[(10, 77)], Some(10)), None);
    }

    #[test]
    fn extra_fd_error_is_unsupported_and_names_the_fd() {
        let e = extra_fd_error(Path::new("/data/psshd/bin/cat"), 3);
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        let s = e.to_string();
        assert!(s.contains("/data/psshd/bin/cat"), "{s}");
        assert!(s.contains("descriptor 3"), "{s}");
    }

    #[test]
    fn extra_fd_error_distinguishes_crash_from_silent_data_loss_from_untested() {
        let crash3 = extra_fd_error(Path::new("x"), 3).to_string();
        let crash5 = extra_fd_error(Path::new("x"), 5).to_string();
        let loss4 = extra_fd_error(Path::new("x"), 4).to_string();
        let untested7 = extra_fd_error(Path::new("x"), 7).to_string();
        assert!(crash3.contains("crashes"), "{crash3}");
        assert!(crash5.contains("crashes"), "{crash5}");
        assert!(loss4.contains("never arrives"), "{loss4}");
        assert!(untested7.contains("not confirmed safe"), "{untested7}");
        // The three reasons are genuinely distinct strings.
        assert_ne!(crash3, loss4);
        assert_ne!(crash3, untested7);
        assert_ne!(loss4, untested7);
    }

    #[test]
    fn relative_program_is_under_the_working_dir() {
        let wd = Path::new("/data/psshd");
        assert_eq!(resolve_program(Path::new("/bin/ls"), wd), PathBuf::from("/bin/ls"));
        assert_eq!(resolve_program(Path::new("./x"), wd), PathBuf::from("/data/psshd/./x"));
        assert_eq!(resolve_program(Path::new("bin/x"), wd), PathBuf::from("/data/psshd/bin/x"));
    }

    #[test]
    fn argv_is_argv0_then_args() {
        let a = compose_argv("ls", &["-l".into(), "/data".into()]).unwrap();
        let s: Vec<&str> = a.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(s, ["ls", "-l", "/data"]);
        let a = compose_argv("true", &[]).unwrap();
        assert_eq!(a.len(), 1);
    }

    #[test]
    fn argv_with_nul_is_invalid_input() {
        let e = compose_argv("echo", &["a\0b".into()]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let e = compose_argv("e\0cho", &[]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn env_is_name_equals_value_in_order() {
        let e = compose_env(&[("PATH".into(), "/data/psshd/bin".into()), ("X".into(), "".into())])
            .unwrap();
        let s: Vec<&str> = e.iter().map(|c| c.to_str().unwrap()).collect();
        assert_eq!(s, ["PATH=/data/psshd/bin", "X="]);
        let e = compose_env(&[("A".into(), "x\0y".into())]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn command_carries_every_part() {
        let c = compose_command(
            Path::new("wc"),
            "wc",
            &["-l".into()],
            &[("HOME".into(), "/data/psshd".into())],
            Path::new("/tmp"),
        )
        .unwrap();
        assert_eq!(c.path, PathBuf::from("/tmp/wc"));
        assert_eq!(c.argv.len(), 2);
        assert_eq!(c.env[0].to_str().unwrap(), "HOME=/data/psshd");
        assert_eq!(c.cwd, Some(PathBuf::from("/tmp")));
    }
}
