// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! psshd's exec policy over the spawn library (ITEM-037 sub-items 37.1,
//! 37.2).
//!
//! The "sshd: exec/shell handling" layer of `docs/pseudobsd.md` "psshd's
//! command environment: layers": resolve the shell file, build the
//! `$SHELL -c '<cmd>'` (exec request) or `$SHELL -l` (shell request)
//! command (argv, fixed env, cwd), pick what a shell request runs, and
//! map the spawn
//! library's `ExitStatus` onto what the SSH channel reports. Everything
//! here is a pure function with no russh or tokio types, so the host
//! test crate `#[path]`-includes this file; the channel relay that uses
//! it lives in `src/main.rs`.
//!
//! Choices (ITEM-037 "Decisions"):
//!
//! - Shell path: `$SHELL` from psshd's own environment when set and
//!   non-empty, otherwise `DEFAULT_SHELL`. If the chosen file is not a
//!   regular file, there is no shell and the caller falls back to the
//!   builtin dispatch. A set-but-missing `$SHELL` does NOT fall through
//!   to `DEFAULT_SHELL`: the operator named a shell, so psshd does not
//!   silently run a different one.
//! - Child env, fixed and minimal (client `env` requests are out of
//!   scope): `PATH=PREFIX/bin`, `HOME=PREFIX/home`, `SHELL=<the
//!   resolved shell path>`, `USER` and `LOGNAME` = the authenticated SSH
//!   user, `TMPDIR=PREFIX/tmp`. Layout: docs/decisions/0002-filesystem-layout.md.
//! - cwd: `HOME`.
//! - Exit mapping: `Exited(n)` -> exit-status n; `Signaled(s)` ->
//!   exit-signal with the RFC 4254 name when `s` has one, else
//!   exit-status 128+s; `Crashed` -> exit-status `CRASH_STATUS` (139,
//!   128+SIGSEGV: 23.1 measured an uncaught SIGSEGV as the crash case,
//!   and it matches the builtin runner's crash status); `Stopped(s)`
//!   (#224, a console-stopped child) -> exit-status 128+s.
//! - Terminal (ITEM-024 #24.3, `docs/terminal.md` "psshd-side
//!   terminal: design (#24.1)" decision 4): only when the client sent
//!   `pty-req` before the child started, the env also gets `TERM` (`dumb`
//!   when the client sent none), `COLUMNS` and `LINES` (each left out when
//!   0). Without `pty-req` the env is exactly the fixed set above.
//! - Control descriptor (ITEM-131 #131.2, `docs/terminal.md` "Emulated
//!   PTY (#107)" design call (c)): once a `pty-req` session also has
//!   #107's control descriptor wired (#132's job; not yet true of any
//!   `src/main.rs` caller today), the env additionally gets
//!   `PSSHD_PTY_FD=<n>` naming the child-side fd number, and that fd is
//!   carried to the child through `Command::extra_fds` (ITEM-048 #48.2) --
//!   the loader route today, and a forked child's route too since #105.6.
//!   `with_terminal` (today's 2-argument form, every current caller)
//!   never wires a control descriptor; `with_terminal_control` is the
//!   additive entry point for a caller that has one.

use std::ffi::{CString, NulError, OsString};
use std::path::{Path, PathBuf};

use crate::platform::process::{Command, ExitStatus};

/// Shell used when psshd's own environment has no (or an empty) `$SHELL`.
pub const DEFAULT_SHELL: &str = concat!(crate::pseudobsd_prefix!(), "/bin/sh");

/// The child's `PATH`.
pub const CHILD_PATH: &str = concat!(crate::pseudobsd_prefix!(), "/bin");

/// The child's `HOME`, also its working directory.
pub const CHILD_HOME: &str = concat!(crate::pseudobsd_prefix!(), "/home");

/// The child's `TMPDIR` (docs/decisions/0002-filesystem-layout.md).
pub const CHILD_TMPDIR: &str = concat!(crate::pseudobsd_prefix!(), "/tmp");

/// The SFTP home (base of relative paths, `realpath(".")`): `CHILD_HOME`,
/// or `/data` in the maintenance build, which never touches PseudoBSD's
/// tree (ITEM-161; `/data` always exists on the console).
#[cfg(not(feature = "maint"))]
pub const SFTP_HOME: &str = CHILD_HOME;
/// The SFTP home of the maintenance build (see above).
#[cfg(feature = "maint")]
pub const SFTP_HOME: &str = "/data";

/// exit-status reported for `ExitStatus::Crashed` (128 + SIGSEGV).
pub const CRASH_STATUS: u32 = 139;

/// The maintenance build (`maint` feature, ITEM-161 Decision 2) runs
/// psshd's builtins only: never `PREFIX/bin/sh` or `$SHELL`, so a broken
/// PseudoBSD tree cannot break the rescue shell, and no child it starts reads
/// PseudoBSD's `PATH`/`HOME`/`TMPDIR`.
pub const BUILTINS_ONLY: bool = cfg!(feature = "maint");

/// Pick the shell file: `env_shell` (psshd's `$SHELL`) when set and
/// non-empty, else `DEFAULT_SHELL`; `None` when `is_file` says the chosen
/// path is not a regular file (the builtin-dispatch fallback), and always
/// `None` in the maintenance build ([`BUILTINS_ONLY`]).
/// `is_file` is a parameter so tests need no real files.
pub fn resolve_shell(env_shell: Option<OsString>, is_file: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    resolve_shell_with(BUILTINS_ONLY, env_shell, is_file)
}

/// [`resolve_shell`] with the build's choice as a parameter, so the host
/// tests (a default build) check the maintenance rule too.
pub fn resolve_shell_with(
    builtins_only: bool,
    env_shell: Option<OsString>,
    is_file: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    if builtins_only {
        return None;
    }
    let path = match env_shell {
        Some(s) if !s.is_empty() => PathBuf::from(s),
        _ => PathBuf::from(DEFAULT_SHELL),
    };
    if is_file(&path) {
        Some(path)
    } else {
        None
    }
}

/// `argv` for `$SHELL -c '<cmd>'`: `[basename(shell), "-c", cmd]`.
/// Errors if `cmd` holds a NUL byte (it cannot cross into a C argv).
pub fn shell_c_argv(shell: &Path, cmd: &str) -> Result<Vec<CString>, NulError> {
    Ok(vec![arg0(shell)?, CString::new("-c")?, CString::new(cmd)?])
}

/// `argv` for `$SHELL -l` (a login shell, #37.2): `[basename(shell),
/// "-l"]`. Errors only if the shell's file name holds a NUL byte.
pub fn shell_l_argv(shell: &Path) -> Result<Vec<CString>, NulError> {
    Ok(vec![arg0(shell)?, CString::new("-l")?])
}

/// What an SSH shell request runs (#37.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellSession {
    /// A shell file resolved: run `$SHELL -l` from this path as one
    /// long-lived child through the spawn library.
    Spawn(PathBuf),
    /// No shell file: psshd's line-mode builtin loop (#4.4), unchanged.
    LineLoop,
}

/// Choose the shell-request path from psshd's `$SHELL` and an `is_file`
/// probe, with the same resolution exec uses (`resolve_shell`).
pub fn shell_session(env_shell: Option<OsString>, is_file: impl Fn(&Path) -> bool) -> ShellSession {
    match resolve_shell(env_shell, is_file) {
        Some(p) => ShellSession::Spawn(p),
        None => ShellSession::LineLoop,
    }
}

/// The child's fixed env (see the module doc), as `KEY=value` strings.
/// Errors if `user` or the shell path holds a NUL byte.
pub fn child_env(shell: &Path, user: &str) -> Result<Vec<CString>, NulError> {
    let shell = shell.to_string_lossy();
    Ok(vec![
        CString::new(format!("PATH={}", CHILD_PATH))?,
        CString::new(format!("HOME={}", CHILD_HOME))?,
        CString::new(format!("SHELL={}", shell))?,
        CString::new(format!("USER={}", user))?,
        CString::new(format!("LOGNAME={}", user))?,
        CString::new(format!("TMPDIR={}", CHILD_TMPDIR))?,
    ])
}

/// The full spawn-library `Command` for `$SHELL -c '<cmd>'` run as `user`.
pub fn shell_c_command(shell: &Path, cmd: &str, user: &str) -> Result<Command, NulError> {
    shell_command(shell, shell_c_argv(shell, cmd)?, user)
}

/// The full spawn-library `Command` for `$SHELL -l` run as `user`.
pub fn shell_l_command(shell: &Path, user: &str) -> Result<Command, NulError> {
    shell_command(shell, shell_l_argv(shell)?, user)
}

// `shell` with `argv`, the fixed child env and cwd = CHILD_HOME.
fn shell_command(shell: &Path, argv: Vec<CString>, user: &str) -> Result<Command, NulError> {
    let mut c = Command::new(shell.to_path_buf());
    c.argv = argv;
    c.env = child_env(shell, user)?;
    c.cwd = Some(PathBuf::from(CHILD_HOME));
    Ok(c)
}

// argv[0]: the shell's file name ("sh" for PREFIX/bin/sh), or the
// whole path if it has none.
fn arg0(shell: &Path) -> Result<CString, NulError> {
    let name = shell
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| shell.to_string_lossy().into_owned());
    CString::new(name)
}

/// The client's terminal as psshd knows it when a child starts (#24.3):
/// the `pty-req` term name and the latest size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TermInfo<'a> {
    pub term: &'a str,
    pub cols: u32,
    pub rows: u32,
}

/// A psshd-owned control descriptor for a `pty-req` session, once #107.3's
/// transport is actually wired through this child (#132's job -- no
/// `src/main.rs` caller constructs one today, 2026-12-04). `child_fd` is
/// the slot number the child sees it on -- what the `PSSHD_PTY_FD` env var
/// names (`docs/terminal.md` "Emulated PTY (#107)" design call (c)); the
/// caller must pick a number `>= 4` (fd 3 crashes the loader's hijack
/// vehicle, `docs/spawn-mechanism.md` section 9 and that design call's
/// "Why not fd 3" -- this module does not re-check that, `child_fd <= 2`
/// is `Command::extra_fds`'s own rejection in `src/platform/process.rs`).
/// `parent_fd` is psshd's own end of the pair, duplicated into the child
/// through `Command::extra_fds` (ITEM-048 #48.2) -- the loader route
/// today, and a forked child's route too since #105.6 lifted
/// `spawn_forkd`'s extra-fd refusal (that design call's "Consequence:
/// this needs #105").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlFd {
    pub child_fd: libc::c_int,
    pub parent_fd: libc::c_int,
}

/// The terminal variables a child gets under `pty-req` (module doc):
/// `TERM` (`dumb` for an empty name), then `COLUMNS` and `LINES`, each
/// omitted when 0 (the client did not know), then -- only when `control`
/// is `Some` -- `PSSHD_PTY_FD=<control.child_fd>` (design call (c)).
/// `control` is `None` whenever no control descriptor is wired for this
/// session (today, always); the variable is then omitted, exactly as
/// before this var existed. Errors on a NUL in `term`.
pub fn terminal_env(term: &str, cols: u32, rows: u32, control: Option<ControlFd>) -> Result<Vec<CString>, NulError> {
    let term = if term.is_empty() { "dumb" } else { term };
    let mut env = vec![CString::new(format!("TERM={}", term))?];
    if cols > 0 {
        env.push(CString::new(format!("COLUMNS={}", cols))?);
    }
    if rows > 0 {
        env.push(CString::new(format!("LINES={}", rows))?);
    }
    if let Some(c) = control {
        env.push(CString::new(format!("PSSHD_PTY_FD={}", c.child_fd))?);
    }
    Ok(env)
}

/// `c` with `terminal_env` appended when `tty` is `Some` (a `pty-req`
/// came first); `None` returns `c` unchanged. Never wires a control
/// descriptor -- equivalent to `with_terminal_control(c, tty, None)`.
/// This is the stable 2-argument form every current `src/main.rs` caller
/// uses; it keeps that exact signature so those call sites compile and
/// behave unchanged (ITEM-131 #131.2).
pub fn with_terminal(c: Command, tty: Option<TermInfo<'_>>) -> Result<Command, NulError> {
    with_terminal_control(c, tty, None)
}

/// `with_terminal`, plus (when `control` is `Some`) #107.3's control
/// descriptor: `terminal_env` gains `PSSHD_PTY_FD`, and `control`'s
/// `parent_fd` is carried to the child on `control.child_fd` through
/// `Command::extra_fds` (module doc). Either `tty` or `control` being
/// `None` leaves that piece of `c` unchanged; both `None` (every current
/// caller, via `with_terminal`) is byte for byte identical to today's
/// `with_terminal`. `control` is only ever consulted when `tty` is also
/// `Some` -- a control descriptor makes no sense without the `pty-req`
/// that would carry it (design call (c): "set only when a `pty-req`
/// happened and the control descriptor was actually wired").
///
/// `control.child_fd`/`parent_fd` always land in `c.extra_fds[0]`: every
/// caller today builds `c` through `shell_c_command`/`shell_l_command`,
/// neither of which ever populates `extra_fds` themselves, so slot 0 is
/// free whenever this function is reached with `control: Some`. This is
/// a parent/session-handling path (not a forked child's, CLAUDE.md
/// "Child-process scheme"), so it debug-asserts the invariant instead of
/// panicking release builds on it -- same convention `process.rs`'s
/// `extra_fds_for_run` uses for an analogous "already validated, should
/// always hold" check; a violation overwrites slot 0 rather than
/// crashing the session, which would be a real bug elsewhere to fix, not
/// something to mask by silently dropping the descriptor either way.
pub fn with_terminal_control(
    mut c: Command,
    tty: Option<TermInfo<'_>>,
    control: Option<ControlFd>,
) -> Result<Command, NulError> {
    if let Some(t) = tty {
        c.env.extend(terminal_env(t.term, t.cols, t.rows, control)?);
        if let Some(ctrl) = control {
            debug_assert!(
                c.extra_fds[0].is_none(),
                "with_terminal_control: extra_fds[0] already populated"
            );
            c.extra_fds[0] = Some((ctrl.child_fd, ctrl.parent_fd));
        }
    }
    Ok(c)
}

/// What the exec waiter sends the child on one poll (#24.3; generalized by
/// #131.4 to carry any signal through the same `Child::kill` path, rather
/// than a second hardcoded variant/flag per signal -- SIGINT (Ctrl-C) and
/// now SIGWINCH (`window-change`, `docs/terminal.md` "Emulated PTY (#107)"
/// design call (f)) both travel as `Signal(sig)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaiterSignal {
    /// Nothing this poll.
    None,
    /// SIGKILL: the channel closed, the connection dropped or psshd is
    /// standing down.
    Kill,
    /// Send this signal to the direct child; the relay keeps running.
    /// SIGINT: the client typed `VINTR` (or sent a `signal` request naming
    /// INT) under a PTY. SIGWINCH: a `window-change` arrived under a PTY
    /// (#131.4).
    Signal(i32),
}

/// The waiter's choice from its flags: `kill_requested` (kill flag or
/// stand-down), `killed` (SIGKILL already sent) and `pending_signal` (the
/// next signal to deliver, taken and cleared by the caller). SIGKILL is
/// sent once and wins over a pending signal; after it, nothing more is
/// sent.
pub fn waiter_signal(kill_requested: bool, killed: bool, pending_signal: Option<i32>) -> WaiterSignal {
    if killed {
        WaiterSignal::None
    } else if kill_requested {
        WaiterSignal::Kill
    } else if let Some(sig) = pending_signal {
        WaiterSignal::Signal(sig)
    } else {
        WaiterSignal::None
    }
}

/// What the SSH channel reports when the child is done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshExit {
    /// Send `exit-status` with this value.
    Status(u32),
    /// Send `exit-signal` with this RFC 4254 signal name (no "SIG").
    Signal(&'static str),
}

/// Map the spawn library's `ExitStatus` to the SSH report (module doc).
pub fn ssh_exit(st: ExitStatus) -> SshExit {
    match st {
        ExitStatus::Exited(n) => SshExit::Status(u32::from(n)),
        ExitStatus::Signaled(s) => match signal_name(s) {
            Some(name) => SshExit::Signal(name),
            None => SshExit::Status(128u32.wrapping_add(s as u32) & 0xFF),
        },
        ExitStatus::Crashed => SshExit::Status(CRASH_STATUS),
        // #224: a stopped child, 128 + the stop signal (as `sh` reports it).
        ExitStatus::Stopped(s) => SshExit::Status(128u32.wrapping_add(s as u32) & 0xFF),
    }
}

/// RFC 4254 section 6.10 signal name for `sig`, if it has one. Numbers
/// come from `libc`, so they are the target's (FreeBSD's on the console).
pub fn signal_name(sig: i32) -> Option<&'static str> {
    let name = match sig {
        libc::SIGABRT => "ABRT",
        libc::SIGALRM => "ALRM",
        libc::SIGFPE => "FPE",
        libc::SIGHUP => "HUP",
        libc::SIGILL => "ILL",
        libc::SIGINT => "INT",
        libc::SIGKILL => "KILL",
        libc::SIGPIPE => "PIPE",
        libc::SIGQUIT => "QUIT",
        libc::SIGSEGV => "SEGV",
        libc::SIGTERM => "TERM",
        libc::SIGUSR1 => "USR1",
        libc::SIGUSR2 => "USR2",
        _ => return None,
    };
    Some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn yes(_: &Path) -> bool {
        true
    }

    fn no(_: &Path) -> bool {
        false
    }

    // ----- shell resolution -----

    #[test]
    fn shell_from_env_when_set() {
        let got = resolve_shell(Some(OsString::from("/data/x/brush")), yes);
        assert_eq!(got, Some(PathBuf::from("/data/x/brush")));
    }

    #[test]
    fn shell_default_when_unset() {
        assert_eq!(resolve_shell(None, yes), Some(PathBuf::from(DEFAULT_SHELL)));
    }

    #[test]
    fn shell_default_when_empty() {
        let got = resolve_shell(Some(OsString::new()), yes);
        assert_eq!(got, Some(PathBuf::from(DEFAULT_SHELL)));
    }

    #[test]
    fn shell_missing_falls_back_to_builtins() {
        assert_eq!(resolve_shell(None, no), None);
        assert_eq!(resolve_shell(Some(OsString::from("/data/x/brush")), no), None);
    }

    #[test]
    fn maint_build_always_takes_the_builtins() {
        // ITEM-161 Decision 2: whatever $SHELL says and whatever exists.
        // (BUILTINS_ONLY itself is false here: host tests run the default build.)
        assert_eq!(resolve_shell_with(true, None, yes), None);
        assert_eq!(resolve_shell_with(true, Some(OsString::from("/data/x/brush")), yes), None);
        assert_eq!(resolve_shell_with(false, None, yes), Some(PathBuf::from(DEFAULT_SHELL)));
    }

    #[test]
    fn shell_set_but_missing_does_not_use_default() {
        // Only DEFAULT_SHELL exists: a set $SHELL that is missing still
        // means "no shell", never a silent switch to the default.
        let only_default = |p: &Path| p == Path::new(DEFAULT_SHELL);
        assert_eq!(resolve_shell(Some(OsString::from("/nope/sh")), only_default), None);
        assert_eq!(resolve_shell(None, only_default), Some(PathBuf::from(DEFAULT_SHELL)));
    }

    #[test]
    fn shell_resolution_checks_the_real_filesystem() {
        let is_file = |p: &Path| p.is_file();
        // A directory is not a shell file.
        assert_eq!(resolve_shell(Some(OsString::from("/")), is_file), None);
        assert_eq!(
            resolve_shell(Some(OsString::from("/bin/sh")), is_file),
            Some(PathBuf::from("/bin/sh"))
        );
    }

    // ----- argv / env / command -----

    fn strs(v: &[CString]) -> Vec<&str> {
        v.iter().map(|c| c.to_str().unwrap()).collect()
    }

    #[test]
    fn argv_is_basename_dash_c_cmd() {
        let argv = shell_c_argv(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "echo 'a b'; exit 7").unwrap();
        assert_eq!(strs(&argv), ["sh", "-c", "echo 'a b'; exit 7"]);
    }

    #[test]
    fn argv_keeps_cmd_as_one_argument() {
        let argv = shell_c_argv(Path::new("/bin/sh"), "  a   b  ").unwrap();
        assert_eq!(argv.len(), 3);
        assert_eq!(argv[2].to_str().unwrap(), "  a   b  ");
    }

    #[test]
    fn argv_empty_cmd() {
        let argv = shell_c_argv(Path::new("/bin/sh"), "").unwrap();
        assert_eq!(strs(&argv), ["sh", "-c", ""]);
    }

    #[test]
    fn argv_rejects_nul() {
        assert!(shell_c_argv(Path::new("/bin/sh"), "a\0b").is_err());
    }

    #[test]
    fn login_argv_is_basename_dash_l() {
        let argv = shell_l_argv(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh"))).unwrap();
        assert_eq!(strs(&argv), ["sh", "-l"]);
    }

    #[test]
    fn login_argv_uses_shell_file_name() {
        let argv = shell_l_argv(Path::new("/data/x/brush")).unwrap();
        assert_eq!(strs(&argv), ["brush", "-l"]);
    }

    #[test]
    fn login_command_has_path_argv_env_cwd() {
        let c = shell_l_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "root").unwrap();
        assert_eq!(c.path, PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/sh")));
        assert_eq!(strs(&c.argv), ["sh", "-l"]);
        assert_eq!(
            strs(&c.env),
            [
                concat!("PATH=", crate::pseudobsd_prefix!(), "/bin"),
                concat!("HOME=", crate::pseudobsd_prefix!(), "/home"),
                concat!("SHELL=", crate::pseudobsd_prefix!(), "/bin/sh"),
                "USER=root",
                "LOGNAME=root",
                concat!("TMPDIR=", crate::pseudobsd_prefix!(), "/tmp"),
            ]
        );
        assert_eq!(c.cwd, Some(PathBuf::from(CHILD_HOME)));
    }

    #[test]
    fn login_command_rejects_nul_user() {
        assert!(shell_l_command(Path::new("/bin/sh"), "a\0b").is_err());
    }

    #[test]
    fn login_command_runs_through_spawn_library_on_host() {
        // `$SHELL -l` reads its commands from stdin, as a shell session
        // does: stdin streamed in, stdout out, the exit code back.
        use crate::platform::process::{spawn, Stdio, StdioFd};
        use std::io::{Read, Write};
        let mut c = shell_l_command(Path::new("/bin/sh"), "u2").unwrap();
        c.cwd = None;
        let stdio = Stdio { stdin: StdioFd::Pipe, stdout: StdioFd::Pipe, stderr: StdioFd::Null };
        let mut child = spawn(&c, stdio).expect("spawn /bin/sh -l");
        {
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"printf '%s|' \"$USER\"\nexit 5\n").unwrap();
        }
        let mut out = String::new();
        child.stdout.as_mut().unwrap().read_to_string(&mut out).unwrap();
        let st = child.wait().unwrap();
        assert!(out.ends_with("u2|"), "got {out:?}");
        assert_eq!(ssh_exit(st), SshExit::Status(5));
    }

    // ----- shell-request path selection -----

    #[test]
    fn shell_request_spawns_when_shell_present() {
        assert_eq!(shell_session(None, yes), ShellSession::Spawn(PathBuf::from(DEFAULT_SHELL)));
        assert_eq!(
            shell_session(Some(OsString::from("/data/x/brush")), yes),
            ShellSession::Spawn(PathBuf::from("/data/x/brush"))
        );
    }

    #[test]
    fn shell_request_line_loop_when_shell_missing() {
        assert_eq!(shell_session(None, no), ShellSession::LineLoop);
        assert_eq!(shell_session(Some(OsString::from("/data/x/brush")), no), ShellSession::LineLoop);
        // A set-but-missing $SHELL is still the line loop, never the default.
        let only_default = |p: &Path| p == Path::new(DEFAULT_SHELL);
        assert_eq!(
            shell_session(Some(OsString::from("/nope/sh")), only_default),
            ShellSession::LineLoop
        );
    }

    #[test]
    fn env_is_fixed_minimal_set() {
        let env = child_env(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "alice").unwrap();
        assert_eq!(
            strs(&env),
            [
                concat!("PATH=", crate::pseudobsd_prefix!(), "/bin"),
                concat!("HOME=", crate::pseudobsd_prefix!(), "/home"),
                concat!("SHELL=", crate::pseudobsd_prefix!(), "/bin/sh"),
                "USER=alice",
                "LOGNAME=alice",
                concat!("TMPDIR=", crate::pseudobsd_prefix!(), "/tmp"),
            ]
        );
    }

    #[test]
    fn env_rejects_nul_user() {
        assert!(child_env(Path::new("/bin/sh"), "a\0b").is_err());
    }

    #[test]
    fn command_has_path_argv_env_cwd() {
        let c = shell_c_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "id", "root").unwrap();
        assert_eq!(c.path, PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/sh")));
        assert_eq!(strs(&c.argv), ["sh", "-c", "id"]);
        assert_eq!(c.env.len(), 6);
        assert_eq!(c.cwd, Some(PathBuf::from(CHILD_HOME)));
    }

    #[test]
    fn command_runs_through_spawn_library_on_host() {
        // End to end on the host: argv, env and the exit code survive
        // the spawn library. cwd is overridden because CHILD_HOME does
        // not exist on a dev machine.
        use crate::platform::process::{spawn, Stdio, StdioFd};
        use std::io::Read;
        let mut c = shell_c_command(
            Path::new("/bin/sh"),
            "printf '%s|%s|%s|%s' \"$0\" \"$HOME\" \"$USER\" \"$PATH\"; exit 7",
            "u1",
        )
        .unwrap();
        c.cwd = None;
        let stdio = Stdio { stdin: StdioFd::Null, stdout: StdioFd::Pipe, stderr: StdioFd::Null };
        let mut child = spawn(&c, stdio).expect("spawn /bin/sh");
        let mut out = String::new();
        child.stdout.as_mut().unwrap().read_to_string(&mut out).unwrap();
        let st = child.wait().unwrap();
        // $0 under std::process::Command is the program path, not argv[0].
        assert!(out.ends_with(concat!("|", crate::pseudobsd_prefix!(), "/home|u1|", crate::pseudobsd_prefix!(), "/bin")), "got {out:?}");
        assert_eq!(ssh_exit(st), SshExit::Status(7));
    }

    // ----- terminal env (#24.3) -----

    #[test]
    fn terminal_env_full() {
        let env = terminal_env("xterm-256color", 132, 50, None).unwrap();
        assert_eq!(strs(&env), ["TERM=xterm-256color", "COLUMNS=132", "LINES=50"]);
    }

    #[test]
    fn terminal_env_empty_term_is_dumb_and_zero_size_omitted() {
        assert_eq!(strs(&terminal_env("", 0, 0, None).unwrap()), ["TERM=dumb"]);
        assert_eq!(strs(&terminal_env("vt100", 80, 0, None).unwrap()), ["TERM=vt100", "COLUMNS=80"]);
        assert_eq!(strs(&terminal_env("vt100", 0, 24, None).unwrap()), ["TERM=vt100", "LINES=24"]);
    }

    #[test]
    fn terminal_env_rejects_nul() {
        assert!(terminal_env("x\0y", 80, 24, None).is_err());
    }

    // ----- control descriptor (ITEM-131 #131.2, 107.3 design call (c)) -----

    #[test]
    fn terminal_env_with_control_appends_pty_fd_last() {
        let ctrl = ControlFd { child_fd: 7, parent_fd: 42 };
        let env = terminal_env("xterm", 80, 24, Some(ctrl)).unwrap();
        assert_eq!(strs(&env), ["TERM=xterm", "COLUMNS=80", "LINES=24", "PSSHD_PTY_FD=7"]);
    }

    #[test]
    fn terminal_env_without_control_omits_pty_fd() {
        // Same call shape as terminal_env_full, explicit about why: no
        // control descriptor means no PSSHD_PTY_FD, exactly as before
        // this variable existed.
        let env = terminal_env("xterm", 80, 24, None).unwrap();
        assert!(!strs(&env).contains(&"PSSHD_PTY_FD=7"));
        assert_eq!(strs(&env), ["TERM=xterm", "COLUMNS=80", "LINES=24"]);
    }

    #[test]
    fn with_terminal_none_leaves_command_unchanged() {
        let base = shell_c_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "id", "root").unwrap();
        let c = with_terminal(base.clone(), None).unwrap();
        assert_eq!(c.path, base.path);
        assert_eq!(c.argv, base.argv);
        assert_eq!(c.env, base.env);
        assert_eq!(c.cwd, base.cwd);
        assert_eq!(c.extra_fds, base.extra_fds);
    }

    #[test]
    fn with_terminal_appends_after_fixed_env() {
        let base = shell_l_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "root").unwrap();
        let tty = TermInfo { term: "xterm", cols: 80, rows: 24 };
        let c = with_terminal(base.clone(), Some(tty)).unwrap();
        assert_eq!(c.argv, base.argv);
        assert_eq!(c.cwd, base.cwd);
        assert_eq!(
            strs(&c.env),
            [
                concat!("PATH=", crate::pseudobsd_prefix!(), "/bin"),
                concat!("HOME=", crate::pseudobsd_prefix!(), "/home"),
                concat!("SHELL=", crate::pseudobsd_prefix!(), "/bin/sh"),
                "USER=root",
                "LOGNAME=root",
                concat!("TMPDIR=", crate::pseudobsd_prefix!(), "/tmp"),
                "TERM=xterm",
                "COLUMNS=80",
                "LINES=24",
            ]
        );
        // The 2-argument form never wires a control descriptor, with or
        // without a pty-req.
        assert_eq!(c.extra_fds, [None; 8]);
        let bad = TermInfo { term: "a\0b", cols: 1, rows: 1 };
        assert!(with_terminal(base, Some(bad)).is_err());
    }

    #[test]
    fn with_terminal_control_both_some_wires_env_and_extra_fd() {
        let base = shell_l_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "root").unwrap();
        let tty = TermInfo { term: "xterm", cols: 80, rows: 24 };
        let ctrl = ControlFd { child_fd: 9, parent_fd: 55 };
        let c = with_terminal_control(base.clone(), Some(tty), Some(ctrl)).unwrap();
        assert_eq!(
            strs(&c.env),
            [
                concat!("PATH=", crate::pseudobsd_prefix!(), "/bin"),
                concat!("HOME=", crate::pseudobsd_prefix!(), "/home"),
                concat!("SHELL=", crate::pseudobsd_prefix!(), "/bin/sh"),
                "USER=root",
                "LOGNAME=root",
                concat!("TMPDIR=", crate::pseudobsd_prefix!(), "/tmp"),
                "TERM=xterm",
                "COLUMNS=80",
                "LINES=24",
                "PSSHD_PTY_FD=9",
            ]
        );
        assert_eq!(c.extra_fds[0], Some((9, 55)));
        assert!(c.extra_fds[1..].iter().all(Option::is_none));
    }

    #[test]
    fn with_terminal_control_is_with_terminal_when_control_is_none() {
        let base = shell_l_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "root").unwrap();
        let tty = TermInfo { term: "xterm", cols: 80, rows: 24 };
        let via_control = with_terminal_control(base.clone(), Some(tty), None).unwrap();
        let via_plain = with_terminal(base, Some(tty)).unwrap();
        assert_eq!(via_control.env, via_plain.env);
        assert_eq!(via_control.extra_fds, via_plain.extra_fds);
    }

    #[test]
    fn with_terminal_control_ignores_control_without_pty_req() {
        // No pty-req: control is never consulted, even if Some -- a
        // control descriptor makes no sense without the pty-req that
        // would carry it (design call (c)).
        let base = shell_c_command(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "id", "root").unwrap();
        let ctrl = ControlFd { child_fd: 9, parent_fd: 55 };
        let c = with_terminal_control(base.clone(), None, Some(ctrl)).unwrap();
        assert_eq!(c.env, base.env);
        assert_eq!(c.extra_fds, base.extra_fds);
    }

    #[test]
    fn waiter_signal_choices() {
        use WaiterSignal::*;
        // #131.4: `use WaiterSignal::*` brings its own `None` into scope,
        // shadowing `Option::None` -- the 3rd argument's bare `None` would
        // otherwise resolve to `WaiterSignal::None` (a real E0308 this row
        // hit, host-test.sh 2026-12-04). `Option::None` names the
        // `pending_signal: Option<i32>` parameter's `None` explicitly; the
        // bare `None`/`Kill`/`Signal` on the assertions' right-hand side
        // are still the glob-imported `WaiterSignal` variants.
        assert_eq!(waiter_signal(false, false, Option::None), None);
        assert_eq!(waiter_signal(false, false, Some(libc::SIGINT)), Signal(libc::SIGINT));
        // The same path carries SIGWINCH, not a second variant.
        assert_eq!(waiter_signal(false, false, Some(libc::SIGWINCH)), Signal(libc::SIGWINCH));
        assert_eq!(waiter_signal(true, false, Option::None), Kill);
        // Kill wins over a pending signal.
        assert_eq!(waiter_signal(true, false, Some(libc::SIGINT)), Kill);
        // Once SIGKILL went out, nothing more is sent.
        assert_eq!(waiter_signal(true, true, Option::None), None);
        assert_eq!(waiter_signal(true, true, Some(libc::SIGINT)), None);
        assert_eq!(waiter_signal(false, true, Some(libc::SIGINT)), None);
    }

    // ----- ExitStatus -> SSH -----

    #[test]
    fn exited_maps_to_status() {
        assert_eq!(ssh_exit(ExitStatus::Exited(0)), SshExit::Status(0));
        assert_eq!(ssh_exit(ExitStatus::Exited(7)), SshExit::Status(7));
        assert_eq!(ssh_exit(ExitStatus::Exited(255)), SshExit::Status(255));
    }

    #[test]
    fn crashed_maps_to_139() {
        assert_eq!(ssh_exit(ExitStatus::Crashed), SshExit::Status(CRASH_STATUS));
        assert_eq!(ssh_exit(ExitStatus::Stopped(17)), SshExit::Status(145));
        assert_eq!(CRASH_STATUS, 139);
    }

    #[test]
    fn named_signals_map_to_exit_signal() {
        assert_eq!(ssh_exit(ExitStatus::Signaled(libc::SIGKILL)), SshExit::Signal("KILL"));
        assert_eq!(ssh_exit(ExitStatus::Signaled(libc::SIGTERM)), SshExit::Signal("TERM"));
        assert_eq!(ssh_exit(ExitStatus::Signaled(libc::SIGSEGV)), SshExit::Signal("SEGV"));
        assert_eq!(ssh_exit(ExitStatus::Signaled(libc::SIGUSR2)), SshExit::Signal("USR2"));
    }

    #[test]
    fn unnamed_signal_maps_to_128_plus() {
        // SIGWINCH has no RFC 4254 name.
        let s = libc::SIGWINCH;
        assert_eq!(signal_name(s), None);
        assert_eq!(ssh_exit(ExitStatus::Signaled(s)), SshExit::Status(128 + s as u32));
    }
}
