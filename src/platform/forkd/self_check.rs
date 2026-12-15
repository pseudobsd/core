// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Startup self-check for the fork server (ITEM-065 #65.17): after
//! `lifecycle::start_server` returns a live client, but before the first
//! user command is routed through it, drive one real clap applet
//! through the exact production applet path (psshd client -> forked
//! `sh` -> external channel -> `fork_applet`) with its stdout and
//! stderr drained via a pipe this parent empties.
//!
//! Why: on a boot where a later payload process has already run clap-
//! forking applets, forked widened applets crash with `raw=0, no status
//! byte` (ITEM-065 "Production shape" 2026-11-22 Run 2). The 65.16
//! safety net flips a sticky flag on that first `Crashed`, but the
//! command that triggered the flip is itself the user's first widened
//! applet after a psshd restart on the same boot: it fails visibly.
//! The self-check makes psshd itself be that first command, so the
//! user's first widened applet lands on the loader when the boot is
//! used.
//!
//! Decision from the probe's exit (mapped from the sh wrapper's
//! reported status -- `launcher::shell_status` turns a child's
//! `ExitStatus::Crashed` into shell status `139 = 128 + SIGSEGV`):
//!
//! - `Exited(0)` -> Clean: forked applet exited normally; keep forking.
//! - `Exited(139)` -> Crashed: the applet was reaped `raw=0, no status
//!   byte`, propagated through brush. The SERVER'S own 65.16 wiring
//!   (`reap_and_report`) has already flipped its process-wide
//!   `APPLET_FORK_DISABLED` as the applet reaped, so future widened
//!   applets route to Loader. psshd only klogs the self-check marker.
//! - Anything else (non-zero non-139 exit, signalled, sh fork crashed,
//!   timeout, server I/O error, pipe-making failure) -> Error: fail
//!   safe. The applet did NOT crash in the server (or we never got as
//!   far as the server's reap), so the server's flag is still clear.
//!   psshd cannot reach into the server's static, so the strongest
//!   safe thing it can do is call `forkd::disable_in_this_process()`:
//!   every future `sh` spawn then routes through the loader, not the
//!   fork server. klog the error label.
//!
//! Why not flip psshd's own `fallback::APPLET_FORK_DISABLED`: the flag
//! is a per-process `AtomicBool` whose only readers are in the server
//! process (`contrib/sh/src/forkd.rs` consults it via
//! `plan::external_route_with_fallback`). psshd flipping its own
//! copy changes no routing. The server's flip is auto on the Crashed
//! path; on the Error path we disable the server from psshd's side.
//!
//! The pure `decide` function is host-tested; `run`/`probe` do live I/O
//! and are exercised by ITEM-065 #65.5 step (7).

use std::ffi::c_int;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use crate::platform::forkd::client::Client;
use crate::platform::forkd::proto;
use crate::platform::klog;
use crate::platform::process::ExitStatus;

/// Bound on the probe. A forked applet (success or crash) reports its
/// exit well under a second in the production path; five seconds is
/// generous head room and still well under psshd's own startup budget.
pub const SELF_CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// The brush/launcher shell-status for `ExitStatus::Crashed`
/// (contrib/sh/src/launcher.rs `shell_status`: `128 + SIGSEGV`). When
/// the forked applet is reaped `raw=0, no status byte`, brush turns
/// that into this shell exit code for the sh wrapper. Kept as a named
/// constant so the mapping is traceable from the self-check to the
/// mapping it depends on.
const SHELL_STATUS_CRASHED: u8 = 139;

/// The observed result of one self-check probe. Internal to this
/// module and `#[cfg(test)]`-public for the host tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelfCheckOutcome {
    /// The probe applet exited `0`: the production fork path is
    /// healthy on this boot.
    Clean,
    /// The probe applet crashed with the known `raw=0, no status byte`
    /// shape (reached us as `Exited(139)` through the sh wrapper).
    Crashed,
    /// Anything else, including a shorter-lived startup problem (pipe
    /// make, client spawn, timeout, non-Crashed non-zero exit). Fail
    /// safe.
    Error(String),
}

/// What the self-check tells the spawn library to do. Operator-visible
/// effects only -- see the module doc for why the applet-fork flag is
/// not flipped from this side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfCheckAction {
    /// Call `forkd::disable_in_this_process()` on psshd: every future
    /// `sh` spawn routes through the loader rather than the fork
    /// server. Used on the Error path, where we did not confirm a
    /// clean applet fork AND could not use the server's own 65.16
    /// wiring (which auto-flips on an actually-crashed applet). This
    /// is the strongest fail-safe psshd can apply from its own side.
    pub disable_fork_server: bool,
    /// The klog line to emit, if any. None on the Clean path.
    pub klog_message: Option<String>,
}

/// Pure decision: which action corresponds to this outcome.
pub fn decide(outcome: &SelfCheckOutcome) -> SelfCheckAction {
    match outcome {
        SelfCheckOutcome::Clean => SelfCheckAction {
            disable_fork_server: false,
            klog_message: None,
        },
        SelfCheckOutcome::Crashed => SelfCheckAction {
            disable_fork_server: false,
            klog_message: Some(
                // The server-side flag flip is automatic in
                // `reap_and_report` when it sees the applet crash the
                // self-check drove; psshd just marks that the
                // self-check was the trigger. The literal line is
                // load-bearing for ITEM-065 65.5 step (7).
                "forkd: startup self-check crashed; applet forking disabled for this process"
                    .to_string(),
            ),
        },
        SelfCheckOutcome::Error(label) => SelfCheckAction {
            disable_fork_server: true,
            klog_message: Some(format!(
                "forkd: startup self-check error ({label}); fork server disabled for this process"
            )),
        },
    }
}

/// Run the startup self-check against the just-started fork server.
///
/// Must be called by the spawn-library lifecycle exactly once, between
/// a successful `start_server` and the first user command going out on
/// `client`. Re-entrant callers are unexpected and would race their own
/// probe against the live user workload; the lifecycle guarantees
/// single-shot (ITEM-065 #65.17).
pub fn run(sh_path: &Path, client: &Client) {
    let outcome = probe(sh_path, client);
    apply(&outcome);
}

/// Apply the action for an outcome: disable the server if the action
/// says so, then klog. `forkd::disable_in_this_process` is sticky and
/// idempotent (safe to call more than once).
fn apply(outcome: &SelfCheckOutcome) {
    let action = decide(outcome);
    if action.disable_fork_server {
        crate::platform::forkd::disable_in_this_process();
    }
    if let Some(msg) = action.klog_message {
        klog(&msg);
    }
}

/// Drive one applet through the production path and classify the
/// result. Owns all the fds it creates; releases them on every exit
/// path.
fn probe(sh_path: &Path, client: &Client) -> SelfCheckOutcome {
    let bin_dir = match sh_path.parent() {
        Some(p) => p,
        None => return SelfCheckOutcome::Error("sh_path has no parent".to_string()),
    };
    let ls_path = bin_dir.join("ls");
    // Absolute paths both sides: brush treats the simple command as
    // "run exactly this file"; the external route sees parent == bin
    // dir, basename == "ls" in FORK_SAFE_APPLETS_WIDE -> ForkApplet.
    // Output of `ls <bin_dir>` is a few hundred bytes (applet copies);
    // the parent drains it.
    let script = format!("{} {}", ls_path.display(), bin_dir.display());
    let run = proto::Run {
        path: sh_path.as_os_str().as_bytes().to_vec(),
        argv: vec![
            b"sh".to_vec(),
            b"-c".to_vec(),
            script.into_bytes(),
        ],
        env: Vec::new(),
        cwd: None,
        extra_fds: Vec::new(),
    };

    // Pipes. stdin: child reads EOF right away (parent closes its
    // write end before the spawn). stdout/stderr: one pipe, same
    // write-end fd passed twice to the server; SCM_RIGHTS gives the
    // server two handles to the same pipe write end, which the child
    // dup2s onto 1 and 2. No /dev/null.
    let mut p_in = [-1_i32; 2];
    if unsafe { libc::pipe(p_in.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        return SelfCheckOutcome::Error(format!("stdin pipe: {e}"));
    }
    let mut p_out = [-1_i32; 2];
    if unsafe { libc::pipe(p_out.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::close(p_in[0]);
            libc::close(p_in[1]);
        }
        return SelfCheckOutcome::Error(format!("stdout pipe: {e}"));
    }
    let (stdin_r, stdin_w) = (p_in[0], p_in[1]);
    let (stdout_r, stdout_w) = (p_out[0], p_out[1]);

    // Child sees stdin EOF immediately.
    unsafe { libc::close(stdin_w) };

    let spawn_res = client.spawn(&run, [stdin_r, stdout_w, stdout_w], &[]);
    // The server now holds its own copies by SCM_RIGHTS; close ours.
    // (stdout_w was sent twice; one close here is correct -- it's one
    // fd on our side.)
    unsafe {
        libc::close(stdin_r);
        libc::close(stdout_w);
    }

    let mut child = match spawn_res {
        Ok(c) => c,
        Err(e) => {
            unsafe { libc::close(stdout_r) };
            return SelfCheckOutcome::Error(format!("spawn: {e}"));
        }
    };

    // Drain the pipe on a helper thread so the forked child never
    // blocks on a full pipe buffer. Takes ownership of stdout_r and
    // closes it at EOF (which arrives once the child _exits and the
    // server's copies are closed in `fork_command`). The handle is
    // deliberately not joined: a wedged server (e.g. #65.13 D-state
    // reap hang) would never close its fd copies, leaving the drain
    // thread blocked in `read()`; this would in turn block psshd
    // startup, which the bounded timeout exists to prevent. The
    // leaked thread is a one-shot per server start and exits when
    // psshd does, or when the OS tears the pipe down.
    let _ = std::thread::spawn(move || drain_to_eof(stdout_r));

    let outcome = match child.wait_timeout(SELF_CHECK_TIMEOUT) {
        Ok(Some(status)) => classify(status),
        Ok(None) => {
            // Bounded wait expired. Kill the sh fork and give the
            // server a short window to reap and send Exited before
            // we give up. A longer wait here would re-introduce the
            // unbounded-startup shape the whole self-check is here
            // to avoid.
            let _ = child.kill(libc::SIGKILL);
            let _ = child.wait_timeout(Duration::from_millis(500));
            SelfCheckOutcome::Error("probe timed out".to_string())
        }
        Err(e) => SelfCheckOutcome::Error(format!("wait: {e}")),
    };

    // Drop the ForkedChild: closes the per-command socket. The server
    // reaps any residual child and closes its fd copies, which lets
    // the detached drain thread finish naturally. A wedged server
    // leaves it hanging until process exit (see comment above).
    drop(child);

    outcome
}

/// Read and discard until EOF or error; close the fd.
fn drain_to_eof(fd: c_int) {
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: fd is ours, buf is a live array.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
    }
    // SAFETY: fd is ours; a second close would be EBADF, harmless.
    unsafe { libc::close(fd) };
}

/// Map the sh wrapper's exit status to the self-check outcome. See the
/// module doc for the mapping.
fn classify(status: ExitStatus) -> SelfCheckOutcome {
    match status {
        ExitStatus::Exited(0) => SelfCheckOutcome::Clean,
        ExitStatus::Exited(c) if c == SHELL_STATUS_CRASHED => SelfCheckOutcome::Crashed,
        ExitStatus::Exited(c) => SelfCheckOutcome::Error(format!("probe exited {c}")),
        ExitStatus::Signaled(s) => SelfCheckOutcome::Error(format!("probe signalled {s}")),
        // The sh fork itself crashed (unusual; not the applet-crash
        // shape, which propagates as Exited(139) via brush). Fail safe.
        ExitStatus::Crashed => SelfCheckOutcome::Error("probe forked-sh crashed".to_string()),
        ExitStatus::Stopped(s) => SelfCheckOutcome::Error(format!("probe stopped {s}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Host tests for the decision mapping (ITEM-065 #65.17 DoD):
    // Crashed / Exited / error -> flag.

    #[test]
    fn clean_outcome_does_nothing() {
        let a = decide(&SelfCheckOutcome::Clean);
        assert!(!a.disable_fork_server, "Clean: never disable the fork server");
        assert!(a.klog_message.is_none(), "Clean: no klog line");
    }

    #[test]
    fn crashed_outcome_does_not_disable_server_and_logs_the_self_check_line() {
        // The server auto-flips its own applet-fork flag when it
        // reaps the self-check applet crash (65.16 wiring). psshd's
        // own flag flip would be inert (per-process AtomicBool), and
        // disabling the whole fork server would be too aggressive
        // because forked `sh` + the always-safe applets still work.
        let a = decide(&SelfCheckOutcome::Crashed);
        assert!(
            !a.disable_fork_server,
            "Crashed: keep the fork server up (server auto-flips its own applet-fork flag)",
        );
        let msg = a.klog_message.expect("Crashed: klog line present");
        // Exact line is load-bearing for ITEM-065 65.5 step (7).
        assert_eq!(
            msg,
            "forkd: startup self-check crashed; applet forking disabled for this process",
        );
    }

    #[test]
    fn error_outcome_disables_fork_server_and_logs_the_error_line_with_label() {
        let a = decide(&SelfCheckOutcome::Error("probe timed out".to_string()));
        assert!(
            a.disable_fork_server,
            "Error: fail safe by disabling the whole fork server for this process",
        );
        let msg = a.klog_message.expect("Error: klog line present");
        assert!(
            msg.contains("startup self-check error"),
            "Error klog names the self-check: {msg:?}",
        );
        assert!(
            msg.contains("probe timed out"),
            "Error klog carries the label: {msg:?}",
        );
        assert!(
            msg.contains("fork server disabled"),
            "Error klog names the effect: {msg:?}",
        );
    }

    #[test]
    fn error_variants_all_disable_the_fork_server() {
        for label in [
            "probe timed out",
            "spawn: ENOMEM",
            "wait: broken pipe",
            "stdin pipe: EMFILE",
            "stdout pipe: EMFILE",
            "sh_path has no parent",
            "probe exited 127",
            "probe signalled 11",
            "probe forked-sh crashed",
        ] {
            let a = decide(&SelfCheckOutcome::Error(label.to_string()));
            assert!(
                a.disable_fork_server,
                "Error({label}): fail-safe disable required",
            );
            let msg = a.klog_message.expect("Error: klog line");
            assert!(
                msg.contains(label),
                "Error klog preserves the label {label:?}: {msg:?}",
            );
        }
    }

    // classify: the status -> outcome edge of the probe (the server
    // response shapes it must distinguish).

    #[test]
    fn classify_exited_zero_is_clean() {
        assert_eq!(classify(ExitStatus::Exited(0)), SelfCheckOutcome::Clean);
    }

    #[test]
    fn classify_exited_139_is_crashed() {
        // brush/launcher::shell_status(Crashed) = 128 + SIGSEGV = 139;
        // the forked applet's raw=0/no-byte reaches the self-check
        // through the sh wrapper as Exited(139).
        assert_eq!(
            classify(ExitStatus::Exited(139)),
            SelfCheckOutcome::Crashed,
        );
    }

    #[test]
    fn classify_other_exit_codes_are_errors() {
        for c in [1u8, 2, 127, 138, 140, 255] {
            match classify(ExitStatus::Exited(c)) {
                SelfCheckOutcome::Error(s) => {
                    assert!(s.contains(&c.to_string()), "label carries code: {s}");
                }
                other => panic!("Exited({c}) should be Error, got {other:?}"),
            }
        }
    }

    #[test]
    fn classify_signaled_is_an_error() {
        match classify(ExitStatus::Signaled(11)) {
            SelfCheckOutcome::Error(s) => assert!(s.contains("signalled")),
            other => panic!("Signaled should be Error, got {other:?}"),
        }
    }

    #[test]
    fn classify_sh_fork_crashed_is_an_error_not_a_crash() {
        // The sh fork crashing is NOT the applet-crash shape (which
        // comes back as Exited(139) through brush). Fail safe to
        // Error, not to Crashed, so the diagnostic is distinct.
        match classify(ExitStatus::Crashed) {
            SelfCheckOutcome::Error(s) => assert!(s.contains("forked-sh")),
            other => panic!("Crashed should be Error, got {other:?}"),
        }
    }

    // Round-trip: outcome -> decide -> action is consistent with the
    // module's documented mapping.
    #[test]
    fn mapping_round_trip_is_consistent() {
        let cases = [
            // (outcome, disable_fork_server, has_klog)
            (SelfCheckOutcome::Clean, false, false),
            (SelfCheckOutcome::Crashed, false, true),
            (SelfCheckOutcome::Error("x".into()), true, true),
        ];
        for (outcome, should_disable, has_klog) in cases {
            let a = decide(&outcome);
            assert_eq!(
                a.disable_fork_server, should_disable,
                "disable_fork_server for {outcome:?} should be {should_disable}",
            );
            assert_eq!(
                a.klog_message.is_some(),
                has_klog,
                "klog presence for {outcome:?} should be {has_klog}",
            );
        }
    }
}
