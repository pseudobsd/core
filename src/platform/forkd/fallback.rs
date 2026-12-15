// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Safety net for the known forked-applet crash shape (ITEM-065 #65.16,
//! "Production shape" section 2026-11-22). A clap-parsing applet forked
//! in-process by the server crashes `raw=0, no status byte -> proto
//! Crashed` when a SECOND clap-forking payload process has already run on
//! the same boot (65.15 Run 2). Production psshd is one long-lived server
//! per boot and the 280/280 production-shape pass showed the primary path
//! is on the safe side of the limit, but a safety net still buys us one
//! graceful fallback per server.
//!
//! What this module provides is the pure decision logic plus a
//! process-wide sticky flag, both host-testable:
//!
//! - `decide_after_applet_exit` takes the route the server picked, the
//!   applet's exit shape, whether any output has already reached the
//!   client, and whether the spawn library has already retried once;
//!   returns a `FallbackDecision`.
//! - `applet_fork_disabled`/`mark_applet_fork_disabled` expose the
//!   process-wide sticky flag that `plan::external_route_with_fallback`
//!   consults to route widened applets to `Loader` once the server has
//!   seen one crash.
//!
//! The server (contrib/sh/src/forkd.rs) flips the flag in
//! `reap_and_report` on the FIRST `Crashed` from a `ForkApplet` route and
//! klogs once ("forkd: applet fork crashed; falling back to loader for
//! this process"). Future external requests that would have picked
//! `ForkApplet` land on `Loader` instead. `ForkSh` and the always-safe
//! applets (`echo`/`false`/`true` -- the set the production-shape run
//! never crashed) stay forked even with the flag set.
//!
//! The `retry_via_loader` bit of the decision is specified here and
//! covered by host tests; the production retry is a forward-looking
//! integration -- the current wiring only flips the flag and logs, so a
//! single command can still crash. Follow-up work tracked in ITEM-065
//! (65.16 "Fallback integration" row, when filed).

use std::sync::atomic::{AtomicBool, Ordering};

use crate::platform::process::ExitStatus;

/// Process-wide "applet fork is broken on this boot" switch. Sticky once
/// set. Separate from `forkd::DISABLED`, which turns the WHOLE fork
/// server off (forked `sh` goes to the loader too); this one keeps
/// `ForkSh` and the always-safe applets forked and only routes widened
/// applets to the loader.
static APPLET_FORK_DISABLED: AtomicBool = AtomicBool::new(false);

/// Whether this process has observed a forked-applet crash and should
/// route widened applets to the loader from now on.
pub fn applet_fork_disabled() -> bool {
    APPLET_FORK_DISABLED.load(Ordering::SeqCst)
}

/// Flip the flag to "disabled". Returns `true` when this call was the one
/// that flipped it (so the caller can klog exactly once on first flip);
/// `false` when some earlier call already flipped it.
pub fn mark_applet_fork_disabled() -> bool {
    // swap returns the PREVIOUS value, so `!prev` means "we were the one
    // that flipped it".
    !APPLET_FORK_DISABLED.swap(true, Ordering::SeqCst)
}

/// For host tests only: reset the flag between cases. NOT called in
/// production (the flag is sticky by design).
#[cfg(test)]
fn reset_applet_fork_disabled_for_test() {
    APPLET_FORK_DISABLED.store(false, Ordering::SeqCst);
}

/// Which route the server actually picked for a request. Needed by the
/// decision because only `ForkApplet` crashes trigger the fallback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteTaken {
    /// Forked a fresh `sh` child (argv0 named `sh`).
    ForkSh,
    /// Forked an applet (`FORK_SAFE_APPLETS`, path in the server's bin
    /// dir). The one shape the safety net targets.
    ForkApplet,
    /// Loader-spawn (every other path).
    Loader,
}

/// The applet's exit shape as the server saw it after `waitpid`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitShape {
    /// `raw=0, no status byte`, or any other shape that
    /// `proto::decode_status` turns into `ExitStatus::Crashed`. The only
    /// shape that triggers the fallback.
    Crashed,
    /// Any non-crash exit: `Exited(c)` or a signal-exit with a status
    /// byte present. No fallback.
    Normal,
}

/// What the spawn library should do after an applet exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackDecision {
    /// Re-run this same command once through the loader path. Only true
    /// on the first crash of a `ForkApplet` route and only when no
    /// output has reached the client yet (later output would be
    /// out-of-order after a retry).
    pub retry_via_loader: bool,
    /// Flip the process-wide `APPLET_FORK_DISABLED` so future widened-
    /// applet requests go straight to the loader. True on any
    /// `ForkApplet` crash, regardless of whether we retry.
    pub disable_future_applet_forks: bool,
}

impl FallbackDecision {
    /// The "no action" decision. Used for every normal exit and every
    /// non-applet route.
    const NONE: FallbackDecision = FallbackDecision {
        retry_via_loader: false,
        disable_future_applet_forks: false,
    };
}

/// Decide what to do when a forked applet exits.
///
/// - `ForkSh` or `Loader` routes: never trigger the fallback (the
///   crash isn't the applet-fork failure mode).
/// - `Normal` exit on any route: no action.
/// - `Crashed` on a `ForkApplet` route: ALWAYS flip the process-wide
///   flag; retry via the loader if no output has reached the client
///   yet AND the spawn library has not already retried once (every
///   command gets at most one retry).
pub fn decide_after_applet_exit(
    route: RouteTaken,
    exit: ExitShape,
    output_already_sent: bool,
    already_retried: bool,
) -> FallbackDecision {
    if route != RouteTaken::ForkApplet {
        return FallbackDecision::NONE;
    }
    if exit != ExitShape::Crashed {
        return FallbackDecision::NONE;
    }
    FallbackDecision {
        retry_via_loader: !output_already_sent && !already_retried,
        disable_future_applet_forks: true,
    }
}

/// What forkd's `reap_externals` (`contrib/sh/src/forkd.rs`) does with one external after a poll (#224).
#[derive(Debug, PartialEq)]
pub enum ExternalStep {
    /// Still running, or a stop already reported: keep it.
    Running,
    /// First stop report: send it, close the socket, keep the pid.
    ReportStop(ExitStatus),
    /// A death (or ECHILD) with the client still waiting: send, drop.
    Report(ExitStatus),
    /// A death after the stop was reported: nobody waits, drop.
    DropReported(ExitStatus),
    /// A reap error: report `Crashed` if the client still waits, drop.
    ReportError(String),
}

/// Pure decision for `reap_externals`. `client_waits` is false once the
/// external's stop was reported (its socket is closed).
pub fn external_step(
    client_waits: bool,
    polled: std::io::Result<Option<ExitStatus>>,
) -> ExternalStep {
    match polled {
        Ok(None) => ExternalStep::Running,
        Ok(Some(st @ ExitStatus::Stopped(_))) => {
            if client_waits {
                ExternalStep::ReportStop(st)
            } else {
                ExternalStep::Running
            }
        }
        Ok(Some(st)) => {
            if client_waits {
                ExternalStep::Report(st)
            } else {
                ExternalStep::DropReported(st)
            }
        }
        Err(e) => ExternalStep::ReportError(e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ----- decide_after_applet_exit -----

    #[test]
    fn crash_on_applet_route_with_no_output_retries_and_flips_flag() {
        let d = decide_after_applet_exit(
            RouteTaken::ForkApplet,
            ExitShape::Crashed,
            false, // no output sent
            false, // not yet retried
        );
        assert!(d.retry_via_loader, "first crash with no output: retry via loader");
        assert!(d.disable_future_applet_forks, "flip the flag on any applet crash");
    }

    #[test]
    fn crash_on_applet_route_after_output_streamed_skips_retry_but_still_flips_flag() {
        let d = decide_after_applet_exit(
            RouteTaken::ForkApplet,
            ExitShape::Crashed,
            true, // output already streamed to the client
            false,
        );
        assert!(
            !d.retry_via_loader,
            "output already sent: do NOT retry (would be out-of-order)"
        );
        assert!(
            d.disable_future_applet_forks,
            "still flip the flag so the next command goes straight to the loader",
        );
    }

    #[test]
    fn crash_on_applet_route_already_retried_skips_retry_but_still_flips_flag() {
        let d = decide_after_applet_exit(
            RouteTaken::ForkApplet,
            ExitShape::Crashed,
            false,
            true, // already retried once
        );
        assert!(!d.retry_via_loader, "at most one retry per command");
        assert!(d.disable_future_applet_forks);
    }

    #[test]
    fn normal_exit_on_applet_route_does_nothing() {
        let d = decide_after_applet_exit(
            RouteTaken::ForkApplet,
            ExitShape::Normal,
            false,
            false,
        );
        assert_eq!(d, FallbackDecision::NONE);
    }

    #[test]
    fn crash_on_forksh_route_does_not_trigger_fallback() {
        // The safety net targets forked applets; a forked `sh` crash is
        // a different failure (kept visible to the client).
        let d = decide_after_applet_exit(
            RouteTaken::ForkSh,
            ExitShape::Crashed,
            false,
            false,
        );
        assert_eq!(d, FallbackDecision::NONE);
    }

    #[test]
    fn crash_on_loader_route_does_not_trigger_fallback() {
        // A loader-spawn child that crashed is NOT the applet-fork
        // failure mode; falling back from loader to loader makes no
        // sense.
        let d = decide_after_applet_exit(
            RouteTaken::Loader,
            ExitShape::Crashed,
            false,
            false,
        );
        assert_eq!(d, FallbackDecision::NONE);
    }

    // ----- APPLET_FORK_DISABLED flag -----

    // These flag tests share one static, so they run serially under one
    // function with explicit reset between cases -- host-tests run with
    // `--test-threads=1` is not guaranteed.
    #[test]
    fn flag_first_flip_returns_true_and_second_returns_false() {
        reset_applet_fork_disabled_for_test();
        assert!(!applet_fork_disabled(), "starts clear");

        assert!(
            mark_applet_fork_disabled(),
            "first flip returns true (we were the one that did it)",
        );
        assert!(applet_fork_disabled(), "flag is set after the first flip");

        assert!(
            !mark_applet_fork_disabled(),
            "second flip returns false (someone else, or we, already did it)",
        );
        assert!(applet_fork_disabled(), "flag stays set");

        // Second command behavior: a caller that checks the flag before
        // routing sees `true` and routes the applet to the loader instead
        // of re-forking.
        assert!(
            applet_fork_disabled(),
            "the next request sees the flag set (goes straight to the loader)",
        );

        reset_applet_fork_disabled_for_test();
    }

    /// #224: a stopped external is reported once and kept; its later death
    /// is dropped without a second report; a plain death is reported.
    #[test]
    fn external_step_keeps_a_stopped_external_224() {
        use ExitStatus as St;
        assert_eq!(external_step(true, Ok(None)), ExternalStep::Running);
        assert_eq!(external_step(true, Ok(Some(St::Stopped(17)))), ExternalStep::ReportStop(St::Stopped(17)));
        // A re-reported stop after the report: kept, nothing sent.
        assert_eq!(external_step(false, Ok(Some(St::Stopped(17)))), ExternalStep::Running);
        assert_eq!(external_step(false, Ok(None)), ExternalStep::Running);
        assert_eq!(external_step(false, Ok(Some(St::Signaled(9)))), ExternalStep::DropReported(St::Signaled(9)));
        assert_eq!(external_step(true, Ok(Some(St::Exited(0)))), ExternalStep::Report(St::Exited(0)));
        assert!(matches!(
            external_step(true, Err(std::io::Error::from_raw_os_error(libc::EINVAL))),
            ExternalStep::ReportError(_)
        ));
    }
}
