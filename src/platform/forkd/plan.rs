// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The pure half of the fork server: request validation, the child's fd
//! plan and the external-request routing rule. Nothing here forks, touches
//! a descriptor or reads the clock, so host-tests exercise it directly
//! (see the tests at the bottom).
//!
//! - `validate_request` turns a `proto::Run` (raw bytes) into a
//!   `ValidatedRequest` of NUL-terminated strings, rejecting an empty
//!   argv, any NUL byte, an oversize env, and a malformed extra-fd list
//!   (see `validate_extra_child_fds`, ITEM-105 #105.2).
//! - `validate_extra_child_fds` checks a `Run`'s extra child fd numbers:
//!   each >= 3, each < `MAX_FD`, none duplicated, at most
//!   `proto::MAX_EXTRA_FDS` of them.
//! - `child_stdio` maps the received fds onto the child's 0/1/2 plus the
//!   received extras, and rejects a request whose fd count is not
//!   exactly `proto::RUN_FD_COUNT + extra_fds.len()`.
//! - `extra_dup2_plan` turns the received extra fds and their child
//!   targets into an ordered, allocation-free list of `dup2` steps,
//!   relocating a received fd to a scratch fd above `MAX_FD` first when
//!   its number collides with another step's target (ITEM-105 #105.2).
//! - `child_should_close` is the child's post-dup2 close sweep: every slot
//!   from 3 to `MAX_FD` except the status-pipe write end and the extra
//!   fds the request asked to keep.
//! - `external_route` / `external_route_with_fallback` (ITEM-065 #65.3,
//!   D2(a) + D7; #65.16 fallback) decides whether an external request
//!   from a forked `sh` child becomes a forked `sh` (its argv0 names
//!   `sh`), a forked applet (path basename is in `FORK_SAFE_APPLETS_ALWAYS`
//!   or `FORK_SAFE_APPLETS_WIDE` -- the latter only when the process-wide
//!   applet-fork-fallback flag is clear -- AND the path's parent is the
//!   server's bin dir) or a loader spawn (everything else: `sort`,
//!   `env`, `tail`, any other applet, any third-party path, no bin dir
//!   known).

use std::ffi::{c_int, CString, OsString};
use std::fmt;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use crate::platform::forkd::proto;

/// Applets the server leaves in the fork set even once the process-wide
/// fallback flag (`forkd::fallback::APPLET_FORK_DISABLED`) is set. These
/// never touched the clap/uucore parse path that the 65.15 Run 2 on-same-
/// boot crash is specific to, so the "second clap-forking payload" limit
/// doesn't apply to them.
///
/// `pipecount` (the D4 ratchet instrument) and `fdwrite` (the ITEM-105
/// #105.7 extra-fd evidence instrument) are here only under the
/// `forkd-test` feature: they only exist in `sh.elf` when that feature
/// is on, so they must never route into a fork in a default build.
pub const FORK_SAFE_APPLETS_ALWAYS: &[&str] = &[
    "echo",
    "false",
    "true",
    #[cfg(feature = "forkd-test")]
    "pipecount",
    #[cfg(feature = "forkd-test")]
    "fdwrite",
];

/// The widened fork set (ITEM-065 "production shape" 2026-11-22, promoted
/// to default 2026-11-22 in #65.16): the clap applets (11 then, 10 since
/// #165.8 took `cp` out) whose fresh-
/// boot N=10 was 0/10 and whose single-psshd ssh batch run passed
/// 280/280 with zero crashes and a 3-pipe ratchet delta. `sort` and
/// `env` are NOT here (D7: sort's rayon pool fails 8/10 in a fork
/// child; env's exec of a payload ELF returns ENOEXEC and does not
/// benefit from the fork path).
///
/// A later clap-forking payload on the SAME boot still crashes these in
/// a fork child (65.15 Run 2); the safety net in
/// `src/platform/forkd/fallback.rs` flips a process-wide flag on the
/// first such crash, and `external_route_with_fallback` then routes
/// every name in this list to `Loader` for the rest of that server's
/// lifetime. Names in `FORK_SAFE_APPLETS_ALWAYS` stay forked.
///
/// `cp` left this list in #165.8 (2026-12-08): on uutils 0.13.0 a forked
/// `cp --version` printed its version, then died in a double panic
/// (rc=139, crash dump) on a clean-baseline boot; it is loader-spawned
/// until a clean-baseline N=10 on the current uutils re-qualifies it
/// (`docs/records/pseudobsd-applets-165.md` "165.8").
pub const FORK_SAFE_APPLETS_WIDE: &[&str] = &[
    "ls", "wc", "cat", "pwd", "head", "uniq", "mkdir", "rmdir", "rm", "mv",
];

/// Whether `name` would route to `ForkApplet` on a fresh server (ALWAYS
/// list or WIDE list). The actual routing honors the fallback flag via
/// `external_route_with_fallback`; this helper is for callers that only
/// need "is it in SOMETHING fork-safe" without a path/bin_dir.
///
/// Applets with a thread-pool or runtime-with-workers init (`sort` via
/// rayon, `tail -f`'s notify watcher) stay loader-spawned; see CLAUDE.md
/// "Child-process scheme" and ITEM-065 D7.
pub fn is_fork_safe_applet_name(name: &str) -> bool {
    FORK_SAFE_APPLETS_ALWAYS.contains(&name) || FORK_SAFE_APPLETS_WIDE.contains(&name)
}

/// Where an external request from a forked `sh` child is routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalRoute {
    /// Fork a fresh `sh` in-process (argv0 basename names `sh`).
    ForkSh,
    /// Fork the applet in-process (basename in
    /// `FORK_SAFE_APPLETS_ALWAYS` or `FORK_SAFE_APPLETS_WIDE`, or
    /// literally `coreutils`, AND the path's parent is the server's
    /// bin dir).
    ForkApplet,
    /// Loader-spawn through the server (ITEM-064 64.15): everything else.
    Loader,
}

/// Routing rule (ITEM-065 #65.3, Decisions D2(a) + D7). Pure: path/argv0
/// are inspected as strings; nothing is forked or spawned here.
///
/// Equivalent to `external_route_with_fallback(path, argv0, bin_dir,
/// false)`: the fallback flag is clear. Callers that honor the
/// process-wide fallback (`forkd::fallback::applet_fork_disabled()`)
/// should call `external_route_with_fallback` directly and pass that
/// value; host tests use this plain form with no fallback to exercise
/// the base rule.
pub fn external_route(path: &Path, argv0: &str, bin_dir: Option<&Path>) -> ExternalRoute {
    external_route_with_fallback(path, argv0, bin_dir, false)
}

/// Routing rule with the process-wide applet-fork fallback honored.
///
/// - `argv0` basename names `sh` -> `ForkSh` (the pre-65.4 fast path,
///   unaffected by the fallback -- a forked `sh` is a different
///   failure mode).
/// - Else `bin_dir` is Some AND `path`'s parent equals `bin_dir` AND
///   the path's basename is in a fork-safe list (or is literally
///   `coreutils`) -> `ForkApplet`, subject to the fallback:
///     - `FORK_SAFE_APPLETS_ALWAYS` (echo/false/true, plus pipecount and
///       fdwrite under `forkd-test`) stays `ForkApplet` even when
///       `applet_fork_fallback` is true -- these never touched the
///       clap/uucore parse path that the second-payload crash is
///       specific to.
///     - `FORK_SAFE_APPLETS_WIDE` (ls, wc, ..., mv) is `ForkApplet`
///       only when `applet_fork_fallback` is false; once the flag is
///       set, every name in that list routes to `Loader` for the
///       rest of that server's life.
///     - `coreutils` (the multicall binary) stays `ForkApplet` even
///       under fallback: in production, applets are installed as
///       per-name copies (`ls`, `wc`, ...) that the always/wide
///       routing covers, so a literal `coreutils` basename is only
///       reached by a direct `coreutils <applet> ...` invocation --
///       the multicall itself is small and the always-safe applets
///       the server still forks go through `coreutils::dispatch` in
///       the child. A direct `coreutils ls ...` under fallback does
///       NOT fall back by name (it crashes once and flips the flag
///       as `coreutils`, which the next request then does not
///       re-match); not a scenario production hits, kept visible so
///       the fallback flag still wins on the NEXT external.
/// - Else `Loader`. In particular: an applet elsewhere on PATH is
///   `Loader` (a third-party `ls` must not silently become uutils); an
///   applet not in any allowlist (`sort`, `env`, `tail`, ...) is
///   `Loader`; an unknown name is `Loader`; `bin_dir` absent is
///   `Loader`.
pub fn external_route_with_fallback(
    path: &Path,
    argv0: &str,
    bin_dir: Option<&Path>,
    applet_fork_fallback: bool,
) -> ExternalRoute {
    if basename_str(argv0) == "sh" {
        return ExternalRoute::ForkSh;
    }
    let Some(bin_dir) = bin_dir else {
        return ExternalRoute::Loader;
    };
    let Some(parent) = path.parent() else {
        return ExternalRoute::Loader;
    };
    if parent != bin_dir {
        return ExternalRoute::Loader;
    }
    let Some(file) = path.file_name().and_then(|s| s.to_str()) else {
        return ExternalRoute::Loader;
    };
    if file == "coreutils" || FORK_SAFE_APPLETS_ALWAYS.contains(&file) {
        return ExternalRoute::ForkApplet;
    }
    if FORK_SAFE_APPLETS_WIDE.contains(&file) {
        return if applet_fork_fallback {
            ExternalRoute::Loader
        } else {
            ExternalRoute::ForkApplet
        };
    }
    ExternalRoute::Loader
}

/// Basename of a `/`-separated path given as a `&str` (argv[0] shape).
fn basename_str(s: &str) -> &str {
    match s.rfind('/') {
        Some(i) => &s[i + 1..],
        None => s,
    }
}

/// The highest fd the child's close sweep visits. The server holds only a
/// handful (control, the received stdio fds, the per-command socket and
/// the status pipe), so this is generous.
pub const MAX_FD: c_int = 1024;

/// The largest total env size (sum of entry byte lengths) a request may
/// carry. Beyond this the request is rejected as oversize rather than
/// handed to the child.
pub const MAX_ENV_BYTES: usize = 16 * 1024;

/// A validated request: `path` (the ELF to run) plus `argv`/`env`/`cwd`
/// as NUL-terminated strings with the invariants checked. Ready for the
/// child to run or the server to loader-spawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedRequest {
    pub path: PathBuf,
    pub argv: Vec<CString>,
    pub env: Vec<CString>,
    pub cwd: Option<CString>,
    /// Child fd numbers for the extra fds the request carried (ITEM-105
    /// #105.2), validated by `validate_extra_child_fds`: each >= 3,
    /// each < `MAX_FD`, none duplicated, at most `proto::MAX_EXTRA_FDS`
    /// of them, in the same order the request named them.
    pub extra_child_fds: Vec<c_int>,
}

/// Why a request was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanError {
    /// `argv` is empty (nothing to run).
    EmptyArgv,
    /// An argv entry holds a NUL byte.
    NulInArgv,
    /// An env entry holds a NUL byte.
    NulInEnv,
    /// The cwd holds a NUL byte.
    NulInCwd,
    /// The env's total size exceeds `MAX_ENV_BYTES`.
    EnvOversize,
    /// The control channel delivered a fd count other than
    /// `proto::RUN_FD_COUNT + extra_fds.len()` (too few -- a truncated
    /// SCM_RIGHTS -- or too many -- a client/server build mismatch).
    FdCountMismatch,
    /// An extra child fd number is below 3 (would shadow the dup2'd
    /// stdio triple).
    ExtraFdTooSmall,
    /// An extra child fd number is at or above `MAX_FD` (the close-sweep
    /// ceiling, also `extra_dup2_plan`'s scratch-fd range).
    ExtraFdTooLarge,
    /// Two extra child fd numbers in the same request are the same.
    ExtraFdDuplicated,
    /// The request named more extra fds than `proto::MAX_EXTRA_FDS`.
    TooManyExtraFds,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::EmptyArgv => write!(f, "empty argv"),
            PlanError::NulInArgv => write!(f, "NUL byte in argv"),
            PlanError::NulInEnv => write!(f, "NUL byte in env"),
            PlanError::NulInCwd => write!(f, "NUL byte in cwd"),
            PlanError::EnvOversize => write!(f, "env exceeds the size cap"),
            PlanError::FdCountMismatch => {
                write!(f, "wrong fd count in the request")
            }
            PlanError::ExtraFdTooSmall => write!(f, "extra_fd child_fd must be >= 3"),
            PlanError::ExtraFdTooLarge => write!(f, "extra_fd child_fd must be < MAX_FD"),
            PlanError::ExtraFdDuplicated => write!(f, "extra_fd child_fd duplicated"),
            PlanError::TooManyExtraFds => write!(f, "too many extra fds in the request"),
        }
    }
}

impl std::error::Error for PlanError {}

impl PlanError {
    /// The errno to report to the client for this rejection (`E2BIG` for
    /// an oversize env, `EINVAL` for the rest).
    pub fn errno(self) -> c_int {
        match self {
            PlanError::EnvOversize => libc::E2BIG,
            _ => libc::EINVAL,
        }
    }
}

/// Validate a `Run` and convert its raw bytes into CStrings. Rejects an
/// empty argv, any NUL byte, an env whose total size exceeds
/// `MAX_ENV_BYTES`, and a malformed extra-fd list (see
/// `validate_extra_child_fds`).
pub fn validate_request(run: &proto::Run) -> Result<ValidatedRequest, PlanError> {
    if run.argv.is_empty() {
        return Err(PlanError::EmptyArgv);
    }
    let (extra_fixed, extra_count) = validate_extra_child_fds(&run.extra_fds)?;
    let extra_child_fds = extra_fixed[..extra_count].to_vec();
    let path = PathBuf::from(OsString::from_vec(run.path.clone()));
    let argv = run
        .argv
        .iter()
        .map(|a| CString::new(a.clone()).map_err(|_| PlanError::NulInArgv))
        .collect::<Result<Vec<_>, _>>()?;

    let mut env_bytes = 0usize;
    let mut env = Vec::with_capacity(run.env.len());
    for e in &run.env {
        env_bytes += e.len();
        if env_bytes > MAX_ENV_BYTES {
            return Err(PlanError::EnvOversize);
        }
        env.push(CString::new(e.clone()).map_err(|_| PlanError::NulInEnv)?);
    }

    let cwd = match &run.cwd {
        Some(c) => Some(CString::new(c.clone()).map_err(|_| PlanError::NulInCwd)?),
        None => None,
    };

    Ok(ValidatedRequest { path, argv, env, cwd, extra_child_fds })
}

/// Validate the extra child fd numbers a `Run` carries (ITEM-105
/// #105.2): same shape as `process::validate_extra_fds`'s rules on
/// `child_fd` (each >= 3, none duplicated), plus each < `MAX_FD` (the
/// close-sweep ceiling, also `extra_dup2_plan`'s scratch-fd range) and
/// no more than `proto::MAX_EXTRA_FDS` of them. Works on child fd
/// numbers only -- unlike `process::validate_extra_fds`, there is no
/// parent fd here: the server already has the parent-side fds by
/// SCM_RIGHTS, in the same order `fds` names their child numbers.
///
/// Returns the validated fds in a fixed-size array plus how many of its
/// slots are populated, so this stays callable with no allocation.
pub fn validate_extra_child_fds(
    fds: &[c_int],
) -> Result<([c_int; proto::MAX_EXTRA_FDS], usize), PlanError> {
    if fds.len() > proto::MAX_EXTRA_FDS {
        return Err(PlanError::TooManyExtraFds);
    }
    let mut out = [0 as c_int; proto::MAX_EXTRA_FDS];
    let mut count = 0usize;
    for &fd in fds {
        if fd < 3 {
            return Err(PlanError::ExtraFdTooSmall);
        }
        if fd >= MAX_FD {
            return Err(PlanError::ExtraFdTooLarge);
        }
        let mut i = 0usize;
        while i < count {
            if out[i] == fd {
                return Err(PlanError::ExtraFdDuplicated);
            }
            i += 1;
        }
        out[count] = fd;
        count += 1;
    }
    Ok((out, count))
}

/// The child's stdio triple plus the received extras, from the request's
/// fds: slot 0 is stdin, 1 is stdout, 2 is stderr (see `proto::FD_*`),
/// and the fds from `proto::RUN_FD_COUNT` onward are the extras, in the
/// order `extra_fds` named their child numbers (ITEM-105 #105.2).
/// Rejects a request whose fd count is anything other than
/// `proto::RUN_FD_COUNT + extra_fds.len()` -- too few (a truncated
/// SCM_RIGHTS) or too many (a client/server build mismatch) are both a
/// `FdCountMismatch`, never a misread frame.
///
/// `extra_fds` is only consulted for its length here (the expected extra
/// count); the actual extra fd numbers returned are read from `fds`.
pub fn child_stdio(
    fds: &[c_int],
    extra_fds: &[c_int],
) -> Result<([c_int; 3], [c_int; proto::MAX_EXTRA_FDS], usize), PlanError> {
    let extra_len = extra_fds.len();
    let expected = proto::RUN_FD_COUNT + extra_len;
    if fds.len() != expected {
        return Err(PlanError::FdCountMismatch);
    }
    let stdio = [
        fds[proto::FD_STDIN],
        fds[proto::FD_STDOUT],
        fds[proto::FD_STDERR],
    ];
    let mut extras = [0 as c_int; proto::MAX_EXTRA_FDS];
    let mut i = 0usize;
    while i < extra_len {
        extras[i] = fds[proto::RUN_FD_COUNT + i];
        i += 1;
    }
    Ok((stdio, extras, extra_len))
}

/// Whether every received extra fd (the server's own SCM_RIGHTS copy,
/// read back from `child_stdio`) is safe to hand to `extra_dup2_plan`:
/// none of them is at or above `MAX_FD`, the floor `extra_dup2_plan`
/// uses for its own scratch relocation fds (ITEM-105 #105.5, gap 2
/// flagged by 105.2's review). A received value this high would alias a
/// scratch fd `extra_dup2_plan` might allocate for this very request,
/// corrupting whichever of the two is written there last.
///
/// Call this in the parent, right after `child_stdio` and before
/// `extra_dup2_plan`, on the received extras slice (`child_stdio`'s
/// second return value, truncated to its count); refuse the request
/// (do not fork) when it returns `false`.
///
/// This function does NOT also check a received extra against the
/// stdio triple or the status-pipe write end: both are structurally
/// impossible rather than merely unlikely, so checking them here would
/// be dead code (see `extra_dup2_plan`'s doc comment and the commit
/// that added this function for the kernel-fd-allocation argument).
/// Pure and allocation-free, so host-testable.
pub fn extra_received_fds_valid(received: &[c_int]) -> bool {
    let mut i = 0usize;
    while i < received.len() {
        if received[i] >= MAX_FD {
            return false;
        }
        i += 1;
    }
    true
}

/// True when any of `child_fds` (a request's `extra_child_fds` targets)
/// equals one of `reserved` -- the caller's own pipe/socket fds that the
/// child inherits across `fork` and still needs after the extras' `dup2`
/// steps run (the status pipe write end, the external-channel fd, and for
/// `fork_applet`, the rlimit/fmem pipe write ends). ITEM-105 #105.5
/// review (ask-claude.sh --diff): `validate_extra_child_fds` only checks
/// a target against the other targets and against `3 <= fd < MAX_FD`; it
/// cannot know these caller-allocated numbers, which are picked by the
/// kernel's lowest-free-slot rule at `pipe()`/`socketpair()` time and are
/// not excluded from the same `3..MAX_FD` range `extra_child_fds` draws
/// from. A collision would `dup2` an extra onto e.g. the status pipe,
/// silently rerouting the child's crash/success status byte into the
/// caller's own fd instead of back to the parent.
pub fn extra_child_fds_collide_with(child_fds: &[c_int], reserved: &[c_int]) -> bool {
    let mut i = 0usize;
    while i < child_fds.len() {
        let mut j = 0usize;
        while j < reserved.len() {
            if child_fds[i] == reserved[j] {
                return true;
            }
            j += 1;
        }
        i += 1;
    }
    false
}

/// The largest number of `dup2` steps `extra_dup2_plan` may return: the
/// `proto::MAX_EXTRA_FDS` real placements, plus up to one scratch-fd
/// relocation per collision cycle. A cycle (a received fd whose number
/// equals another step's target, chained end-to-end) always resolves
/// with exactly one relocation regardless of its length, so the worst
/// case is the largest possible number of *disjoint* cycles among
/// `proto::MAX_EXTRA_FDS` items -- maximized when every cycle has length
/// 2 (a plain swap), giving `proto::MAX_EXTRA_FDS / 2` relocations.
pub const MAX_DUP2_STEPS: usize = proto::MAX_EXTRA_FDS + proto::MAX_EXTRA_FDS / 2;

/// Turn the received extra fds (`received[i]`, the server's current fd
/// number for the i-th extra) and their child targets (`child_fds[i]`,
/// already validated by `validate_extra_child_fds`) into an ordered list
/// of `dup2(from, to)` steps a forked child can run so that, after every
/// step, `child_fds[i]` holds what `received[i]` held (ITEM-105 #105.2).
///
/// Pure and allocation-free (fixed-size arrays only, no panics on any
/// input shape), so it is callable from the async-signal-safe child body
/// a later row (#105.5) writes after `libc::fork` -- see CLAUDE.md
/// "Child-process scheme": a forked child allocates nothing and calls
/// only async-signal-safe libc.
///
/// A step that just runs `dup2(received[i], child_fds[i])` in request
/// order can destroy a value a later step still needs: if `received[i]`
/// (the fd number, not its content) equals `child_fds[j]` for some other
/// pending step `j`, running step `j` first would close/overwrite the
/// descriptor `received[i]` names before step `i` reads it. This
/// function orders steps so that never happens, breaking any such cycle
/// by relocating the blocked value to a scratch fd above `MAX_FD` first
/// (never a real fd number this request could ever target, since
/// `validate_extra_child_fds` caps every target below `MAX_FD`) and
/// reading from the scratch fd instead once the real one is needed.
///
/// Algorithm: repeatedly run any step whose target is not needed as a
/// source by another pending step (safe to run now, since nothing is
/// lost). When every remaining step is blocked this way -- a cycle --
/// pick any one of them, relocate the value currently at its target to a
/// fresh scratch fd, and repoint the (exactly one, since targets are
/// never duplicated) pending step that was reading from that fd number
/// at the scratch fd instead; that step's own target is now free, and
/// everything proceeds as before. Each cycle costs exactly one scratch
/// relocation regardless of its length, bounding the total step count by
/// [`MAX_DUP2_STEPS`] (proven in the `extra_dup2_plan_handles_four_
/// disjoint_swaps_within_the_step_budget` host test, which hits that
/// bound exactly with `proto::MAX_EXTRA_FDS` items as four disjoint
/// swaps).
///
/// `received` and `child_fds` must be the same length (at most
/// `proto::MAX_EXTRA_FDS`); a caller that validated both through
/// `child_stdio` and `validate_extra_child_fds` always gets that. A
/// mismatched length is handled defensively by using the shorter one,
/// never by panicking.
pub fn extra_dup2_plan(
    received: &[c_int],
    child_fds: &[c_int],
) -> ([(c_int, c_int); MAX_DUP2_STEPS], usize) {
    let n = received.len().min(child_fds.len()).min(proto::MAX_EXTRA_FDS);

    let mut from = [0 as c_int; proto::MAX_EXTRA_FDS];
    let mut to = [0 as c_int; proto::MAX_EXTRA_FDS];
    let mut done = [false; proto::MAX_EXTRA_FDS];
    {
        let mut i = 0usize;
        while i < n {
            from[i] = received[i];
            to[i] = child_fds[i];
            i += 1;
        }
    }

    let mut steps = [(0 as c_int, 0 as c_int); MAX_DUP2_STEPS];
    let mut len = 0usize;
    let mut next_temp: c_int = MAX_FD;
    let mut remaining = n;

    while remaining > 0 {
        // A pending step `i` is safe to run now iff no other pending
        // step `j` still needs to read from the descriptor `to[i]`
        // names (i.e. no `from[j] == to[i]`).
        let mut safe_i: Option<usize> = None;
        let mut i = 0usize;
        while i < n {
            if !done[i] {
                let mut safe = true;
                let mut j = 0usize;
                while j < n {
                    if j != i && !done[j] && from[j] == to[i] {
                        safe = false;
                        break;
                    }
                    j += 1;
                }
                if safe {
                    safe_i = Some(i);
                    break;
                }
            }
            i += 1;
        }

        match safe_i {
            Some(i) => {
                steps[len] = (from[i], to[i]);
                len += 1;
                done[i] = true;
                remaining -= 1;
            }
            None => {
                // Every pending step is part of a cycle. Break it:
                // relocate the value at some pending step's target to a
                // fresh scratch fd, then repoint whichever pending step
                // was reading from that fd number at the scratch fd.
                let mut k = 0usize;
                while done[k] {
                    k += 1;
                }
                let blocked_fd = to[k];
                steps[len] = (blocked_fd, next_temp);
                len += 1;
                let mut j = 0usize;
                while j < n {
                    if !done[j] && from[j] == blocked_fd {
                        from[j] = next_temp;
                    }
                    j += 1;
                }
                next_temp += 1;
            }
        }
    }

    (steps, len)
}

/// Whether the child should close `fd` in its post-dup2 sweep: everything
/// from 3 to `MAX_FD` except `keep` (the status-pipe write end) and any
/// fd in `extra_keep` (the extra child fds `extra_dup2_plan` just placed,
/// ITEM-105 #105.2). Slots 0/1/2 are the dup2'd stdio and stay open.
pub fn child_should_close(fd: c_int, keep: c_int, extra_keep: &[c_int]) -> bool {
    if !(3..MAX_FD).contains(&fd) || fd == keep {
        return false;
    }
    let mut i = 0usize;
    while i < extra_keep.len() {
        if extra_keep[i] == fd {
            return false;
        }
        i += 1;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(argv: &[&[u8]]) -> proto::Run {
        proto::Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: argv.iter().map(|a| a.to_vec()).collect(),
            env: vec![concat!("PATH=", crate::pseudobsd_prefix!(), "/bin").as_bytes().to_vec()],
            cwd: Some(concat!(crate::pseudobsd_prefix!(), "/home").as_bytes().to_vec()),
            extra_fds: Vec::new(),
        }
    }

    // ----- fd plan -----

    #[test]
    fn child_stdio_takes_012_and_no_extras() {
        let fds = [10, 11, 12, 13];
        let (stdio, extras, n) = child_stdio(&fds, &[]).unwrap();
        assert_eq!(stdio, [10, 11, 12]);
        assert_eq!(n, 0);
        let _ = extras;
    }

    #[test]
    fn child_stdio_takes_the_extras_in_order() {
        let fds = [10, 11, 12, 13, 20, 21, 22];
        // Only the length is consulted; the values stand in for whatever
        // child fd numbers the request validated.
        let extra_fds = [100, 101, 102];
        let (stdio, extras, n) = child_stdio(&fds, &extra_fds).unwrap();
        assert_eq!(stdio, [10, 11, 12]);
        assert_eq!(n, 3);
        assert_eq!(&extras[..n], &[20, 21, 22]);
    }

    #[test]
    fn child_stdio_rejects_wrong_fd_count() {
        // Too few for no extras.
        assert_eq!(child_stdio(&[10, 11, 12], &[]), Err(PlanError::FdCountMismatch));
        assert_eq!(child_stdio(&[], &[]), Err(PlanError::FdCountMismatch));
        // Too few for the declared extra count.
        assert_eq!(
            child_stdio(&[10, 11, 12, 13, 20], &[100, 101]),
            Err(PlanError::FdCountMismatch)
        );
        // Too many.
        assert_eq!(
            child_stdio(&[10, 11, 12, 13, 20, 21], &[100]),
            Err(PlanError::FdCountMismatch)
        );
    }

    #[test]
    fn child_should_close_keeps_stdio_and_status() {
        // 0/1/2 stay open (the dup2'd stdio).
        assert!(!child_should_close(0, 99, &[]));
        assert!(!child_should_close(1, 99, &[]));
        assert!(!child_should_close(2, 99, &[]));
        // The status-pipe write end stays open.
        assert!(!child_should_close(99, 99, &[]));
        // Everything else from 3..MAX_FD is closed.
        assert!(child_should_close(3, 99, &[]));
        assert!(child_should_close(42, 99, &[]));
        assert!(child_should_close(MAX_FD - 1, 99, &[]));
        // Above the sweep nothing is touched.
        assert!(!child_should_close(MAX_FD, 99, &[]));
        assert!(!child_should_close(-1, 99, &[]));
    }

    #[test]
    fn child_should_close_keeps_every_extra() {
        let extra = [10, 20, 30];
        for &fd in &extra {
            assert!(!child_should_close(fd, 99, &extra));
        }
        // Everything else in range is still closed.
        assert!(child_should_close(11, 99, &extra));
        assert!(child_should_close(3, 99, &extra));
        // The status-pipe write end stays open regardless of the extras.
        assert!(!child_should_close(99, 99, &extra));
    }

    // ----- extra child fd validation (ITEM-105 #105.2) -----

    #[test]
    fn validate_extra_child_fds_accepts_empty() {
        let (_out, n) = validate_extra_child_fds(&[]).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn validate_extra_child_fds_accepts_up_to_the_cap() {
        let fds: Vec<c_int> = (3..3 + proto::MAX_EXTRA_FDS as c_int).collect();
        let (out, n) = validate_extra_child_fds(&fds).unwrap();
        assert_eq!(n, proto::MAX_EXTRA_FDS);
        assert_eq!(&out[..n], fds.as_slice());
    }

    #[test]
    fn validate_extra_child_fds_rejects_too_many() {
        let fds: Vec<c_int> = (3..3 + proto::MAX_EXTRA_FDS as c_int + 1).collect();
        assert_eq!(
            validate_extra_child_fds(&fds),
            Err(PlanError::TooManyExtraFds)
        );
    }

    #[test]
    fn validate_extra_child_fds_rejects_below_three() {
        for bad in [c_int::MIN, -1, 0, 1, 2] {
            assert_eq!(
                validate_extra_child_fds(&[bad]),
                Err(PlanError::ExtraFdTooSmall)
            );
            // Below 3 is refused even mixed with an otherwise-valid fd.
            assert_eq!(
                validate_extra_child_fds(&[10, bad]),
                Err(PlanError::ExtraFdTooSmall)
            );
        }
    }

    #[test]
    fn validate_extra_child_fds_rejects_at_or_above_max_fd() {
        assert_eq!(
            validate_extra_child_fds(&[MAX_FD]),
            Err(PlanError::ExtraFdTooLarge)
        );
        assert_eq!(
            validate_extra_child_fds(&[MAX_FD + 1]),
            Err(PlanError::ExtraFdTooLarge)
        );
        assert!(validate_extra_child_fds(&[MAX_FD - 1]).is_ok());
    }

    #[test]
    fn validate_extra_child_fds_rejects_duplicates() {
        assert_eq!(
            validate_extra_child_fds(&[10, 11, 10]),
            Err(PlanError::ExtraFdDuplicated)
        );
    }

    // ----- extra_received_fds_valid (ITEM-105 #105.5) -----

    #[test]
    fn extra_received_fds_valid_accepts_empty() {
        assert!(extra_received_fds_valid(&[]));
    }

    #[test]
    fn extra_received_fds_valid_accepts_below_max_fd() {
        assert!(extra_received_fds_valid(&[3, 10, MAX_FD - 1]));
    }

    #[test]
    fn extra_received_fds_valid_rejects_at_or_above_max_fd() {
        assert!(!extra_received_fds_valid(&[MAX_FD]));
        assert!(!extra_received_fds_valid(&[MAX_FD + 1]));
        assert!(!extra_received_fds_valid(&[10, MAX_FD]));
    }

    // ----- extra_child_fds_collide_with (ITEM-105 #105.5 review) -----

    #[test]
    fn extra_child_fds_collide_with_no_overlap_is_false() {
        assert!(!extra_child_fds_collide_with(&[10, 20], &[6, 7, 8]));
        assert!(!extra_child_fds_collide_with(&[], &[6, 7, 8]));
        assert!(!extra_child_fds_collide_with(&[10, 20], &[]));
    }

    #[test]
    fn extra_child_fds_collide_with_detects_any_match() {
        assert!(extra_child_fds_collide_with(&[10], &[10]));
        assert!(extra_child_fds_collide_with(&[6, 7, 10], &[10]));
        assert!(extra_child_fds_collide_with(&[10], &[6, 7, 10, 8]));
    }

    // ----- extra_dup2_plan (ITEM-105 #105.2) -----

    /// A tiny simulated fd table: `content[fd]` is an opaque id standing
    /// in for "whatever is open at fd". Applying a plan's steps mutates
    /// it the way a real `dup2(from, to)` would (the `to` slot ends up
    /// holding whatever `from` held).
    fn apply_plan(table: &mut std::collections::HashMap<c_int, u32>, steps: &[(c_int, c_int)]) {
        for &(from, to) in steps {
            let v = *table
                .get(&from)
                .unwrap_or_else(|| panic!("dup2 from a closed/unknown fd {from}"));
            table.insert(to, v);
        }
    }

    #[test]
    fn extra_dup2_plan_handles_no_extras() {
        let (steps, len) = extra_dup2_plan(&[], &[]);
        assert_eq!(len, 0);
        let _ = steps;
    }

    #[test]
    fn extra_dup2_plan_simple_case_no_collision() {
        let received = [10, 11, 12];
        let child_fds = [20, 21, 22];
        let (steps, len) = extra_dup2_plan(&received, &child_fds);

        let mut table = std::collections::HashMap::new();
        table.insert(10, 1);
        table.insert(11, 2);
        table.insert(12, 3);
        apply_plan(&mut table, &steps[..len]);

        assert_eq!(table[&20], 1);
        assert_eq!(table[&21], 2);
        assert_eq!(table[&22], 3);
    }

    #[test]
    fn extra_dup2_plan_collision_received_equals_other_target() {
        // A 2-cycle: received[0] (currently at fd 5) must land at
        // target 7; received[1] (currently at fd 7) must land at
        // target 5. Running (5,7) before (7,5) is read would destroy
        // the source step 1 still needs, and vice versa -- the plan
        // must relocate one side through a scratch fd.
        let received = [5, 7];
        let child_fds = [7, 5];
        let (steps, len) = extra_dup2_plan(&received, &child_fds);
        assert!(len <= MAX_DUP2_STEPS);

        let mut table = std::collections::HashMap::new();
        table.insert(5, 0xA);
        table.insert(7, 0xB);
        apply_plan(&mut table, &steps[..len]);

        assert_eq!(table[&7], 0xA, "target 7 should hold received[0]'s value");
        assert_eq!(table[&5], 0xB, "target 5 should hold received[1]'s value");
    }

    #[test]
    fn extra_dup2_plan_collision_received_equals_own_target() {
        // received[0] is already sitting at its own target (10 -> 10):
        // a no-op placement that must not be confused with a real
        // collision against a DIFFERENT step's target.
        let received = [10, 20];
        let child_fds = [10, 30];
        let (steps, len) = extra_dup2_plan(&received, &child_fds);

        let mut table = std::collections::HashMap::new();
        table.insert(10, 0xAA);
        table.insert(20, 0xBB);
        apply_plan(&mut table, &steps[..len]);

        assert_eq!(table[&10], 0xAA);
        assert_eq!(table[&30], 0xBB);
    }

    #[test]
    fn extra_dup2_plan_target_below_three_is_refused_before_planning() {
        // A target below 3 never reaches extra_dup2_plan in the first
        // place: validate_extra_child_fds refuses it up front (it would
        // shadow the dup2'd stdio triple), so the collision-breaking
        // logic here never has to reason about it.
        assert_eq!(
            validate_extra_child_fds(&[2, 10]),
            Err(PlanError::ExtraFdTooSmall)
        );
    }

    #[test]
    fn extra_dup2_plan_handles_four_disjoint_swaps_within_the_step_budget() {
        // Worst case for n = MAX_EXTRA_FDS: four disjoint 2-cycles (every
        // step collides with exactly one other). Proves the
        // MAX_DUP2_STEPS bound (n + n/2) both holds and is tight (12
        // steps for 8 items here), and that the result is still correct
        // under maximal collision pressure.
        let received = [10, 11, 12, 13, 14, 15, 16, 17];
        let child_fds = [11, 10, 13, 12, 15, 14, 17, 16];
        let (steps, len) = extra_dup2_plan(&received, &child_fds);
        assert!(len <= MAX_DUP2_STEPS, "len {len} exceeds MAX_DUP2_STEPS");
        assert_eq!(len, MAX_DUP2_STEPS, "this layout should hit the bound exactly");

        let mut table = std::collections::HashMap::new();
        for (i, &fd) in received.iter().enumerate() {
            table.insert(fd, i as u32);
        }
        apply_plan(&mut table, &steps[..len]);

        for (i, &target) in child_fds.iter().enumerate() {
            assert_eq!(table[&target], i as u32, "child_fds[{i}]={target}");
        }
    }

    // ----- request validation -----

    #[test]
    fn validate_accepts_a_normal_request() {
        let v = validate_request(&run(&[b"sh", b"-c", b"echo hi"])).unwrap();
        assert_eq!(
            v.argv.iter().map(|c| c.to_bytes()).collect::<Vec<_>>(),
            vec![b"sh".as_slice(), b"-c", b"echo hi"]
        );
        assert_eq!(v.env.len(), 1);
        assert_eq!(v.cwd.as_ref().unwrap().to_bytes(), concat!(crate::pseudobsd_prefix!(), "/home").as_bytes());
        assert_eq!(v.path, std::path::PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/sh")));
        assert_eq!(v.extra_child_fds, Vec::<c_int>::new());
    }

    #[test]
    fn validate_accepts_no_cwd() {
        let r = proto::Run { path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(), argv: vec![b"sh".to_vec()], env: vec![], cwd: None, extra_fds: Vec::new() };
        let v = validate_request(&r).unwrap();
        assert!(v.cwd.is_none());
    }

    #[test]
    fn validate_fills_extra_child_fds() {
        let mut r = run(&[b"sh"]);
        r.extra_fds = vec![10, 20, 30];
        let v = validate_request(&r).unwrap();
        assert_eq!(v.extra_child_fds, vec![10, 20, 30]);
    }

    #[test]
    fn validate_rejects_a_malformed_extra_fd_list() {
        let mut r = run(&[b"sh"]);
        r.extra_fds = vec![2]; // below 3
        assert_eq!(validate_request(&r), Err(PlanError::ExtraFdTooSmall));

        let mut r = run(&[b"sh"]);
        r.extra_fds = vec![10, 10]; // duplicated
        assert_eq!(validate_request(&r), Err(PlanError::ExtraFdDuplicated));
    }

    #[test]
    fn validate_rejects_empty_argv() {
        let r = proto::Run { path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(), argv: vec![], env: vec![], cwd: None, extra_fds: Vec::new() };
        assert_eq!(validate_request(&r), Err(PlanError::EmptyArgv));
    }

    #[test]
    fn validate_rejects_nul_bytes() {
        let r = proto::Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: vec![b"sh".to_vec(), b"a\0b".to_vec()],
            env: vec![],
            cwd: None,
            extra_fds: Vec::new(),
        };
        assert_eq!(validate_request(&r), Err(PlanError::NulInArgv));

        let r = proto::Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: vec![b"sh".to_vec()],
            env: vec![b"X=1\0".to_vec()],
            cwd: None,
            extra_fds: Vec::new(),
        };
        assert_eq!(validate_request(&r), Err(PlanError::NulInEnv));

        let r = proto::Run {
            path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(),
            argv: vec![b"sh".to_vec()],
            env: vec![],
            cwd: Some(b"/data/\0".to_vec()),
            extra_fds: Vec::new(),
        };
        assert_eq!(validate_request(&r), Err(PlanError::NulInCwd));
    }

    #[test]
    fn validate_rejects_oversize_env() {
        // One entry just over the cap.
        let big = vec![b'X'; MAX_ENV_BYTES + 1];
        let r = proto::Run { path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(), argv: vec![b"sh".to_vec()], env: vec![big], cwd: None, extra_fds: Vec::new() };
        assert_eq!(validate_request(&r), Err(PlanError::EnvOversize));

        // Many small entries whose sum exceeds the cap.
        let mut env = Vec::new();
        for _ in 0..(MAX_ENV_BYTES / 2 + 1) {
            env.push(vec![b'A'; 2]);
        }
        let r = proto::Run { path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(), argv: vec![b"sh".to_vec()], env, cwd: None, extra_fds: Vec::new() };
        assert_eq!(validate_request(&r), Err(PlanError::EnvOversize));
    }

    #[test]
    fn env_at_the_cap_is_accepted() {
        let env = vec![vec![b'A'; MAX_ENV_BYTES]];
        let r = proto::Run { path: concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes().to_vec(), argv: vec![b"sh".to_vec()], env, cwd: None, extra_fds: Vec::new() };
        assert!(validate_request(&r).is_ok());
    }

    #[test]
    fn plan_error_errno_maps() {
        assert_eq!(PlanError::EnvOversize.errno(), libc::E2BIG);
        assert_eq!(PlanError::EmptyArgv.errno(), libc::EINVAL);
        assert_eq!(PlanError::FdCountMismatch.errno(), libc::EINVAL);
        assert_eq!(PlanError::ExtraFdTooSmall.errno(), libc::EINVAL);
        assert_eq!(PlanError::ExtraFdTooLarge.errno(), libc::EINVAL);
        assert_eq!(PlanError::ExtraFdDuplicated.errno(), libc::EINVAL);
        assert_eq!(PlanError::TooManyExtraFds.errno(), libc::EINVAL);
    }

    // ----- external_route (ITEM-065 #65.3, D2(a) + D7) -----

    fn bin() -> PathBuf {
        PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin"))
    }

    #[test]
    fn route_sh_by_argv0_basename() {
        // argv0 bare `sh` with any path -> ForkSh.
        assert_eq!(
            external_route(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "sh", Some(&bin())),
            ExternalRoute::ForkSh
        );
        // argv0 as `/some/dir/sh` still names `sh`.
        assert_eq!(
            external_route(Path::new("/elsewhere/sh"), "/elsewhere/sh", Some(&bin())),
            ExternalRoute::ForkSh
        );
        // argv0 `sh` even with no bin_dir: still ForkSh (argv0 wins first).
        assert_eq!(
            external_route(Path::new(concat!(crate::pseudobsd_prefix!(), "/bin/sh")), "sh", None),
            ExternalRoute::ForkSh
        );
    }

    #[test]
    fn route_always_safe_applets_in_bin_dir_are_forkapplet() {
        for name in ["echo", "false", "true"] {
            let p = bin().join(name);
            assert_eq!(
                external_route(&p, name, Some(&bin())),
                ExternalRoute::ForkApplet,
                "{name} in bin_dir should be ForkApplet",
            );
        }
    }

    #[test]
    fn route_wide_applets_in_bin_dir_are_forkapplet_by_default() {
        // #65.16 (production shape promoted to default 2026-11-22): the
        // 10 clap applets from the widened allowlist (cp left in #165.8) route to
        // ForkApplet without any feature gate. sort and env stay out
        // per D7.
        for name in [
            "ls", "wc", "cat", "pwd", "head", "uniq", "mkdir", "rmdir", "rm", "mv",
        ] {
            let p = bin().join(name);
            assert_eq!(
                external_route(&p, name, Some(&bin())),
                ExternalRoute::ForkApplet,
                "{name} should be ForkApplet in a default build",
            );
        }
    }

    #[test]
    fn route_cp_is_loader_since_165_8() {
        // #165.8: a forked uutils 0.13.0 `cp` crashed (double panic) on
        // a clean boot; cp is loader-spawned until re-qualified.
        let p = bin().join("cp");
        assert_eq!(external_route(&p, "cp", Some(&bin())), ExternalRoute::Loader);
        assert!(!is_fork_safe_applet_name("cp"));
    }

    #[test]
    fn route_wide_applets_route_to_loader_once_fallback_fires() {
        // The safety net (#65.16): once the process-wide
        // applet-fork-fallback flag is set, every widened applet
        // routes to Loader for the rest of that server's life. The
        // always-safe set (echo/false/true) and `coreutils` stay on
        // the fork path.
        for name in [
            "ls", "wc", "cat", "pwd", "head", "uniq", "mkdir", "rmdir", "rm", "mv",
        ] {
            let p = bin().join(name);
            assert_eq!(
                external_route_with_fallback(&p, name, Some(&bin()), true),
                ExternalRoute::Loader,
                "{name} should route to Loader once the fallback is active",
            );
        }
        for name in ["echo", "false", "true"] {
            let p = bin().join(name);
            assert_eq!(
                external_route_with_fallback(&p, name, Some(&bin()), true),
                ExternalRoute::ForkApplet,
                "{name} stays forked even under fallback",
            );
        }
        let p = bin().join("coreutils");
        assert_eq!(
            external_route_with_fallback(&p, "coreutils", Some(&bin()), true),
            ExternalRoute::ForkApplet,
            "coreutils multicall stays forked even under fallback",
        );
    }

    #[test]
    fn route_sort_and_env_stay_loader() {
        // D7: sort (rayon) and env (ENOEXEC in a fork child) stay on
        // the loader -- neither in the fork set, flag set or not.
        for name in ["sort", "env"] {
            let p = bin().join(name);
            assert_eq!(
                external_route(&p, name, Some(&bin())),
                ExternalRoute::Loader,
                "{name} must stay on the loader",
            );
            assert_eq!(
                external_route_with_fallback(&p, name, Some(&bin()), true),
                ExternalRoute::Loader,
                "{name} stays on the loader under fallback too",
            );
        }
    }

    #[test]
    fn route_coreutils_in_bin_dir_is_forkapplet() {
        let p = bin().join("coreutils");
        assert_eq!(
            external_route(&p, "coreutils", Some(&bin())),
            ExternalRoute::ForkApplet
        );
    }

    #[test]
    fn route_allowlisted_applet_outside_bin_dir_is_loader() {
        // Same basename, different parent -> Loader (a third-party `ls`
        // elsewhere on PATH must not silently become uutils).
        let p = PathBuf::from("/usr/local/bin/ls");
        assert_eq!(
            external_route(&p, "ls", Some(&bin())),
            ExternalRoute::Loader
        );
        // Parent is a prefix of bin_dir but not equal.
        let p = PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/ls"));
        assert_eq!(
            external_route(&p, "ls", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[test]
    fn route_sort_in_bin_dir_is_loader() {
        // `sort` is not in the allowlist (rayon pool, D7) -> Loader even
        // when installed in the server's own bin dir.
        let p = bin().join("sort");
        assert_eq!(
            external_route(&p, "sort", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[test]
    fn route_env_in_bin_dir_is_loader() {
        // `env` is not in the allowlist (its exec of a payload ELF is not
        // routed through the spawn library in a fork child, D7) -> Loader.
        let p = bin().join("env");
        assert_eq!(
            external_route(&p, "env", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[test]
    fn route_unknown_name_in_bin_dir_is_loader() {
        let p = bin().join("xyzzy");
        assert_eq!(
            external_route(&p, "xyzzy", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[test]
    fn route_without_bin_dir_is_always_loader_for_non_sh() {
        // No bin_dir: every applet (allowlisted or not) is Loader.
        for name in ["ls", "echo", "wc", "false", "coreutils", "sort", "env", "xyzzy"] {
            let p = PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin")).join(name);
            assert_eq!(
                external_route(&p, name, None),
                ExternalRoute::Loader,
                "{name} with no bin_dir should be Loader",
            );
        }
    }

    #[test]
    fn route_third_party_path_is_loader() {
        // Third-party `ls` elsewhere on PATH.
        let p = PathBuf::from("/opt/vendor/bin/ls");
        assert_eq!(
            external_route(&p, "ls", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[cfg(feature = "forkd-test")]
    #[test]
    fn route_pipecount_in_bin_dir_is_forkapplet_under_forkd_test() {
        let p = bin().join("pipecount");
        assert_eq!(
            external_route(&p, "pipecount", Some(&bin())),
            ExternalRoute::ForkApplet
        );
    }

    #[cfg(not(feature = "forkd-test"))]
    #[test]
    fn route_pipecount_is_loader_without_forkd_test() {
        // Without the feature, `pipecount` is not in the allowlist, so
        // even in bin_dir it is Loader (prevents a route into a
        // non-existent in-process applet in a default build).
        let p = bin().join("pipecount");
        assert_eq!(
            external_route(&p, "pipecount", Some(&bin())),
            ExternalRoute::Loader
        );
    }

    #[cfg(feature = "forkd-test")]
    #[test]
    fn route_fdwrite_in_bin_dir_is_forkapplet_under_forkd_test() {
        let p = bin().join("fdwrite");
        assert_eq!(
            external_route(&p, "fdwrite", Some(&bin())),
            ExternalRoute::ForkApplet
        );
    }

    #[cfg(not(feature = "forkd-test"))]
    #[test]
    fn route_fdwrite_is_loader_without_forkd_test() {
        // Without the feature, `fdwrite` is not in the allowlist, so
        // even in bin_dir it is Loader (prevents a route into a
        // non-existent in-process applet in a default build).
        let p = bin().join("fdwrite");
        assert_eq!(
            external_route(&p, "fdwrite", Some(&bin())),
            ExternalRoute::Loader
        );
    }
}
