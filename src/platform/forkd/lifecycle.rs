// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Lazy start, restart-on-death, backoff and fallback for the fork server
//! inside the spawn library (ITEM-064 sub-item 64.11, Decision D4 option
//! C): the library starts a private fork server per calling process, on
//! the first `sh` spawn, and hides it behind `process::spawn`.
//!
//! On the first `sh` spawn the library makes the control socketpair and
//! starts `<that sh path> --forkd` through the loader with one end as its
//! fd 0 (Decision D1). The server pid is the library's own loader child,
//! reaped by the library. Server death (its reap, or EOF/EPIPE on the
//! channel) fails the in-flight commands with an error, not a hang; the
//! next `sh` spawn restarts it with backoff, and a crash loop gives up
//! with the same shape as `init`'s policy. While it is starting, down,
//! backing off, given up or disabled, `sh` goes to the loader (Decision
//! D2), with one klog line per restart, give-up and fallback.
//!
//! No caller boot step: psshd, `init` and `sh` call nothing new; the
//! routing lives entirely inside `process::spawn`. When the calling
//! process exits the server sees EOF on fd 0 and exits (64.7).

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::platform::forkd::client::Client;
use crate::platform::forkd::proto;
use crate::platform::klog;
use crate::platform::process::{self, Command, Stdio, StdioFd};

/// Delay before the first restart (same as `init::policy::FIRST_BACKOFF`).
const FIRST_BACKOFF: Duration = Duration::from_secs(1);
/// The delay never grows past this.
const BACKOFF_CAP: Duration = Duration::from_secs(30);
/// A server alive at least this long resets the backoff.
const STABLE_RUN: Duration = Duration::from_secs(60);
/// This many deaths ...
const LOOP_EXITS: usize = 5;
/// ... within this window is a crash loop: give up.
const LOOP_WINDOW: Duration = Duration::from_secs(120);

/// What to do after the server dies (or a start fails).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Decision {
    /// Restart after `delay`; this is restart number `n` (1-based).
    Restart { delay: Duration, n: u32 },
    /// `LOOP_EXITS` deaths within `LOOP_WINDOW`: stop restarting.
    GiveUp,
}

/// The restart policy (same shape as `init::policy`): backoff doubling,
/// stable-run reset, and a crash-loop give-up. Pure -- the `Instant`s are
/// passed in, so host tests drive it with synthetic times.
#[derive(Debug, Clone)]
struct Policy {
    next_backoff: Duration,
    restarts: u32,
    exits: VecDeque<Instant>,
}

impl Policy {
    fn new() -> Self {
        Policy {
            next_backoff: FIRST_BACKOFF,
            restarts: 0,
            exits: VecDeque::with_capacity(LOOP_EXITS),
        }
    }

    /// Record one death of a server started at `started` that died at
    /// `exited` (`exited >= started`), and decide.
    fn on_exit(&mut self, started: Instant, exited: Instant) -> Decision {
        if exited.saturating_duration_since(started) >= STABLE_RUN {
            self.next_backoff = FIRST_BACKOFF;
        }
        while let Some(&t) = self.exits.front() {
            if exited.saturating_duration_since(t) > LOOP_WINDOW {
                self.exits.pop_front();
            } else {
                break;
            }
        }
        self.exits.push_back(exited);
        if self.exits.len() >= LOOP_EXITS {
            return Decision::GiveUp;
        }
        let delay = self.next_backoff;
        self.next_backoff = (delay * 2).min(BACKOFF_CAP);
        self.restarts += 1;
        Decision::Restart { delay, n: self.restarts }
    }
}

/// The process-wide lifecycle state.
struct Lifecycle {
    /// The live server handle, if any.
    client: Option<Client>,
    /// The server's pid (the library's own loader child).
    pid: Option<libc::pid_t>,
    /// When the current server started (for the crash-loop policy).
    started: Option<Instant>,
    /// A start is in progress right now.
    starting: bool,
    /// A crash loop gave up; no more starts.
    given_up: bool,
    /// When the next start is allowed (backoff); None means now.
    next_start_after: Option<Instant>,
    /// The restart policy.
    policy: Policy,
}

impl Lifecycle {
    fn new() -> Self {
        Lifecycle {
            client: None,
            pid: None,
            started: None,
            starting: false,
            given_up: false,
            next_start_after: None,
            policy: Policy::new(),
        }
    }
}

static LIFECYCLE: LazyLock<Mutex<Lifecycle>> = LazyLock::new(|| Mutex::new(Lifecycle::new()));

/// The function that starts the server (for tests to replace with a fake).
type Starter = fn(&Path) -> io::Result<(Client, libc::pid_t)>;

static STARTER: Mutex<Option<Starter>> = Mutex::new(None);

/// The startup self-check (ITEM-065 #65.17) -- tests replace it with a
/// no-op because their fake server does not implement the probe
/// protocol (it would sit idle for the whole bounded wait).
type SelfCheck = fn(&Path, &Client);

static SELF_CHECK: Mutex<Option<SelfCheck>> = Mutex::new(None);

/// Call the self-check: the injected test hook, else the real module.
fn run_self_check(sh_path: &Path, client: &Client) {
    if let Some(f) = *SELF_CHECK.lock().unwrap_or_else(|e| e.into_inner()) {
        f(sh_path, client);
    } else {
        crate::platform::forkd::self_check::run(sh_path, client);
    }
}

/// The process's fork-server handle, starting the server lazily on the
/// first `sh` spawn. Returns None (route to the loader) when forkd is
/// disabled, the command is not `sh`, or the server is starting, down,
/// backing off or given up.
pub fn server_handle_for(cmd: &Command) -> Option<Client> {
    if crate::platform::forkd::is_disabled() {
        return None;
    }
    let basename = cmd
        .path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if basename != "sh" {
        return None;
    }
    let handle = server_handle(&cmd.path);
    if handle.is_none() {
        klog("forkd: server down; sh falls back to the loader");
    }
    handle
}

/// The core lazy-start accessor for `sh` at `sh_path`.
fn server_handle(sh_path: &Path) -> Option<Client> {
    let now = Instant::now();

    {
        let mut lc = LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner());
        if lc.starting || lc.given_up {
            return None;
        }
        if let (Some(client), Some(pid), Some(started)) = (lc.client.clone(), lc.pid, lc.started) {
            if server_alive(pid) {
                return Some(client);
            }
            // The server died. Record it and decide.
            // ITEM-086 86.8: clear the crash-close atomic BEFORE dropping
            // lifecycle's Client clone -- Client's Drop closes the fd, so
            // leaving FORKD_FD pointing at the now-stale fd number could
            // let the crash handler double-close a reused fd.
            crate::platform::crash_close::FORKD_FD
                .store(-1, std::sync::atomic::Ordering::SeqCst);
            lc.client = None;
            lc.pid = None;
            lc.started = None;
            match lc.policy.on_exit(started, now) {
                Decision::GiveUp => {
                    lc.given_up = true;
                    klog("forkd: crash loop; giving up on the fork server");
                    return None;
                }
                Decision::Restart { delay, .. } => {
                    lc.next_start_after = Some(now + delay);
                }
            }
        }
        // Backoff: is a start allowed yet?
        if let Some(next) = lc.next_start_after {
            if now < next {
                return None;
            }
            lc.next_start_after = None;
        }
        // Mark starting and release the lock while the server spawns (the
        // loader spawn blocks; other sh spawns must see `starting` and go
        // to the loader, not wait on this lock).
        lc.starting = true;
    }

    let result = start_server(sh_path);

    // ITEM-065 #65.17: the startup self-check runs between the server's
    // start and the first user command. The LIFECYCLE lock is still
    // released here (we set `starting = true` above), so concurrent
    // `sh` callers see `starting` and route to the loader rather than
    // racing the probe. On any non-Clean outcome the self-check flips
    // the process-wide applet-fork fallback flag and klogs a one-line
    // reason; the server itself keeps running, so this call never
    // propagates an error -- a Crashed or Error outcome is what the
    // flag flip and klog are for.
    if let Ok((client, _)) = &result {
        run_self_check(sh_path, client);
    }

    let mut lc = LIFECYCLE.lock().unwrap_or_else(|e| e.into_inner());
    lc.starting = false;
    match result {
        Ok((client, pid)) => {
            // ITEM-065 #65.17: the self-check may have called
            // `forkd::disable_in_this_process()` as its fail-safe for
            // the Error path. Honor it now: abandon the live client
            // (dropping it closes the control fd, and the server
            // sees EOF on fd 0 and exits), so this caller and every
            // later `sh` spawn routes to the loader rather than to
            // a fork server psshd has just lost confidence in.
            if crate::platform::forkd::is_disabled() {
                // ITEM-086 86.8: clear FORKD_FD before Drop closes the fd.
                crate::platform::crash_close::FORKD_FD
                    .store(-1, std::sync::atomic::Ordering::SeqCst);
                drop(client);
                return None;
            }
            // ITEM-086 86.8: seed the crash-close atomic with the live
            // client's control fd, so a psshd crash closes the fork-
            // server's socketpair-parent-end from signal context and
            // `sh --forkd` sees EOF on fd 0 at once (attempt 10 found
            // check8 FAIL on 5/5 SIGABRT generations: S_prev still in
            // ps 10 s later because the dying psshd kept the socket
            // open through Syscore's ~150 s dump).
            crate::platform::crash_close::FORKD_FD
                .store(client.control_fd(), std::sync::atomic::Ordering::SeqCst);
            lc.client = Some(client.clone());
            lc.pid = Some(pid);
            lc.started = Some(Instant::now());
            klog(&format!("forkd: server started pid={pid}"));
            Some(client)
        }
        Err(e) => {
            // Treat a failed start as a death: back off before the next try.
            klog(&format!("forkd: server start failed: {e}"));
            let now = Instant::now();
            match lc.policy.on_exit(now, now) {
                Decision::GiveUp => lc.given_up = true,
                Decision::Restart { delay, .. } => {
                    lc.next_start_after = Some(now + delay);
                }
            }
            None
        }
    }
}

/// Is the server child still alive? Reaps it (the library owns the pid).
fn server_alive(pid: libc::pid_t) -> bool {
    let mut status: libc::c_int = 0;
    // SAFETY: plain syscall with a live out-param.
    let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
    // 0 = still running; pid = reaped now (dead); -1/ECHILD = already gone.
    w == 0
}

/// Start the server (the injected fake in tests, else the loader).
fn start_server(sh_path: &Path) -> io::Result<(Client, libc::pid_t)> {
    if let Some(s) = *STARTER.lock().unwrap_or_else(|e| e.into_inner()) {
        return s(sh_path);
    }
    start_server_via_loader(sh_path)
}

/// Start `<sh_path> --forkd <sh_path>` through the loader with the
/// control socket's server end as its fd 0 (Decision D1). Passing
/// `sh_path` as the third argv lets the server learn its own bin dir
/// (the path's parent) for the external-request routing rule
/// (ITEM-065 #65.3, Decision D2(a)); without it, argv1 (`--forkd`) is
/// all the server has, and path-based routing cannot work.
///
/// Returns the client end and the server pid.
fn start_server_via_loader(sh_path: &Path) -> io::Result<(Client, libc::pid_t)> {
    let (a, b) = proto::socketpair_stream()?;
    let cmd = build_server_command(sh_path)?;
    let stdio = Stdio {
        stdin: StdioFd::Fd(b),
        stdout: StdioFd::Null,
        stderr: StdioFd::Null,
    };
    // The loader path, never the fork-server routing: a `sh --forkd` start
    // must not recurse into starting a server of its own.
    let result = process::spawn_loader(&cmd, stdio);
    // Close our copy of the server end `b`: the loader dup'd it into the
    // server's fd 0.
    unsafe { libc::close(b) };
    let child = result?;
    let pid = child.pid();
    // The pid is reaped by `server_alive`; the Child handle itself has no
    // Drop, so dropping it just forgets the (None) File handles.
    drop(child);
    Ok((Client::new(a), pid))
}

/// Build the `Command` that starts the fork server for `sh_path`: argv
/// `["sh", "--forkd", <sh_path>]` (ITEM-065 #65.3). Extracted so host
/// tests can assert the argv without spawning.
fn build_server_command(sh_path: &Path) -> io::Result<Command> {
    let mut cmd = Command::new(sh_path.to_path_buf());
    cmd.argv = vec![
        CString::new("sh").map_err(|_| io::Error::other("NUL in argv0"))?,
        CString::new("--forkd").map_err(|_| io::Error::other("NUL in argv"))?,
        CString::new(sh_path.as_os_str().as_bytes())
            .map_err(|_| io::Error::other("NUL in sh_path"))?,
    ];
    Ok(cmd)
}

/// Replace the server starter (host tests inject a fake server). Returns
/// the previous starter.
#[cfg(test)]
fn set_starter_for_test(s: Option<Starter>) {
    *STARTER.lock().unwrap_or_else(|e| e.into_inner()) = s;
}

/// Replace the startup self-check (host tests inject a no-op because
/// their fake server does not answer a self-check Run). Pair with
/// `set_starter_for_test`.
#[cfg(test)]
fn set_self_check_for_test(f: Option<SelfCheck>) {
    *SELF_CHECK.lock().unwrap_or_else(|e| e.into_inner()) = f;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::forkd::client::Client;
    use std::path::PathBuf;

    // Serialize the lifecycle tests: they share the process-global
    // LIFECYCLE and STARTER.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn reset() {
        let mut lc = LIFECYCLE.lock().unwrap();
        *lc = Lifecycle::new();
        *STARTER.lock().unwrap() = None;
        *SELF_CHECK.lock().unwrap() = None;
        // Clear the sticky forkd disable in case a prior test's
        // self-check hook flipped it (ITEM-065 #65.17 Error path).
        crate::platform::forkd::clear_disabled_for_test();
    }

    /// Lifecycle-test self-check hook: no-op. The real self-check sends
    /// a probe Run that `fake_starter`'s sleeping child never answers.
    fn noop_self_check(_sh_path: &Path, _client: &Client) {}

    fn sh_cmd() -> Command {
        let mut c = Command::new(PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/sh")));
        c.argv = vec![
            CString::new("sh").unwrap(),
            CString::new("-c").unwrap(),
            CString::new("true").unwrap(),
        ];
        c
    }

    fn ls_cmd() -> Command {
        let mut c = Command::new(PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/ls")));
        c.argv = vec![CString::new("ls").unwrap()];
        c
    }

    // --- Policy (pure) ---

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    // --- Server command (ITEM-065 #65.3) ---

    #[test]
    fn build_server_command_passes_sh_path_as_argv2() {
        let sh_path = PathBuf::from(concat!(crate::pseudobsd_prefix!(), "/bin/sh"));
        let cmd = build_server_command(&sh_path).unwrap();
        assert_eq!(cmd.path, sh_path);
        let argv: Vec<&[u8]> = cmd.argv.iter().map(|c| c.to_bytes()).collect();
        assert_eq!(
            argv,
            vec![
                b"sh".as_slice(),
                b"--forkd".as_slice(),
                concat!(crate::pseudobsd_prefix!(), "/bin/sh").as_bytes(),
            ],
            "argv must be [sh, --forkd, <sh_path>] so the server can learn its bin dir",
        );
    }

    #[test]
    fn build_server_command_rejects_nul_in_sh_path() {
        // A path with an interior NUL is pathological, but confirm it is
        // not silently dropped: the CString conversion fails cleanly.
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = PathBuf::from(OsStr::from_bytes(concat!(crate::pseudobsd_prefix!(), "/bin/sh\0x").as_bytes()));
        assert!(build_server_command(&bad).is_err());
    }

    #[test]
    fn policy_backoff_doubles_to_the_cap() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let delays: Vec<u64> = (0..8)
            .map(|i| match p.on_exit(t0 + s(i * 40), t0 + s(i * 40 + 1)) {
                Decision::Restart { delay, .. } => delay.as_secs(),
                Decision::GiveUp => u64::MAX,
            })
            .collect();
        assert_eq!(delays, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn policy_stable_run_resets_backoff() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        // Three quick deaths: 1, 2, 4.
        assert_eq!(p.on_exit(t0, t0), Decision::Restart { delay: s(1), n: 1 });
        assert_eq!(p.on_exit(t0, t0), Decision::Restart { delay: s(2), n: 2 });
        assert_eq!(p.on_exit(t0, t0), Decision::Restart { delay: s(4), n: 3 });
        // One stable run (>= 60s) then a death resets to 1.
        assert_eq!(
            p.on_exit(t0 + s(10), t0 + s(80)),
            Decision::Restart { delay: s(1), n: 4 }
        );
    }

    #[test]
    fn policy_five_deaths_in_window_give_up() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        for i in 0..4 {
            assert!(matches!(p.on_exit(t0 + s(i), t0 + s(i)), Decision::Restart { .. }));
        }
        assert_eq!(p.on_exit(t0 + s(4), t0 + s(4)), Decision::GiveUp);
    }

    #[test]
    fn policy_deaths_spread_out_do_not_give_up() {
        let t0 = Instant::now();
        let mut p = Policy::new();
        let mut last = Decision::Restart { delay: s(1), n: 0 };
        for i in 0..6 {
            last = p.on_exit(t0 + s(i * 121), t0 + s(i * 121));
        }
        assert!(matches!(last, Decision::Restart { .. }), "{last:?}");
    }

    // --- Lifecycle (fake server) ---

    static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static SERVER_PID: Mutex<Option<libc::pid_t>> = Mutex::new(None);

    fn fake_starter(_sh_path: &Path) -> io::Result<(Client, libc::pid_t)> {
        CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (a, b) = proto::socketpair_stream()?;
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(a);
                libc::close(b);
            }
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // The "server": close the client end and sleep forever.
            unsafe { libc::close(a) };
            loop {
                unsafe { libc::pause() };
            }
        }
        unsafe { libc::close(b) };
        *SERVER_PID.lock().unwrap() = Some(pid);
        Ok((Client::new(a), pid))
    }

    fn kill_server() {
        if let Some(pid) = SERVER_PID.lock().unwrap().take() {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let mut st: libc::c_int = 0;
            // SAFETY: reap the fake server so server_alive sees ECHILD.
            unsafe { libc::waitpid(pid, &mut st, 0) };
        }
    }

    #[test]
    fn no_server_before_the_first_sh_spawn() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(fake_starter));
        set_self_check_for_test(Some(noop_self_check));

        assert!(server_handle_for(&ls_cmd()).is_none(), "non-sh never starts a server");
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 0);

        set_starter_for_test(None);
        set_self_check_for_test(None);
    }

    #[test]
    fn one_server_for_many_spawns() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(fake_starter));
        set_self_check_for_test(Some(noop_self_check));

        let c1 = server_handle_for(&sh_cmd()).expect("first sh spawn starts the server");
        let c2 = server_handle_for(&sh_cmd()).expect("second sh spawn reuses it");
        assert_eq!(c1.control_fd(), c2.control_fd());
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);

        kill_server();
        set_starter_for_test(None);
        set_self_check_for_test(None);
    }

    #[test]
    fn restarts_after_the_server_dies() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(fake_starter));
        set_self_check_for_test(Some(noop_self_check));

        assert!(server_handle_for(&sh_cmd()).is_some());
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);

        kill_server();
        // During the backoff (1s) a sh spawn routes to the loader.
        assert!(server_handle_for(&sh_cmd()).is_none(), "backoff: no immediate restart");
        // After the backoff the next sh spawn restarts.
        std::thread::sleep(Duration::from_millis(1100));
        assert!(server_handle_for(&sh_cmd()).is_some(), "restart after the backoff");
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 2);

        kill_server();
        set_starter_for_test(None);
        set_self_check_for_test(None);
    }

    // ITEM-065 #65.17: the lifecycle hooks the self-check in between a
    // successful start_server and the state update. These tests cover
    // the wiring (not the self-check's own classification, which is in
    // self_check.rs's tests).

    #[test]
    fn startup_self_check_runs_exactly_once_per_server_start() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        SELF_CHECK_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(fake_starter));
        set_self_check_for_test(Some(counting_self_check));

        // Three sh spawns: one server start, one self-check.
        for _ in 0..3 {
            assert!(server_handle_for(&sh_cmd()).is_some());
        }
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            SELF_CHECK_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "self-check fires once per successful start_server",
        );

        kill_server();
        set_starter_for_test(None);
        set_self_check_for_test(None);
    }

    #[test]
    fn startup_self_check_is_not_run_when_the_start_fails() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        SELF_CHECK_CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(failing_starter));
        set_self_check_for_test(Some(counting_self_check));

        assert!(
            server_handle_for(&sh_cmd()).is_none(),
            "start failed: no client, fall back to the loader",
        );
        assert_eq!(
            SELF_CHECK_CALLS.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a failed start never runs the self-check",
        );

        set_starter_for_test(None);
        set_self_check_for_test(None);
    }

    static SELF_CHECK_CALLS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    fn counting_self_check(_sh_path: &Path, _client: &Client) {
        SELF_CHECK_CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn failing_starter(_sh_path: &Path) -> io::Result<(Client, libc::pid_t)> {
        Err(io::Error::from_raw_os_error(libc::ENOMEM))
    }

    fn disabling_self_check(_sh_path: &Path, _client: &Client) {
        // Mirrors the Error-path fail safe in self_check::apply.
        crate::platform::forkd::disable_in_this_process();
    }

    #[test]
    fn self_check_that_disables_the_fork_server_makes_the_first_sh_spawn_route_to_loader() {
        let _g = TEST_LOCK.lock().unwrap();
        reset();
        CALLS.store(0, std::sync::atomic::Ordering::SeqCst);
        set_starter_for_test(Some(fake_starter));
        set_self_check_for_test(Some(disabling_self_check));

        // First spawn: start_server succeeds, self-check disables the
        // whole fork server, server_handle returns None -> loader.
        assert!(
            server_handle_for(&sh_cmd()).is_none(),
            "disable-by-self-check: first sh spawn routes to the loader",
        );
        assert_eq!(
            CALLS.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "start_server still ran once (so the self-check had a client to try)",
        );

        // Second spawn: server_handle_for's own is_disabled() check
        // short-circuits before start_server; no second start.
        assert!(server_handle_for(&sh_cmd()).is_none());
        assert_eq!(CALLS.load(std::sync::atomic::Ordering::SeqCst), 1);

        // The fake server is a sleeping child process; it hasn't seen
        // EOF yet because Client is dropped in server_handle. Kill it.
        kill_server();
        set_starter_for_test(None);
        set_self_check_for_test(None);
        // `reset()` in the next test clears the sticky DISABLED.
    }
}
