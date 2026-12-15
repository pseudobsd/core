// psshd -- Rust SSH server for PlayStation payloads.
//
// License: GPL-3.0-or-later for now (the spike verdict was GO). Planned to
// relicense to dual MIT OR Apache-2.0 under #21 (ITEM-021.md),
// by replacing src/platform/ with a bespoke PS5 target spec + startup +
// klog + minimal syscall shims. See CLAUDE.md "Current license phase".
//
// ITEM-002 / #2.5: wire a russh server on the tokio listener from #2.3
// using the host key loaded via platform::host_key_load_or_generate
// from #2.4. Auth: the password file (#3, platform::credentials) and
// authorized_keys (ITEM-022, below); see docs/rust.md "Authentication".
// The russh 0.65.2 API shapes used here were settled in #2 (its item file
// is gone; git history has it).
//
// ITEM-003 / #3.3: accept session channels.
//
// ITEM-004 / #4.4: run builtins in a child process
// (platform::child::run_builtin). `ssh host cmd args` sends an exec
// request: run it, relay its stdout, then exit-status + EOF + close so the
// client returns with the builtin's status. `ssh host` (shell request)
// line-buffers stdin and runs each line; the client's EOF ends the
// session with the last line's status. Not a real shell: whitespace split,
// no quoting (ITEM-004 non-scope).
//
// ITEM-038 / #38.5: `reboot` is the one builtin that runs in this process,
// not a child (platform::builtins::PARENT_BUILTINS, run_parent_builtin);
// once it has run, child builtins are refused until psshd restarts
// (platform::child::SpawnError::SystemServiceLoaded).
//
// ITEM-004 / #4.9: klog `fds=<n> at=boot|reap|close` (the open-descriptor
// count, platform::open_fd_count) so a descriptor leak shows on klog.
//
// ITEM-037 / #37.1: when a shell file resolves (psshd::exec::resolve_shell:
// $SHELL, else PREFIX/bin/sh), an exec request runs `$SHELL -c '<cmd>'`
// as a separate ELF through the spawn library (platform::process) and
// relays the channel both ways (relay_exec): client data -> child stdin,
// client EOF -> stdin closed, stdout -> channel data, stderr -> extended
// data 1, then exit-status / exit-signal (psshd::exec::ssh_exit), EOF and
// close. A channel close or a dropped connection kills the child. With no
// shell file, exec keeps the builtin dispatch above.
//
// ITEM-037 / #37.2: a shell request runs `$SHELL -l` (psshd::exec::
// shell_l_command) as one long-lived child through the same
// start_shell_exec / relay_exec path, with stdin streamed. With no shell
// file (psshd::exec::shell_session -> LineLoop) it keeps the #4.4
// line-mode builtin loop.
//
// ITEM-024 / #24.3: pty-req is accepted and psshd plays the terminal
// itself (the console has no kernel PTY): psshd::terminal's line
// discipline sits between the channel and the child's pipes. Client bytes
// go through Terminal::input (echo, line editing, Ctrl-C as SIGINT to the
// direct child via the waiter, Ctrl-D on an empty line as EOF); child and
// builtin output gets ONLCR; window-change resizes; the child env gains
// TERM, COLUMNS, LINES (psshd::exec::with_terminal). With no pty-req every
// path is as before. Design: docs/terminal.md "psshd-side terminal:
// design (#24.1)".
//
// ITEM-022: auth_publickey accepts a key listed in
// PREFIX/etc/psshd/authorized_keys for the configured user
// (platform::authorize); password auth stays as the recovery path.
//
// ITEM-025 / #25.3: a session channel's Channel<Msg> is kept from open
// until the request that decides what the channel is (exec, shell or
// subsystem), so an `sftp` subsystem can be served on it. exec and shell
// drop it at once, as channel_open_session used to. See MyHandler::pending
// for why the kept handle cannot stall the session.
//
// ITEM-025 / #25.4: the `sftp` subsystem is accepted and served in-process
// on the kept handle by psshd::sftp::serve_channel in its own task
// (docs/sftp.md "The window rule"); every other name gets
// CHANNEL_FAILURE. The task owns the channel's data, EOF and end of life, so
// `data` and `channel_eof` return early for it.
//
// ITEM-019: before binding, ask the psshd named in
// PREFIX/run/psshd.pid to stand down over its loopback control port
// (platform::instance), then bind 2222 with retries while it exits. A bind
// that still fails logs and exits 1 instead of panicking.
//
// ITEM-155: the listen port, control port, thread name and state directory
// (password, authorized_keys, host key, psshd.pid) are run-time settings
// read by psshd::config from `--config F` or PREFIX/etc/psshd/psshd.conf;
// with no file every value is the compiled default used before.

use std::cell::Cell;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{HashAlg, PublicKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ServerConfig, Handler, Msg,
    Server as RusshServer, Session, VerifiedPublicKey,
};
use russh::server::Handle;
use russh::{Channel, ChannelId, Pty, Sig};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use psshd::exec::{self, SshExit};
use psshd::platform;
use psshd::platform::crash_close;
use psshd::platform::instance;
use psshd::platform::process::{self, ExitStatus};
use psshd::ptyctl;
use psshd::terminal::{self, Action, Modes, Terminal};

// The listen address as a SocketAddr, NOT a "0.0.0.0:<port>" string:
// bind(&str) goes through ToSocketAddrs -> getaddrinfo, which links libc.a's
// netdb.o and with it a libSceNet.sprx NEEDED entry (#33). A SocketAddr
// never resolves. The port is a run-time setting (ITEM-155, default 2222).
fn bind_addr(port: u16) -> std::net::SocketAddr {
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
}
// How long to keep retrying the bind of 2222 (and of the control port)
// while a stood-down old instance is still exiting.
const STANDDOWN_WAIT: Duration = Duration::from_secs(5);
// ITEM-086 attempt 5: when the previous instance's pid is still alive
// (e.g. its `psshd` is still in a Syscore crash dump after SIGABRT), it
// can hold tcp/2222 far longer than the 5 s normal retry; extend the
// bind retry cap to this while `kill(prev, 0) == 0`. 120 s covers the
// Syscore-dump duration this fix is for. For a truly STUCK previous
// (alive indefinitely, never releases the port), each psshd now waits
// 120 s and then exits 1, is restarted by init 1 s later, resets init's
// STABLE_RUN after the full 120 s run, and so on -- ~121 s between
// exits means init's "5 exits in 120 s" detector never trips. That is
// a deliberate trade for 86.5 (the wedged-restart loop is at least
// visible in klog via the 10 s "still alive" log, and the primary
// scenario completes well under 120 s); a dedicated hung-previous
// behaviour (e.g. force a teardown) is left as a separate item.
const STANDDOWN_WAIT_ALIVE_CAP: Duration = Duration::from_secs(120);

// A shell-session line longer than this (no `\n` yet) is dropped rather
// than buffered without bound.
const MAX_LINE: usize = 4096;

// How many stdout chunks may wait between the blocking runner and the
// session before the runner's send blocks (backpressure, not loss).
const CHUNK_QUEUE: usize = 16;

// How often the exec waiter re-checks the kill flag while the child runs,
// and how often an idle pipe reader re-checks its stop flags (#41.6 F3).
const KILL_POLL: Duration = Duration::from_millis(100);

// russh's per-channel queue depth (ServerConfig::channel_buffer_size; 100 is
// also russh 0.65.2's default). Set explicitly so PENDING_MSGS_MAX below is
// tied to the real value.
const CHANNEL_QUEUE: usize = 100;

// #25.3: the most messages russh may queue into a kept, not yet read
// Channel<Msg> (MyHandler::pending) before psshd drops it. Kept well under
// CHANNEL_QUEUE, so russh's `chan.send(..).await` never finds the queue full.
const PENDING_MSGS_MAX: usize = CHANNEL_QUEUE / 4;

// The one subsystem name psshd knows (#25).
const SFTP_SUBSYSTEM: &str = "sftp";

// Set by the stand-down handler (#47): every exec waiter treats it like its
// own kill flag, so the `$SHELL` children of a psshd that is about to exit
// are SIGKILLed and reaped instead of left running as orphans.
static STAND_DOWN: AtomicBool = AtomicBool::new(false);

// How many exec waiters (one per running `$SHELL` child) are alive. The
// stand-down handler waits for this to reach 0, bounded by STANDDOWN_REAP.
static LIVE_WAITERS: AtomicUsize = AtomicUsize::new(0);

// Upper bound on how long stand-down waits for the waiters to kill and reap
// their children (they poll every KILL_POLL) before the process exits anyway.
const STANDDOWN_REAP: Duration = Duration::from_secs(1);

// Decrements LIVE_WAITERS when dropped (the waiter's end on every path).
struct WaiterGuard;

impl WaiterGuard {
    fn new() -> WaiterGuard {
        LIVE_WAITERS.fetch_add(1, Ordering::SeqCst);
        WaiterGuard
    }
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        LIVE_WAITERS.fetch_sub(1, Ordering::SeqCst);
    }
}

// Stand-down (#47): flag every waiter to kill its child, then wait up to
// `max` for them all to reap. Returns how many waiters were still alive.
fn kill_children_for_stand_down(max: Duration) -> usize {
    STAND_DOWN.store(true, Ordering::SeqCst);
    let start = std::time::Instant::now();
    while LIVE_WAITERS.load(Ordering::SeqCst) > 0 && start.elapsed() < max {
        std::thread::sleep(Duration::from_millis(20));
    }
    LIVE_WAITERS.load(Ordering::SeqCst)
}

// SSH extended-data type for stderr (RFC 4254 SSH_EXTENDED_DATA_STDERR).
const EXT_STDERR: u32 = 1;

// ITEM-131 #131.3, design call (a): the child-side fd number #107.3's
// control descriptor is handed as. Never 3 (crashes the loader's hijack
// vehicle, docs/spawn-mechanism.md section 9).
//
// ITEM-136 #136.4+136.5's live A/B proved the stall is specific to fd 4
// (procspawn's loader hangs in `prep_child_identity`'s `rpc_func` setenv
// call when the control descriptor sits there; it never stalls at fd
// 10, #48.4's already-known-safe fd). 136.6 makes 10 the permanent
// value instead of keeping 4 as the shipped default with 10 behind a
// diagnostic feature flag. Why fd 4 itself breaks `rpc_func`'s setenv
// call is not explained here -- see ITEM-139. `PSSHD_PTY_FD`
// (src/exec.rs `terminal_env`) is derived from this value at the
// `ControlFd { child_fd: CONTROL_FD, .. }` call site below, so no other
// file needs to change.
const CONTROL_FD: libc::c_int = 10;

// The daemon's single (user, password bytes) credential, loaded once at
// startup (ITEM-003 #3.1) and shared by every handler. Sessions remember
// the username they last tried so the channel-reject log line can name it.
type Creds = Arc<(String, Vec<u8>)>;

// The public keys allowed to log in as the configured user, loaded once at
// startup from PREFIX/etc/psshd/authorized_keys (ITEM-022). Empty when the file
// is missing or refused: key auth is then off and password auth remains.
type AuthorizedKeys = Arc<Vec<PublicKey>>;

// #257.6: the running first-login notification repeat (psshd::first_login),
// None when the password was not generated and no marker stands.
type FirstLoginSlot = Option<Arc<psshd::first_login::FirstLogin>>;

struct MyHandler {
    creds: Creds,
    authorized_keys: AuthorizedKeys,
    // #257.6: the first-login password repeat, when one runs; the first
    // accepted login stops it and removes its marker.
    first_login: FirstLoginSlot,
    user: Option<String>,
    // The session channel this connection opened (#3.3). One channel per
    // connection for the spike; a re-open overwrites it.
    channel: Option<ChannelId>,
    // Shell-session state (#4.4): set by a shell request, the bytes of the
    // current, not yet complete stdin line, and the last command's status
    // (sent as exit-status when the client's EOF ends the session).
    shell: bool,
    line: Vec<u8>,
    last_status: u32,
    // Set once this side has sent EOF + close, so a late client EOF or
    // stray data is ignored rather than answered on a closed channel.
    closed: bool,
    // Set while a `$SHELL -c` or `$SHELL -l` child runs (#37.1, #37.2);
    // its relay task owns the channel's end of life, so `data` and
    // `channel_eof` only feed stdin.
    exec: Option<ExecIo>,
    // #24.3/#131.3: the psshd-side terminal for `channel`, set by an
    // accepted pty-req. `None` (no PTY requested): every path runs as
    // before #24. Shared (`Arc<Mutex<_>>`) since #131.3: a pty-req
    // child's own mode requests/queries, decoded off the control
    // descriptor by a task running alongside the child's relay (not this
    // connection's own task), must land on the exact same `Terminal` the
    // client-input path (`data`) and `window_change_request` use -- a
    // separate copy would mean a child's own `tcsetattr`/resize silently
    // never affects what psshd does with the client's own bytes.
    term: Option<Arc<Mutex<Terminal>>>,
    // #131.3: `term`'s own terminal-type name, copied once at
    // `pty_request` time (`Terminal` has no API to change it
    // afterward). A plain owned copy here, rather than a borrow through
    // `term`'s mutex guard, is what lets `tty()` hand back an
    // `exec::TermInfo<'_>` borrowing from `&self`: the guard cannot
    // outlive one `tty()` call, but a `String` field on `self` can.
    term_name: Option<String>,
    // #25.3: `channel`'s Channel<Msg>, kept from channel_open_session until
    // the request that decides what the channel is: exec_request and
    // shell_request drop it at once; subsystem_request takes it and hands
    // an `sftp` channel to the task that serves it (#25.4), or drops it
    // with the refusal.
    //
    // Why holding it cannot stall the session: russh's server loop does
    // `chan.send(msg).await` into this handle's bounded queue
    // (CHANNEL_QUEUE deep) for every request, data, EOF and close on the
    // channel, BEFORE it calls the matching handler callback, and nobody
    // reads the queue while the handle sits here. So every such callback
    // first calls note_pending (or release_pending): data, extended data,
    // EOF and close drop the handle (no client sends them before the
    // deciding request); pty-req, env, x11-req, agent, window-change and
    // signal count, and the PENDING_MSGS_MAX-th drops it. At most
    // PENDING_MSGS_MAX messages are ever queued, so a send never waits;
    // once dropped, sends fail fast and russh ignores the error, leaving
    // the callbacks as the only consumer (the pre-#25 behaviour). An sftp
    // channel's task (#25.4) reads the handle from the moment it takes it.
    pending: Option<Channel<Msg>>,
    // Messages russh has queued into `pending` so far.
    pending_msgs: usize,
    // #25.4: channels served by an sftp task (psshd::sftp::serve_channel).
    // The task reads their data and EOF from its Channel<Msg>; the
    // callbacks for them return early.
    sftp: Vec<ChannelId>,
}

// The handler's side of a running `$SHELL -c` / `$SHELL -l` child
// (#37.1, #37.2).
struct ExecIo {
    // Client stdin for the child. Unbounded on purpose: `data` must never
    // await, or a child blocked writing stdout (whose relay needs the
    // session loop) could deadlock against a full stdin queue. `None`
    // once the client sent EOF; dropping it closes the child's stdin.
    stdin: Option<mpsc::UnboundedSender<Vec<u8>>>,
    // Set on channel close or connection drop; the waiter SIGKILLs the
    // child if it is still running, and once the child is reaped the
    // readers stop draining (#41.6 F3).
    kill: Arc<AtomicBool>,
    // Set when the relay task has ended (child reaped, pipes closed,
    // channel ended). Until then a second shell/exec request on this
    // connection is refused, so `kill` stays reachable (#41.6 F4).
    done: Arc<AtomicBool>,
    // #24.3: the next signal for the waiter to send the direct child, 0
    // meaning none pending; the waiter swaps it back to 0 once sent,
    // without ending the relay. Generalized by #131.4 (`exec::
    // WaiterSignal::Signal`) to carry either signal this file requests
    // this way: SIGINT from a PTY's Ctrl-C (or a `signal` request naming
    // INT), and SIGWINCH from a `window-change` (107.3 design call (f)).
    // A single slot, not a queue: `signal()`/`pty_actions`'s SIGINT
    // always overwrites (Ctrl-C must never be dropped in favor of a
    // resize), while `window_change_request`'s SIGWINCH only claims an
    // empty slot (`compare_exchange(0, SIGWINCH, ..)`) so it can never
    // clobber a pending, not-yet-delivered Ctrl-C. A SIGWINCH this loses
    // to is dropped outright, not merely delayed -- there is no retry,
    // only the next `window-change` (if one comes) sends another; the
    // true size still reaches the shim over `resize` below regardless
    // (ask-claude --diff review, 2026-12-03: an earlier version of this
    // comment said "delays", which overstated the guarantee).
    pending_signal: Arc<AtomicI32>,
    // #24.3: the terminal's ONLCR flag, copied for the relay task so it
    // maps the child's output; false without a PTY (output untouched).
    // #131.3: once a control channel is wired (`ExecIo` carries none of
    // its own state for this -- `relay_exec` holds it locally), the
    // relay's per-chunk ONLCR decision reads the shared `Terminal`
    // instead of this flag, so a child's own `tcsetattr` takes effect;
    // this flag remains the source for the few pre-first-chunk error
    // messages `relay_exec` can send before that shared state exists.
    onlcr: Arc<AtomicBool>,
    // #131.4: the write side of a `window-change`'s push to the shim
    // (`ptyctl::Message::ResizeNotify`, 107.3 design call (f)), `None`
    // without a wired control channel (no pty-req, or the descriptor
    // itself could not be made -- same best-effort degrade as the rest of
    // `attach_terminal`). The receiving end lives inside
    // `control_channel_loop`, a different task than `window_change_
    // request`'s connection task, which is why this is a channel and not
    // a direct write: that task alone owns the control descriptor's fd.
    resize: Option<mpsc::UnboundedSender<(u32, u32)>>,
}

// ITEM-131 #131.3: the parent (psshd) side of #107.3's control
// descriptor, built by `MyHandler::attach_terminal` and carried into
// `start_shell_exec`/`relay_exec` for one pty-req child.
struct ControlChannel {
    // psshd's own end of the socketpair (`platform::forkd::proto::
    // socketpair_stream`): read mode-request/query traffic, write
    // replies. Owned by the control task once `relay_exec` spawns it;
    // closed on every exit path of that task.
    fd: libc::c_int,
    // The other end: a host-local fd, open in psshd's own process at the
    // moment `Command::extra_fds` is built, that the spawn path
    // duplicates into the child at `CONTROL_FD`
    // (`exec::ControlFd::parent_fd`). psshd's own copy of this number
    // has no further use once `process::spawn` has run (it only existed
    // so `extra_fds` had a live fd to duplicate from) and is closed
    // right after, the same way `process::spawn`'s own
    // `host_spawn_writes_to_extra_fds_3_and_5` host test closes its
    // pipes' write ends once the child has its own copy -- left open,
    // psshd would itself be an extra peer of the socket the child's own
    // exit never closes, and the control task's EOF would never arrive.
    child_fd: libc::c_int,
    // The session's shared `Terminal` (#131.1): mode requests/queries
    // from the control task apply to and read the exact state pty-req
    // and window-change use.
    term: Arc<Mutex<Terminal>>,
}

impl ExecIo {
    // True while the relay task for this child still runs.
    fn running(&self) -> bool {
        !self.done.load(Ordering::SeqCst)
    }
}

// Sets its flag when dropped: marks the relay task's end on every path.
struct SetOnDrop(Arc<AtomicBool>);

impl Drop for SetOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Drop for MyHandler {
    // A dropped connection (no channel close) still kills the child.
    fn drop(&mut self) {
        if let Some(e) = &self.exec {
            e.kill.store(true, Ordering::SeqCst);
        }
    }
}

impl MyHandler {
    // #257.6: an accepted login (password or key) ends the first-login
    // notification repeat and removes its marker; after the first, an
    // atomic load. The marker removal is one unlink on this thread.
    fn first_login_done(&self) {
        if let Some(f) = &self.first_login {
            f.login_accepted(platform::klog);
        }
    }

    // #25.3: give up the kept Channel<Msg> if it belongs to `channel`. The
    // caller drops it (stop holding it) or, from #25.4, serves it.
    fn release_pending(&mut self, channel: ChannelId) -> Option<Channel<Msg>> {
        if self.pending.as_ref().is_some_and(|c| c.id() == channel) {
            self.pending_msgs = 0;
            self.pending.take()
        } else {
            None
        }
    }

    // #25.4: `channel` is served by an sftp task.
    fn is_sftp(&self, channel: ChannelId) -> bool {
        self.sftp.contains(&channel)
    }

    // #25.3: russh just queued one more message into the kept handle for
    // `channel` (see `pending`); drop it once PENDING_MSGS_MAX are queued.
    fn note_pending(&mut self, channel: ChannelId) {
        if !self.pending.as_ref().is_some_and(|c| c.id() == channel) {
            return;
        }
        self.pending_msgs += 1;
        if self.pending_msgs >= PENDING_MSGS_MAX {
            platform::klog(&format!(
                "psshd: chan={} handle dropped: {} messages before exec/shell/subsystem",
                channel, self.pending_msgs
            ));
            drop(self.release_pending(channel));
        }
    }

    // #41.6 F4: a second shell/exec request while an earlier `$SHELL`
    // child's relay still runs would overwrite `self.exec` and drop that
    // child's kill handle (close and drop could no longer end it). Refuse
    // it instead; the caller answers CHANNEL_FAILURE. Once the earlier
    // relay has ended, the slot is free again.
    fn exec_running(&self, channel: ChannelId) -> bool {
        match &self.exec {
            Some(io) if io.running() => {
                platform::klog(&format!(
                    "psshd: second shell/exec refused chan={}: a child still runs",
                    channel
                ));
                true
            }
            _ => false,
        }
    }

    // #24.3: ONLCR for builtin and error output; false without a PTY.
    fn onlcr(&self) -> bool {
        self.term
            .as_ref()
            .is_some_and(|t| t.lock().unwrap_or_else(|e| e.into_inner()).modes().onlcr)
    }

    // #24.3: what a child about to start learns of the terminal; `None`
    // without a PTY (env unchanged). #131.3: `term` (the name) comes from
    // `self.term_name`, not through `term`'s mutex guard -- the guard is
    // local to this call and cannot outlive the `&'_ str` `TermInfo`
    // would need to borrow from it; `self.term_name` lives as long as
    // `&self` does instead.
    fn tty(&self) -> Option<exec::TermInfo<'_>> {
        let name = self.term_name.as_deref()?;
        let t = self.term.as_ref()?.lock().unwrap_or_else(|e| e.into_inner());
        Some(exec::TermInfo {
            term: name,
            cols: t.cols(),
            rows: t.rows(),
        })
    }

    // ITEM-131 #131.3: attach pty-req env, and (design call (c)) #107.3's
    // control descriptor when a pty-req is active, to a child command
    // about to run through `start_shell_exec`. `control_out` is set only
    // on the path that actually wires a control descriptor; left `None`
    // otherwise (no pty-req, or the descriptor itself could not be made
    // -- logged, degrading to no control channel rather than refusing
    // the whole exec, the same best-effort policy a NUL in `term` itself
    // already has via `with_terminal`'s own error path below).
    fn attach_terminal(
        &self,
        c: process::Command,
        channel: ChannelId,
        control_out: &mut Option<ControlChannel>,
    ) -> Result<process::Command, std::ffi::NulError> {
        let Some(term) = self.term.clone() else {
            return exec::with_terminal(c, self.tty());
        };
        let (mine, theirs) = match platform::forkd::proto::socketpair_stream() {
            Ok(pair) => pair,
            Err(e) => {
                platform::klog(&format!(
                    "psshd: control descriptor failed chan={}: {} (pty-req continues without one)",
                    channel, e
                ));
                return exec::with_terminal(c, self.tty());
            }
        };
        let ctrl = exec::ControlFd { child_fd: CONTROL_FD, parent_fd: theirs };
        match exec::with_terminal_control(c, self.tty(), Some(ctrl)) {
            Ok(c) => {
                *control_out = Some(ControlChannel { fd: mine, child_fd: theirs, term });
                Ok(c)
            }
            Err(e) => {
                // A NUL in the terminal-type name: `with_terminal_control`
                // never touched either fd, so close both ourselves --
                // nothing else will.
                unsafe {
                    libc::close(mine);
                    libc::close(theirs);
                }
                Err(e)
            }
        }
    }

    // Shell-session stdin (#4.4): append `data` to the line buffer, run each
    // complete line, drop an over-long partial line. Under a PTY (#24.3)
    // `data` is what the terminal delivered, and output gets ONLCR.
    async fn feed_line_loop(&mut self, data: &[u8], channel: ChannelId, session: &mut Session) {
        let onlcr = self.onlcr();
        self.line.extend_from_slice(data);
        while let Some(nl) = self.line.iter().position(|&b| b == b'\n') {
            let rest = self.line.split_off(nl + 1);
            let line = std::mem::replace(&mut self.line, rest);
            let line = String::from_utf8_lossy(&line);
            self.last_status = run_command(&line, channel, session, onlcr).await;
        }
        if self.line.len() > MAX_LINE {
            platform::klog(&format!(
                "psshd: line too long chan={} bytes={}, dropped",
                channel,
                self.line.len()
            ));
            self.line.clear();
        }
    }

    // End a session that has no child (client EOF, or #24.3's Ctrl-D on an
    // empty line): a shell session runs a last line that had no `\n`, then
    // the channel ends with the last command's status. Any other channel
    // (no shell/exec request) ends with 0.
    async fn end_line_loop(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if self.shell && !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            let line = String::from_utf8_lossy(&line);
            self.last_status = run_command(&line, channel, session, self.onlcr()).await;
        }
        self.closed = true;
        finish(channel, self.last_status, session)
    }

    // #24.3: act on what Terminal::input returned for one data packet, in
    // order. `bytes` is the packet size, for the stdin-dropped log line.
    async fn pty_actions(
        &mut self,
        channel: ChannelId,
        actions: Vec<Action>,
        bytes: usize,
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        if let Some(io) = &mut self.exec {
            // A `$SHELL` child: echo to the client while the relay runs,
            // line/raw bytes to its stdin, Ctrl-D closes stdin as a client
            // EOF does, Ctrl-C asks the waiter for SIGINT.
            let live = io.running();
            for a in actions {
                match a {
                    Action::Echo(b) => {
                        if live {
                            send_out(session, channel, 0, false, b);
                        }
                    }
                    Action::Child(b) => {
                        if let Some(tx) = &io.stdin {
                            let _ = tx.send(b);
                        }
                    }
                    Action::Eof => {
                        platform::klog(&format!("psshd: tty eof chan={}", channel));
                        io.stdin = None;
                    }
                    Action::Interrupt => {
                        platform::klog(&format!("psshd: tty interrupt chan={}", channel));
                        // Always overwrites (never a `compare_exchange`):
                        // Ctrl-C must win over a merely-pending SIGWINCH
                        // (#131.4's `window_change_request`), never the
                        // reverse.
                        io.pending_signal.store(libc::SIGINT, Ordering::SeqCst);
                    }
                }
            }
            return Ok(());
        }
        if !self.shell || self.closed {
            platform::klog(&format!("psshd: stdin dropped chan={} bytes={}", channel, bytes));
            return Ok(());
        }
        // The builtin line loop (design decision 5): builtins run to
        // completion inside this handler, so Ctrl-C only clears the line.
        for a in actions {
            match a {
                Action::Echo(b) => send_out(session, channel, 0, false, b),
                Action::Child(b) => self.feed_line_loop(&b, channel, session).await,
                Action::Interrupt => self.line.clear(),
                Action::Eof => {
                    platform::klog(&format!("psshd: tty eof chan={}", channel));
                    return self.end_line_loop(channel, session).await;
                }
            }
        }
        Ok(())
    }
}

// Send `bytes` on `channel` as data (`ext` 0) or extended data, ONLCR-
// mapped when `onlcr` (#24.3; false leaves the bytes as they are). A send
// error is klogged.
fn send_out(session: &mut Session, channel: ChannelId, ext: u32, onlcr: bool, bytes: Vec<u8>) {
    let bytes = terminal::map_output(onlcr, bytes);
    let r = if ext == 0 {
        session.data(channel, bytes)
    } else {
        session.extended_data(channel, ext, bytes)
    };
    if let Err(e) = r {
        platform::klog(&format!("psshd: data send failed chan={}: {}", channel, e));
    }
}

// Factory that serve_connection calls to mint a new MyHandler per accepted
// connection. Kept separate from the handler itself so the handler can
// grow per-session state later without breaking the Server impl.
struct PsshdServer {
    creds: Creds,
    authorized_keys: AuthorizedKeys,
    first_login: FirstLoginSlot,
}

impl RusshServer for PsshdServer {
    type Handler = MyHandler;

    fn new_client(
        &mut self,
        _peer_addr: Option<std::net::SocketAddr>,
    ) -> MyHandler {
        MyHandler {
            creds: Arc::clone(&self.creds),
            authorized_keys: Arc::clone(&self.authorized_keys),
            first_login: self.first_login.clone(),
            user: None,
            channel: None,
            shell: false,
            line: Vec::new(),
            last_status: 0,
            closed: false,
            exec: None,
            term: None,
            term_name: None,
            pending: None,
            pending_msgs: 0,
            sftp: Vec::new(),
        }
    }

    fn handle_session_error(&mut self, error: <MyHandler as Handler>::Error) {
        log_session_error(&error);
    }
}

// MethodSet in russh 0.65 is `pub struct MethodSet(Vec<MethodKind>)` --
// NOT a bitflags type -- so `MethodSet::PASSWORD | MethodSet::PUBLICKEY`
// does not compile. The constructor is `From<&[MethodKind]>`. See
// ITEM-002.md Decisions.
fn reject_auth() -> Auth {
    Auth::Reject {
        proceed_with_methods: Some(platform::advertised_methods()),
        partial_success: false,
    }
}

// Run a command line on `channel`: its `;`-separated commands in order
// (#159, platform::builtins::split_sequence), status of the last one (0 for
// a blank line). Under a PTY `onlcr` maps NL to CR NL, as in run_one.
async fn run_command(line: &str, channel: ChannelId, session: &mut Session, onlcr: bool) -> u32 {
    let mut status = 0;
    for cmd in platform::builtins::split_sequence(line) {
        status = run_one(cmd, channel, session, onlcr).await;
    }
    status
}

// Run one command on `channel` (#4.4): look the command up, run the
// builtin in a child on a blocking thread, relay its stdout to the client
// chunk by chunk, and return the exit status to report. Nothing here
// unwraps: every failure becomes a status (127 unknown, 126 not started or
// output lost -- with a stderr line naming the cause, #41.5 -- 139
// crashed, 124 timed out) plus a klog line. A blank line is status 0
// and runs nothing.
// Under a PTY (#24.3) `onlcr` maps every output line's NL to CR NL; false
// sends the bytes as they are.
async fn run_one(line: &str, channel: ChannelId, session: &mut Session, onlcr: bool) -> u32 {
    let Some((cmd, args)) = platform::builtins::split_command(line) else {
        return 0;
    };
    if let Some(builtin) = platform::builtins::lookup_parent(cmd) {
        return run_parent_builtin(builtin, cmd, &args, channel, session, onlcr).await;
    }
    let Some(builtin) = platform::builtins::lookup(cmd) else {
        platform::klog(&format!("psshd: unknown cmd={}", cmd));
        let msg = format!("{}: not found\n", cmd);
        send_out(session, channel, 0, onlcr, msg.into_bytes());
        return 127;
    };

    // The blocking runner needs owned arguments ('static closure).
    let cmd = cmd.to_string();
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CHUNK_QUEUE);
    let job = tokio::task::spawn_blocking(move || {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        // A send fails only once the receiver is gone (session ending);
        // keep draining the child so it can still be reaped.
        platform::child::run_builtin(builtin, &argv, &mut |chunk: &[u8]| {
            let _ = tx.blocking_send(chunk.to_vec());
        })
    });

    // Relay stdout as it arrives; the loop ends when the runner drops `tx`.
    while let Some(chunk) = rx.recv().await {
        send_out(session, channel, 0, onlcr, chunk);
    }

    let result = match job.await {
        Ok(r) => r,
        Err(e) => {
            platform::klog(&format!("psshd: builtin runner failed cmd={}: {}", cmd, e));
            return 126;
        }
    };
    let status = platform::child::exit_code(&result);
    match &result {
        Ok((platform::child::Reaped::Ok(code), bytes)) => platform::klog(&format!(
            "psshd: builtin ok cmd={} exit={} bytes={}",
            cmd, code, bytes
        )),
        Ok((platform::child::Reaped::Crashed, _)) => {
            platform::klog(&format!("psshd: builtin crashed cmd={}", cmd))
        }
        Ok((platform::child::Reaped::Timeout, _)) => {
            platform::klog(&format!("psshd: builtin timeout cmd={}", cmd))
        }
        Err(platform::child::SpawnError::SystemServiceLoaded) => {
            platform::klog(&format!("psshd: builtin refused cmd={}: system service loaded", cmd));
            let msg = format!(
                "{}: refused: reboot loaded libSceSystemService; restart psshd\n",
                cmd
            );
            send_out(session, channel, 0, onlcr, msg.into_bytes());
        }
        Err(e) => {
            // Not started, or output lost (#41.5): tell the client why on
            // stderr, never an exit with silently missing output.
            platform::klog(&format!("psshd: builtin spawn failed cmd={}: {:?}", cmd, e));
            let msg = format!("psshd: {}: {}\n", cmd, e);
            send_out(session, channel, EXT_STDERR, onlcr, msg.into_bytes());
        }
    }
    log_fds("reap");
    status
}

// ITEM-160: an exec request for a builtin whose output never ends (`cat
// /dev/klog`, platform::child::output_limit) is not run through
// run_command: that runs inline in the handler, and russh sends the data
// it queues only once the handler returns, so an endless read would send
// nothing and block the session. It runs from its own task instead,
// relaying each chunk at once, with no time cap, until the client closes the channel or drops the connection (both
// set the ExecIo's `kill`), a pty Ctrl-C arrives, or psshd stands down.
// Output goes through the kept Channel<Msg>'s writer, which waits for the
// client's window: a client that stops reading stalls the stream (the
// runner's queue fills and it waits, still reading `stop`) instead of
// growing russh's unbounded pending buffer, as Handle::data would. The
// channel's read half is drained by its own task (docs/sftp.md "The window
// rule"). `None` for every other line, and when there is no kept channel
// (dropped after PENDING_MSGS_MAX messages): run_command then runs it
// with its 10 s cap.
fn start_builtin_stream(
    line: &str,
    channel: ChannelId,
    kept: &mut Option<Channel<Msg>>,
    session: &mut Session,
    onlcr: bool,
) -> Option<ExecIo> {
    let (cmd, args) = platform::builtins::split_command(line)?;
    if platform::builtins::lookup_parent(cmd).is_some()
        || platform::child::output_limit(cmd, &args) != platform::child::OutputLimit::UntilStopped
    {
        return None;
    }
    let builtin = platform::builtins::lookup(cmd)?;
    let Some(chan) = kept.take() else {
        platform::klog(&format!(
            "psshd: chan={} cmd={} not streamed: channel handle already dropped; 10 s cap",
            channel, cmd
        ));
        return None;
    };
    let kill = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let pending_signal = Arc::new(AtomicI32::new(0));
    let job = BuiltinStream {
        builtin,
        cmd: cmd.to_string(),
        args: args.iter().map(|a| a.to_string()).collect(),
        channel,
        onlcr,
        kill: Arc::clone(&kill),
        signal: Arc::clone(&pending_signal),
        done: SetOnDrop(Arc::clone(&done)),
    };
    let (mut read, write) = chan.split();
    // Drain the read half so russh's session loop never waits on this
    // channel's queue (client data, EOF, close: awaited sends in russh).
    tokio::spawn(async move { while read.wait().await.is_some() {} });
    let out: Writer = Box::pin(write.make_writer());
    tokio::spawn(stream_builtin(job, out, session.handle()));
    Some(ExecIo {
        stdin: None,
        kill,
        done,
        pending_signal,
        onlcr: Arc::new(AtomicBool::new(onlcr)),
        resize: None,
    })
}

// What stream_builtin needs: the builtin and its words, the channel, and
// the ExecIo flags it shares with the handler.
struct BuiltinStream {
    builtin: platform::builtins::BuiltinFn,
    cmd: String,
    args: Vec<String>,
    channel: ChannelId,
    onlcr: bool,
    kill: Arc<AtomicBool>,
    signal: Arc<AtomicI32>,
    done: SetOnDrop,
}

// stream_builtin's stdout: the kept channel's window-aware writer.
type Writer = std::pin::Pin<Box<dyn tokio::io::AsyncWrite + Send>>;

// Resolves once `stop()` holds (polled every KILL_POLL).
async fn until(stop: impl Fn() -> bool) {
    while !stop() {
        tokio::time::sleep(KILL_POLL).await;
    }
}

async fn stream_builtin(job: BuiltinStream, mut out: Writer, handle: Handle) {
    let BuiltinStream { builtin, cmd, args, channel, onlcr, kill, signal, done } = job;
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(CHUNK_QUEUE);
    let (k, sig) = (Arc::clone(&kill), Arc::clone(&signal));
    // Counted as a live waiter until the child is reaped, so a stand-down
    // waits (up to STANDDOWN_REAP) for this runner's kill instead of
    // exiting with the `cat` child still running (#47's rule).
    let guard = WaiterGuard::new();
    let runner = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let stop = || {
            k.load(Ordering::SeqCst)
                || sig.load(Ordering::SeqCst) == libc::SIGINT
                || STAND_DOWN.load(Ordering::SeqCst)
        };
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        platform::child::run_builtin_limited(
            builtin,
            &argv,
            platform::child::OutputLimit::UntilStopped,
            // try_send, never blocking_send: with a client that stopped
            // reading, the queue stays full and `stop` must still be read.
            &mut |chunk: &[u8]| {
                let mut msg = chunk.to_vec();
                loop {
                    match tx.try_send(msg) {
                        Ok(()) => return true,
                        Err(mpsc::error::TrySendError::Closed(_)) => return false,
                        Err(mpsc::error::TrySendError::Full(m)) => {
                            if stop() {
                                return false;
                            }
                            msg = m;
                            std::thread::sleep(KILL_POLL);
                        }
                    }
                }
            },
            &|| stop() || tx.is_closed(),
        )
    });

    let mut sent = 0usize;
    while let Some(chunk) = rx.recv().await {
        sent += chunk.len();
        let chunk = terminal::map_output(onlcr, chunk);
        // A send that fails (session gone), or one still waiting on the
        // window when the channel closes, ends the relay; dropping `rx`
        // stops the runner.
        // The same stop as the runner's: a relay parked on a full window
        // must still end on close, Ctrl-C or stand-down.
        let ok = tokio::select! {
            r = tokio::io::AsyncWriteExt::write_all(&mut out, &chunk) => r.is_ok(),
            _ = until(|| {
                kill.load(Ordering::SeqCst)
                    || signal.load(Ordering::SeqCst) == libc::SIGINT
                    || STAND_DOWN.load(Ordering::SeqCst)
            }) => false,
        };
        if !ok {
            break;
        }
    }
    drop(rx);

    let status = match runner.await {
        Ok(result) => {
            match &result {
                Ok((reaped, bytes)) => platform::klog(&format!(
                    "psshd: builtin stream ended cmd={} how={:?} bytes={} sent={}",
                    cmd, reaped, bytes, sent
                )),
                Err(e) => {
                    platform::klog(&format!("psshd: builtin spawn failed cmd={}: {:?}", cmd, e));
                    let msg = format!("psshd: {}: {}\n", cmd, e);
                    let _ = handle
                        .extended_data(channel, EXT_STDERR, terminal::map_output(onlcr, msg.into_bytes()))
                        .await;
                }
            }
            platform::child::exit_code(&result)
        }
        Err(e) => {
            platform::klog(&format!("psshd: builtin runner failed cmd={}: {}", cmd, e));
            126
        }
    };
    log_fds("reap");
    // A pty Ctrl-C ends the stream as SIGINT would end `cat`.
    let exit = if signal.load(Ordering::SeqCst) == libc::SIGINT {
        SshExit::Signal("INT")
    } else {
        SshExit::Status(status)
    };
    drop(out);
    end_exec(&handle, channel, exit).await;
    drop(done);
}

// Run a parent-side builtin (`reboot`, platform::builtins::PARENT_BUILTINS)
// in this process on a blocking thread, not in a child, then send its
// output and return its status. 126 if the runner itself failed.
async fn run_parent_builtin(
    builtin: platform::builtins::BuiltinFn,
    cmd: &str,
    args: &[&str],
    channel: ChannelId,
    session: &mut Session,
    onlcr: bool,
) -> u32 {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let job = tokio::task::spawn_blocking(move || {
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let mut out = Vec::new();
        let code = builtin(&mut out, &argv);
        (code, out)
    });
    let (code, out) = match job.await {
        Ok(r) => r,
        Err(e) => {
            platform::klog(&format!("psshd: builtin runner failed cmd={}: {}", cmd, e));
            return 126;
        }
    };
    platform::klog(&format!(
        "psshd: parent builtin cmd={} exit={} bytes={}",
        cmd,
        code,
        out.len()
    ));
    if !out.is_empty() {
        send_out(session, channel, 0, onlcr, out);
    }
    code.clamp(0, 255) as u32
}

// klog this process's open-descriptor count (#4.9), tagged with where it
// was sampled. Compare the same tag across sessions: a count that keeps
// rising is a leak.
fn log_fds(at: &str) {
    platform::klog(&format!("psshd: fds={} at={}", platform::open_fd_count(), at));
}

// End the channel with `status`: exit-status first (the OpenSSH client
// reports -1 / exits 255 without it), then EOF and close. russh holds EOF
// and close back until queued stdout has been sent, so they cannot
// truncate the output.
fn finish(channel: ChannelId, status: u32, session: &mut Session) -> Result<(), russh::Error> {
    session.exit_status_request(channel, status)?;
    session.eof(channel)?;
    let r = session.close(channel);
    log_fds("close");
    r
}

// Start a shell child -- `$SHELL -c '<cmd>'` for an exec request (#37.1)
// or `$SHELL -l` for a shell request (#37.2), built by the caller from
// psshd::exec -- and hand the channel to a relay task. Returns the
// stdin/kill handles the handler keeps, or the status to finish with if
// the command could not be built (NUL byte) or child processes are
// refused.
// `onlcr` (#24.3): the PTY's ONLCR flag at start, false without a PTY.
// `control` (#131.3): the parent side of #107.3's control descriptor
// `MyHandler::attach_terminal` wired into `command`'s env/extra_fds,
// `None` without a pty-req (or if the descriptor itself could not be
// made) -- moved into `relay_exec`, which owns the rest of its lifetime.
// `term` (#131.5): the session's shared `Terminal`, `Some` whenever
// `self.term` is (independent of `control` -- the caller's own
// `self.term.clone()`, not `ControlChannel::term`, since a degraded
// pty-req session can have a `Terminal` with no control descriptor at
// all, per #131.4's handoff note in docs/records/emulated-pty-107.md).
// `relay_exec` restores it to the session's `pty-req` modes on every
// exit path of the foreground child.
fn start_shell_exec(
    command: Result<process::Command, std::ffi::NulError>,
    channel: ChannelId,
    session: &mut Session,
    onlcr: bool,
    control: Option<ControlChannel>,
    term: Option<Arc<Mutex<Terminal>>>,
) -> Result<ExecIo, u32> {
    // ITEM-042: no pre-check against `system_service_loaded` here. The
    // check was a check-then-act race with `reboot`: a load that landed
    // between it and the fork inside `process::spawn` would have been
    // missed. The shared spawn gate (`child::try_spawn_guard`, held
    // inside `process::spawn`) reads the flag under `SPAWN_LOCK` and
    // refuses the fork atomically; `relay_exec` recognizes that specific
    // `io::Error` and ends the channel with the same user-facing message
    // and exit 126 this function used to produce.
    let command = match command {
        Ok(c) => c,
        Err(_) => {
            // #131.3: unreachable with a live `control` today --
            // `MyHandler::attach_terminal` already closes both of its fds
            // on its own NUL failure -- but close it here too rather than
            // leak if that invariant ever changes.
            if let Some(ctrl) = control {
                unsafe {
                    libc::close(ctrl.fd);
                    libc::close(ctrl.child_fd);
                }
            }
            platform::klog(&format!("psshd: exec refused chan={}: NUL in command", channel));
            let msg = "psshd: command contains a NUL byte\n";
            send_out(session, channel, EXT_STDERR, onlcr, msg.as_bytes().to_vec());
            return Err(126);
        }
    };
    let (stdin_tx, stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let kill = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));
    let pending_signal = Arc::new(AtomicI32::new(0));
    let onlcr = Arc::new(AtomicBool::new(onlcr));
    // #131.4: the resize-push channel only has a reader when a control
    // channel is actually wired (`control_channel_loop` is the only
    // place that drains it); without one, `ExecIo::resize` stays `None`
    // and `window_change_request` skips the send.
    let (resize_tx, resize_rx) = if control.is_some() {
        let (tx, rx) = mpsc::unbounded_channel::<(u32, u32)>();
        (Some(tx), Some(rx))
    } else {
        (None, None)
    };
    tokio::spawn(relay_exec(
        session.handle(),
        channel,
        command,
        stdin_rx,
        Arc::clone(&kill),
        SetOnDrop(Arc::clone(&done)),
        Arc::clone(&pending_signal),
        Arc::clone(&onlcr),
        control,
        resize_rx,
        term,
    ));
    Ok(ExecIo {
        stdin: Some(stdin_tx),
        kill,
        done,
        pending_signal,
        onlcr,
        resize: resize_tx,
    })
}

// Run one shell child (`-c` or `-l`) and relay it over `channel` (#37.1). Every
// blocking step (spawn, pipe reads and writes, waitpid) runs on tokio's
// blocking pool, so the current_thread runtime keeps serving other
// sessions. Ends the channel with the child's status, EOF and close.
// #24.3: `pending_signal` asks the waiter to send the direct child a
// signal (SIGINT from Ctrl-C, or SIGWINCH from a `window-change`,
// #131.4); `onlcr` (false without a PTY) maps the child's stdout/stderr
// and psshd's own error lines, except once `control` is `Some` (#131.3):
// the child's own mode requests can change ONLCR too, so each chunk reads
// the shared `Terminal`'s live value instead of this snapshot (`onlcr`
// is still used for the handful of pre-spawn-result error messages
// below, before that shared state would even apply). `resize_rx`
// (#131.4) is the receiving end of `ExecIo::resize`'s push channel,
// `Some` exactly when `control` is `Some` (`start_shell_exec` creates
// both together) -- handed to `control_channel_loop` below, which is the
// task that actually owns the control descriptor's write side.
// #131.5: `term` is the session's shared `Terminal` (`Some` whenever
// `self.term` is, regardless of whether `control` wired a descriptor --
// see `start_shell_exec`'s own doc). Once the waiter ends, by any of its
// three outcomes (a clean reap, a wait error, or a failed/panicked
// waiter task -- see the `match waiter.await` below), `relay_exec` puts
// the session's modes back to their `pty-req` baseline through #131.1's
// `Terminal::restore_modes` (the automatic `stty sane`), unconditionally
// and before any of the status is reported to the channel -- a crashed
// child (including the console's "crash reaps as exit 0" convention,
// already folded into `ExitStatus::Crashed` by `process::decode`) is
// restored exactly like a clean exit, since the waiter does not
// distinguish them past that point.
#[allow(clippy::too_many_arguments)]
async fn relay_exec(
    handle: Handle,
    channel: ChannelId,
    command: process::Command,
    stdin_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    kill: Arc<AtomicBool>,
    _done: SetOnDrop,
    pending_signal: Arc<AtomicI32>,
    onlcr: Arc<AtomicBool>,
    control: Option<ControlChannel>,
    resize_rx: Option<mpsc::UnboundedReceiver<(u32, u32)>>,
    term: Option<Arc<Mutex<Terminal>>>,
) {
    let shell = command.path.display().to_string();
    let spawned =
        tokio::task::spawn_blocking(move || process::spawn(&command, process::Stdio::piped()))
            .await;
    // #131.3: the child's own copy of the control descriptor (if any) was
    // taken as a dup2 duplicate inside `spawn` regardless of outcome (or
    // `spawn` never reached that step, if it failed earlier) -- psshd's
    // own copy of that fd number has no further use either way; close it
    // now so the child process's own exit is the only remaining peer,
    // which the control task's EOF depends on (`ControlChannel::
    // child_fd`'s doc).
    if let Some(ctrl) = &control {
        unsafe { libc::close(ctrl.child_fd) };
    }
    let mut child = match spawned {
        Ok(Ok(c)) => c,
        Ok(Err(e)) if platform::child::is_system_service_loaded_err(&e) => {
            if let Some(ctrl) = &control {
                unsafe { libc::close(ctrl.fd) };
            }
            // ITEM-042: the shared spawn gate refused because `reboot`
            // loaded `libSceSystemService` in this process. Match the
            // wording and 126 the old `start_shell_exec` pre-check used.
            platform::klog("psshd: exec refused: system service loaded");
            let msg = "psshd: refused: reboot loaded libSceSystemService; restart psshd\n";
            let msg = terminal::map_output(onlcr.load(Ordering::SeqCst), msg.as_bytes().to_vec());
            let _ = handle.extended_data(channel, EXT_STDERR, msg).await;
            end_exec(&handle, channel, SshExit::Status(126)).await;
            return;
        }
        Ok(Err(e)) => {
            if let Some(ctrl) = &control {
                unsafe { libc::close(ctrl.fd) };
            }
            platform::klog(&format!("psshd: exec spawn failed shell={}: {}", shell, e));
            let msg = format!("psshd: cannot start {}: {}\n", shell, e);
            let msg = terminal::map_output(onlcr.load(Ordering::SeqCst), msg.into_bytes());
            let _ = handle.extended_data(channel, EXT_STDERR, msg).await;
            end_exec(&handle, channel, SshExit::Status(126)).await;
            return;
        }
        Err(e) => {
            if let Some(ctrl) = &control {
                unsafe { libc::close(ctrl.fd) };
            }
            platform::klog(&format!("psshd: exec spawn runner failed shell={}: {}", shell, e));
            end_exec(&handle, channel, SshExit::Status(126)).await;
            return;
        }
    };
    let pid = child.pid();
    platform::klog(&format!("psshd: exec start chan={} shell={} pid={}", channel, shell, pid));

    let writer = tokio::spawn(write_stdin(child.stdin.take(), stdin_rx));

    // Both readers feed one queue tagged with the SSH extended-data type
    // (0 = plain data); it closes once both pipes reach EOF, or once the
    // child is reaped after a kill (channel close or connection drop):
    // a grandchild may still hold the write ends, and only the direct
    // child was killed (#41.6 F3).
    let reaped = Arc::new(AtomicBool::new(false));
    let (tx, mut rx) = mpsc::channel::<(u32, Vec<u8>)>(CHUNK_QUEUE);
    let mut readers = Vec::new();
    for (ext, pipe) in [(0, child.stdout.take()), (EXT_STDERR, child.stderr.take())] {
        if let Some(f) = pipe {
            let tx = tx.clone();
            let stop = (Arc::clone(&kill), Arc::clone(&reaped));
            readers.push(tokio::task::spawn_blocking(move || read_pipe(f, ext, tx, stop)));
        }
    }
    drop(tx);

    // #131.3: the control descriptor's own reader/responder, alongside
    // the stdout/stderr readers above -- same stop condition and the
    // same "ends on EOF, kill&&reaped is only the hung-process backstop"
    // shape (#41.6 F3), but its own small blocking task: its payload is
    // framed `ptyctl::Message` traffic, not raw passthrough bytes, so it
    // does not fit the `(ext, chunk)` queue the output readers share.
    // `shared_term` is a second clone kept here (not moved into the
    // control task) so the main relay loop below can read the live
    // ONLCR flag the control task may just have changed.
    let shared_term = control.as_ref().map(|ctrl| Arc::clone(&ctrl.term));
    // #131.3 review (ask-claude --diff, point 2): stop on `reaped` alone,
    // not `kill && reaped` like the stdout/stderr readers above. Those
    // readers must outlast a killed-but-not-yet-reaped child because a
    // grandchild can still hold the pipe write ends open; the control
    // descriptor has no such use once the foreground child is reaped --
    // control traffic after that point has no Terminal-affecting child
    // left to answer for. Using the readers' own `kill && reaped` here
    // would let a background process that inherited fd 4 (any child's
    // grandchild, the same way one can inherit stdout/stderr) pin this
    // task, and therefore `control_task.await` below, open indefinitely.
    // #131.4: `resize_rx` is `Some` exactly when `control` is (both built
    // together in `start_shell_exec`), so `zip` carries it into the same
    // task that owns the fd rather than needing an `unwrap`.
    let control_task = control.zip(resize_rx).map(|(ctrl, resize_rx)| {
        let reaped = Arc::clone(&reaped);
        let pending_signal = Arc::clone(&pending_signal);
        tokio::task::spawn_blocking(move || {
            control_channel_loop(ctrl.fd, ctrl.term, channel, reaped, resize_rx, pending_signal)
        })
    });

    let guard = WaiterGuard::new();
    let waiter = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        let r = wait_or_kill(child, Arc::clone(&kill), pending_signal);
        reaped.store(true, Ordering::SeqCst);
        // ITEM-073: on a wait error (e.g. the fork server died mid-command),
        // an orphaned forked child's grandchildren can keep the stdout/stderr
        // pipe write ends alive, which pins `read_pipe`'s `drain_until` until
        // ssh keepalive eventually fires (observed ~30 s live, 65.5 Run 1
        // step 6). Setting `kill` here lets the readers' `kill && reaped`
        // stop condition fire within one KILL_POLL tick so `relay_exec`
        // closes the channel promptly.
        if r.is_err() {
            kill.store(true, Ordering::SeqCst);
        }
        r
    });

    let mut sent = 0usize;
    while let Some((ext, chunk)) = rx.recv().await {
        sent += chunk.len();
        // #131.3: with a control channel, the live Terminal (which the
        // control task may have just updated) is authoritative; without
        // one, fall back to the snapshot flag (never changes: there is
        // no mode-request source to change it).
        let onlcr_now = match &shared_term {
            Some(t) => t.lock().unwrap_or_else(|e| e.into_inner()).modes().onlcr,
            None => onlcr.load(Ordering::SeqCst),
        };
        let chunk = terminal::map_output(onlcr_now, chunk);
        // A failed send means the session is gone; keep draining so the
        // child never blocks on a full pipe and can still be reaped.
        let _ = if ext == 0 {
            handle.data(channel, chunk).await
        } else {
            handle.extended_data(channel, ext, chunk).await
        };
    }

    let status = match waiter.await {
        Ok(Ok(st)) => st,
        Ok(Err(e)) => {
            platform::klog(&format!("psshd: exec wait failed pid={}: {}", pid, e));
            ExitStatus::Crashed
        }
        Err(e) => {
            platform::klog(&format!("psshd: exec waiter failed pid={}: {}", pid, e));
            ExitStatus::Crashed
        }
    };
    writer.abort();
    // #131.3: join the control task (it closes its own fd on every exit
    // path -- `control_channel_loop`'s own doc); it normally ends at or
    // before this point, on the control descriptor's own EOF once the
    // child process exits.
    if let Some(task) = control_task {
        let _ = task.await;
    }
    // #131.5: the foreground child has now exited by every one of the
    // waiter's three outcomes above -- a clean reap (`Ok(Ok(st))`, `st`
    // possibly `ExitStatus::Crashed` itself via the console's "crash
    // reaps as exit 0" convention, `process::decode`'s `raw == 0` row),
    // a wait error (`Ok(Err(e))`), or the waiter task itself failing or
    // panicking (`Err(e)`) -- so restore the session's `pty-req` modes
    // unconditionally here (the automatic `stty sane`, #131.1's
    // `restore_modes`), before `status` is ever reported to the channel.
    // `term` is `Some` independent of `control` (`start_shell_exec`'s own
    // doc): a pty-req session whose control descriptor itself failed to
    // build still has a live `Terminal` whose modes need restoring.
    // Deliberately placed AFTER the control task is joined above, not
    // right after `status` is computed: `control_channel_loop` only
    // checks its own `reaped`-based stop condition "before every read and
    // at least once per tick" (that function's own doc), so a `TermiosSet`
    // chunk already read off the wire before `reaped` became true could
    // otherwise still apply `set_modes` on a different OS thread
    // concurrently with, or even after, a restore issued immediately on
    // this task -- undoing it (ask-claude --diff review, 2026-12-04:
    // found real, fixed by reordering). Joining the control task first
    // guarantees every mutation it can make has already happened, so this
    // restore is provably the last write to the Terminal's modes.
    if let Some(t) = &term {
        let restored = t.lock().unwrap_or_else(|e| e.into_inner()).restore_modes();
        platform::klog(&format!(
            "psshd: exec restore chan={} icanon={} echo={} isig={} icrnl={} onlcr={}",
            channel, restored.icanon, restored.echo, restored.isig, restored.icrnl, restored.onlcr
        ));
    }
    // The queue closed, so both readers have returned. A read error means
    // output may be lost: report it on stderr with 126, never as the
    // child's (possibly 0) status (#41.5).
    let mut read_err = None;
    for r in readers {
        if let Ok(Some(e)) = r.await {
            read_err.get_or_insert(e);
        }
    }
    platform::klog(&format!(
        "psshd: exec done chan={} pid={} status={:?} bytes={} read_err={:?}",
        channel, pid, status, sent, read_err
    ));
    log_fds("reap");
    if let Some(e) = read_err {
        let msg = format!("psshd: output lost: reading {}'s output failed: {}\n", shell, e);
        let msg = terminal::map_output(onlcr.load(Ordering::SeqCst), msg.into_bytes());
        let _ = handle.extended_data(channel, EXT_STDERR, msg).await;
        end_exec(&handle, channel, SshExit::Status(126)).await;
        return;
    }
    end_exec(&handle, channel, exec::ssh_exit(status)).await;
}

// Copy client stdin to the child until the client's EOF (the sender is
// dropped) or a write error (the child closed its end); dropping the
// File closes the child's stdin. Each write runs on the blocking pool.
async fn write_stdin(stdin: Option<File>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>) {
    let Some(mut f) = stdin else { return };
    while let Some(buf) = rx.recv().await {
        let res = tokio::task::spawn_blocking(move || {
            let r = f.write_all(&buf);
            (f, r)
        })
        .await;
        match res {
            Ok((back, Ok(()))) => f = back,
            _ => return,
        }
    }
}

// Blocking: read `f` (a child stdout/stderr pipe) to EOF, sending each
// chunk tagged with `ext`. Once the receiver is gone, keep reading and
// discard, so the child is never blocked on a full pipe. Stops early once
// both flags in `stop` (kill, reaped) are set: the client is gone and the
// child is dead, but a grandchild may still hold the write end, which
// would pin this read end forever (#41.6 F3). Dropping `f` closes it.
// Returns the read error that ended it, if any (output may be lost, #41.5).
fn read_pipe(
    f: File,
    ext: u32,
    tx: mpsc::Sender<(u32, Vec<u8>)>,
    stop: (Arc<AtomicBool>, Arc<AtomicBool>),
) -> Option<std::io::Error> {
    let (kill, reaped) = stop;
    let end = process::drain_until(
        f.as_raw_fd(),
        KILL_POLL,
        || kill.load(Ordering::SeqCst) && reaped.load(Ordering::SeqCst),
        |chunk| {
            let _ = tx.blocking_send((ext, chunk.to_vec()));
        },
    );
    match end {
        process::DrainEnd::Eof => None,
        process::DrainEnd::Stopped => {
            platform::klog(&format!("psshd: exec drain stopped ext={} (writer still open)", ext));
            None
        }
        process::DrainEnd::Failed(e) => Some(e),
    }
}

// ITEM-131 #131.3/#131.4: the control descriptor for one pty-req child
// (#107.3's transport). Blocking, like `read_pipe` above
// (`process::drain_until`'s same poll loop), but decodes framed
// `ptyctl::Message`s instead of passing raw bytes through: applies mode
// requests to `term` (#131.1's API) and answers queries per
// `docs/terminal.md` "Emulated PTY (#107)" design call (e), klogging
// every mode change. Closes `fd` on every exit path -- the caller
// (`relay_exec`) handed over sole ownership of it. Stops on `reaped`
// alone (not the readers' `kill && reaped`): see `relay_exec`'s own
// comment at the `control_task` call site for why.
//
// #131.4: this task is also the only writer that may push a
// server-initiated message (`ResizeNotify`, design call (f)) -- the
// connection's own task (`window_change_request`) cannot write `fd`
// itself without risking two encoded messages interleaving on the wire,
// so it hands the new size across through `resize_rx` instead. The
// `stop` closure below -- already called by `drain_until` "before every
// read and at least once per tick" (`drain_until`'s own doc) -- is the
// natural place to drain and forward it: same one-`KILL_POLL`-tick
// latency bound `wait_or_kill`'s SIGINT path already has, no new thread.
// Coalesced to the newest pending size (not one write per event) so a
// burst of resizes (a dragged window edge) sends one message, not many.
//
// #151.3: this task also claims the SIGWINCH (`pending_signal`), and only
// AFTER the `ResizeNotify` write, so the new size is already in the
// child's socket buffer when the signal lands. The shim answers
// `TIOCGWINSZ` from those buffered pushes alone (`src/platform/pty/
// ioctl.rs`), and crossterm reads the size the instant SIGWINCH wakes it;
// with the signal claimed by `window_change_request` itself, the
// `wait_or_kill` tick could send it before this tick wrote the size, and
// vi redrew at the old size on the console (`docs/records/
// vi-editor-150.md` "Console run with #151", 151.3).
fn control_channel_loop(
    fd: libc::c_int,
    term: Arc<Mutex<Terminal>>,
    channel: ChannelId,
    reaped: Arc<AtomicBool>,
    mut resize_rx: mpsc::UnboundedReceiver<(u32, u32)>,
    pending_signal: Arc<AtomicI32>,
) {
    let mut buf: Vec<u8> = Vec::new();
    // Set the moment a `Decoded::Error` is seen (ptyctl's own documented
    // contract: no resync, fatal for the connection), so the `stop`
    // closure below ends the drain on its very next check --
    // `drain_until` checks `stop()` before every poll/read, so this
    // takes effect within the same call. #131.3 review (ask-claude
    // --diff, point 1): the earlier version closed `fd` from inside
    // `on_chunk` instead, racing `drain_until`'s next `poll()` against
    // the fd number being reused by an unrelated thread before that
    // poll ran. A `Cell` (not an `AtomicBool`) is enough: `on_chunk` and
    // `stop` are two closures `drain_until` calls in turn on this same
    // thread, never concurrently.
    let bad = Cell::new(false);
    let end = process::drain_until(
        fd,
        KILL_POLL,
        || {
            let mut latest = None;
            while let Ok(size) = resize_rx.try_recv() {
                latest = Some(size);
            }
            let stop = bad.get() || reaped.load(Ordering::SeqCst);
            // A reaped child has no Terminal-affecting use for the
            // control descriptor left (same reasoning as this task's
            // own `reaped`-only stop condition above); skip the write
            // rather than log a write failure against an fd about to
            // close anyway.
            if let Some((cols, rows)) = latest {
                if !reaped.load(Ordering::SeqCst) {
                    if !bad.get() {
                        let mut out = Vec::new();
                        ptyctl::encode(ptyctl::Message::ResizeNotify { cols, rows }, &mut out);
                        write_control(fd, &out, channel);
                        platform::klog(&format!(
                            "psshd: resize-notify chan={} cols={} rows={}",
                            channel, cols, rows
                        ));
                    }
                    // After the write (see this fn's doc); only an empty
                    // slot, as before: a pending Ctrl-C wins.
                    let _ = pending_signal.compare_exchange(
                        0,
                        libc::SIGWINCH,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
            stop
        },
        |chunk| {
            if bad.get() {
                return;
            }
            buf.extend_from_slice(chunk);
            loop {
                match ptyctl::decode(&buf) {
                    ptyctl::Decoded::Incomplete => break,
                    ptyctl::Decoded::Message(msg, consumed) => {
                        buf.drain(..consumed);
                        handle_control_message(fd, &term, channel, msg);
                    }
                    ptyctl::Decoded::Error(e) => {
                        platform::klog(&format!(
                            "psshd: control garbled chan={} err={:?}, closing",
                            channel, e
                        ));
                        bad.set(true);
                        break;
                    }
                }
            }
        },
    );
    // #214: the `stop` closure above no longer runs, but `resize_rx` would
    // live to the end of this function and keep accepting sends, so a
    // window-change in that gap would count as handed over and nobody would
    // claim its SIGWINCH.
    psshd::resize::claim_late_resize(&mut resize_rx, &reaped, &pending_signal);
    match end {
        process::DrainEnd::Eof => {}
        process::DrainEnd::Stopped if bad.get() => {}
        process::DrainEnd::Stopped => {
            platform::klog(&format!("psshd: control stopped chan={} (child reaped)", channel));
        }
        process::DrainEnd::Failed(e) => {
            platform::klog(&format!("psshd: control read failed chan={}: {}", channel, e));
        }
    }
    unsafe { libc::close(fd) };
}

// #131.3: apply or answer one message read off the control descriptor.
// `fd` is used only to write the reply/ack `ptyctl::encode` builds
// (a small allocation on this write side only -- `ptyctl::decode`'s own
// no-allocation rule is about the decode path alone, per its module
// doc).
fn handle_control_message(fd: libc::c_int, term: &Mutex<Terminal>, channel: ChannelId, msg: ptyctl::Message) {
    match msg {
        ptyctl::Message::TermiosGet => {
            let modes = *term.lock().unwrap_or_else(|e| e.into_inner()).modes();
            let mut buf = Vec::new();
            ptyctl::encode(ptyctl::Message::TermiosReply(modes), &mut buf);
            write_control(fd, &buf, channel);
        }
        ptyctl::Message::TermiosSet { modes, discard_input } => {
            term.lock().unwrap_or_else(|e| e.into_inner()).set_modes(modes);
            platform::klog(&format!(
                "psshd: control tcsetattr chan={} icanon={} echo={} isig={} icrnl={} onlcr={} discard_input={}",
                channel, modes.icanon, modes.echo, modes.isig, modes.icrnl, modes.onlcr, discard_input
            ));
            if discard_input {
                // #131.1's own recorded gap (docs/records/emulated-pty-
                // 107.md "131.1 Terminal mode-change API"): `Terminal`
                // has no public way to clear its pending line-mode edit
                // buffer from outside its own module, so TCSAFLUSH's
                // "discard pending input" half is not applied here --
                // `set_modes` above still takes effect. Not fixed in
                // this row's files (main.rs/ptyctl.rs only); recorded
                // again in docs/records/emulated-pty-107.md.
                platform::klog(&format!(
                    "psshd: control tcsetattr chan={} discard_input requested but not applied (ITEM-131 gap)",
                    channel
                ));
            }
            let mut buf = Vec::new();
            ptyctl::encode(ptyctl::Message::Ack, &mut buf);
            write_control(fd, &buf, channel);
        }
        ptyctl::Message::WinsizeGet => {
            let (cols, rows) = {
                let t = term.lock().unwrap_or_else(|e| e.into_inner());
                (t.cols(), t.rows())
            };
            let mut buf = Vec::new();
            ptyctl::encode(ptyctl::Message::WinsizeReply { cols, rows }, &mut buf);
            write_control(fd, &buf, channel);
        }
        ptyctl::Message::WinsizeSet { cols, rows } => {
            term.lock().unwrap_or_else(|e| e.into_inner()).resize(cols, rows);
            platform::klog(&format!(
                "psshd: control tiocswinsz chan={} cols={} rows={}",
                channel, cols, rows
            ));
            let mut buf = Vec::new();
            ptyctl::encode(ptyctl::Message::Ack, &mut buf);
            write_control(fd, &buf, channel);
        }
        // TermiosReply/WinsizeReply/Ack/ResizeNotify are psshd -> shim
        // only (`docs/terminal.md` "Emulated PTY (#107)" design calls
        // (e)/(f)); the shim never sends them upstream. Not a decode
        // error (the tag is real), just a protocol misuse from this
        // direction -- klog and otherwise ignore.
        other => {
            platform::klog(&format!(
                "psshd: control unexpected chan={} msg={:?}",
                channel, other
            ));
        }
    }
}

// #131.3: a blocking write of one encoded control reply/ack, retrying on
// EINTR (the same retry shape as `process::probe_pipe`'s write half). A
// failed write only logs: the control channel is best-effort from
// psshd's side, same as every other error path in this file that
// degrades rather than tearing down the whole exec.
fn write_control(fd: libc::c_int, buf: &[u8], channel: ChannelId) {
    let mut off = 0;
    while off < buf.len() {
        // SAFETY: `buf[off..]` is a live, readable slice for its length.
        let n = unsafe {
            libc::write(fd, buf[off..].as_ptr() as *const libc::c_void, buf.len() - off)
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            platform::klog(&format!("psshd: control write failed chan={}: {}", channel, e));
            return;
        }
        off += n as usize;
    }
}

// Blocking: wait for the child, SIGKILLing it once `kill` is set (channel
// closed or connection dropped before the child exited). #24.3/#131.4: a
// nonzero `pending_signal` (a PTY's Ctrl-C -> SIGINT, or a `window-change`
// -> SIGWINCH) is swapped back to 0 and sent instead, and the wait goes on
// (psshd::exec::waiter_signal).
fn wait_or_kill(
    mut child: process::Child,
    kill: Arc<AtomicBool>,
    pending_signal: Arc<AtomicI32>,
) -> std::io::Result<ExitStatus> {
    let mut killed = false;
    loop {
        let kill_requested = kill.load(Ordering::SeqCst) || STAND_DOWN.load(Ordering::SeqCst);
        let sig = match pending_signal.swap(0, Ordering::SeqCst) {
            0 => None,
            s => Some(s),
        };
        match exec::waiter_signal(kill_requested, killed, sig) {
            exec::WaiterSignal::Kill => {
                killed = true;
                platform::klog(&format!("psshd: exec kill pid={}", child.pid()));
                if let Err(e) = child.kill(libc::SIGKILL) {
                    platform::klog(&format!("psshd: exec kill failed pid={}: {}", child.pid(), e));
                }
            }
            exec::WaiterSignal::Signal(sig) => {
                let name = exec::signal_name(sig)
                    .map(str::to_string)
                    .unwrap_or_else(|| sig.to_string());
                platform::klog(&format!("psshd: exec signal pid={} sig={}", child.pid(), name));
                if let Err(e) = child.kill(sig) {
                    platform::klog(&format!(
                        "psshd: exec signal failed pid={} sig={}: {}",
                        child.pid(),
                        name,
                        e
                    ));
                }
            }
            exec::WaiterSignal::None => {}
        }
        if let Some(st) = child.wait_timeout(KILL_POLL)? {
            return Ok(st);
        }
    }
}

// End an exec channel from the relay task: exit-status or exit-signal,
// then EOF and close. Send errors (session gone) are ignored.
async fn end_exec(handle: &Handle, channel: ChannelId, exit: SshExit) {
    let _ = match exit {
        SshExit::Status(n) => handle.exit_status_request(channel, n).await,
        SshExit::Signal(name) => {
            handle
                .exit_signal_request(channel, ssh_sig(name), false, String::new(), String::new())
                .await
        }
    };
    let _ = handle.eof(channel).await;
    let _ = handle.close(channel).await;
    log_fds("close");
}

// russh's `Sig` for an RFC 4254 name from psshd::exec::signal_name.
fn ssh_sig(name: &str) -> Sig {
    match name {
        "ABRT" => Sig::ABRT,
        "ALRM" => Sig::ALRM,
        "FPE" => Sig::FPE,
        "HUP" => Sig::HUP,
        "ILL" => Sig::ILL,
        "INT" => Sig::INT,
        "KILL" => Sig::KILL,
        "PIPE" => Sig::PIPE,
        "QUIT" => Sig::QUIT,
        "SEGV" => Sig::SEGV,
        "TERM" => Sig::TERM,
        "USR1" => Sig::USR1,
        other => Sig::Custom(other.to_string()),
    }
}

impl Handler for MyHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        // Never log the password itself (CLAUDE.md "Secrets never
        // echoed"). The user string is already plaintext on the wire.
        // Both fields are compared in constant time and combined with a
        // non-short-circuiting `&` so a wrong user and a wrong password
        // cost the same.
        let user_ok = user.as_bytes().ct_eq(self.creds.0.as_bytes());
        let pass_ok = password.as_bytes().ct_eq(self.creds.1.as_slice());
        self.user = Some(user.to_string());
        if bool::from(user_ok & pass_ok) {
            platform::klog(&format!("psshd: auth ok user={}", user));
            self.first_login_done();
            Ok(Auth::Accept)
        } else {
            platform::klog(&format!("psshd: auth reject user={}", user));
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        // russh calls this only after verifying the client's signature
        // with `key` (russh 0.65.2 src/server/encrypted.rs: Verifier::verify
        // before handler.auth_publickey), so the decision is only "is this
        // key listed for the configured user" (ITEM-022). Log the SHA256
        // fingerprint only, never key material.
        let fp = key.public_key.fingerprint(HashAlg::Sha256);
        self.user = Some(user.to_string());
        if platform::authorize(&self.creds.0, &self.authorized_keys, user, key.public_key) {
            platform::klog(&format!(
                "psshd: auth ok user={} method=publickey key={}",
                user, fp
            ));
            self.first_login_done();
            Ok(Auth::Accept)
        } else {
            platform::klog(&format!(
                "psshd: auth reject user={} method=publickey key={}",
                user, fp
            ));
            Ok(reject_auth())
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // #25.3: keep the Channel<Msg> handle until the channel's exec,
        // shell or subsystem request (see MyHandler::pending for why that
        // cannot stall the session). A re-open replaces (drops) an earlier
        // kept handle, as it replaces `self.channel`.
        let id = channel.id();
        self.pending = Some(channel);
        self.pending_msgs = 0;
        self.channel = Some(id);
        platform::klog(&format!(
            "psshd: session open user={} chan={}",
            self.user.as_deref().unwrap_or("?"),
            id
        ));
        reply.accept().await;
        Ok(())
    }

    // #24.3: accept pty-req and keep a psshd-side Terminal for the channel
    // (the console has no kernel PTY). Modes come from russh's list as raw
    // opcodes (psshd::terminal::Modes::from_opcodes). A pty-req after the
    // child started still switches terminal handling on (its output gets
    // the new ONLCR flag) but cannot change that child's env.
    #[allow(clippy::too_many_arguments)]
    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note_pending(channel);
        let modes = Modes::from_opcodes(modes.iter().map(|&(code, value)| (code as u8, value)));
        let t = Terminal::new(term, col_width, row_height, modes);
        platform::klog(&format!(
            "psshd: pty-req chan={} term={:?} cols={} rows={} icanon={} echo={} isig={} onlcr={}",
            channel, term, col_width, row_height, modes.icanon, modes.echo, modes.isig, modes.onlcr
        ));
        if let Some(io) = &self.exec {
            io.onlcr.store(modes.onlcr, Ordering::SeqCst);
            // #131.3 review (ask-claude --diff, point 4): a running
            // child's control channel holds its own `Arc` clone of the
            // Terminal this pty-req is about to replace (captured once,
            // at `attach_terminal` time). Replacing `self.term` here
            // does not reach that clone, so the child's own mode
            // requests would keep landing on the now-orphaned Terminal
            // while this connection's own client-input/echo path moves
            // to the new one. A second pty-req mid-exec is unusual (ssh
            // clients send it once, before shell/exec, RFC 4254 6.2) and
            // not fixed here -- flagged live so a real occurrence is
            // seen rather than silently diverging.
            platform::klog(&format!(
                "psshd: pty-req chan={} replaces Terminal while a child is running; its control channel (if any) keeps the old one",
                channel
            ));
        }
        self.term_name = Some(term.to_owned());
        self.term = Some(Arc::new(Mutex::new(t)));
        session.channel_success(channel)
    }

    // #24.3/#131.4: a window-change resizes the Terminal (klogged) and, per
    // `docs/terminal.md` "Emulated PTY (#107)" design call (f), now also
    // reaches a spawned child two ways: SIGWINCH through the same
    // `Child::kill` path #24.3's Ctrl-C already uses (generalized by
    // #131.4 to carry either signal, `exec::WaiterSignal::Signal`), and
    // the actual new size pushed to the shim as a `ptyctl::
    // Message::ResizeNotify` over #131.3's control descriptor (read by
    // `control_channel_loop`, the task that owns its write side -- this
    // handler runs on the connection's own task, so it hands the size
    // across through `ExecIo::resize` rather than writing the fd
    // directly). Without a pty-req it is ignored, as before; without a
    // running child, or without a wired control channel (no pty-req on
    // this exec, or the descriptor itself could not be made), the
    // Terminal still updates but neither push happens.
    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note_pending(channel);
        if let Some(t) = &self.term {
            t.lock().unwrap_or_else(|e| e.into_inner()).resize(col_width, row_height);
            platform::klog(&format!(
                "psshd: window-change chan={} cols={} rows={}",
                channel, col_width, row_height
            ));
            if let Some(io) = &self.exec {
                // #151.3: with a live control channel, `control_channel_loop`
                // claims the SIGWINCH itself, after it has written the
                // size (its own doc); here only without one (no channel,
                // or its loop already ended and dropped the receiver).
                let handed = io.resize.as_ref().is_some_and(|tx| tx.send((col_width, row_height)).is_ok());
                if !handed {
                    // Only claims an empty slot: never clobbers a pending,
                    // not-yet-delivered Ctrl-C (see `ExecIo::pending_signal`'s
                    // doc).
                    let _ = io.pending_signal.compare_exchange(
                        0,
                        libc::SIGWINCH,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
            }
        }
        Ok(())
    }

    // #24.3: under a PTY, a `signal` request naming INT (RFC 4254 6.9)
    // takes the Ctrl-C path. Other names, and any signal request without a
    // pty-req, are ignored as before.
    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note_pending(channel);
        if self.term.is_none() || !matches!(signal, Sig::INT) {
            return Ok(());
        }
        platform::klog(&format!("psshd: signal INT chan={}", channel));
        if let Some(io) = &self.exec {
            // Always overwrites, same as the Ctrl-C path in `pty_actions`:
            // Ctrl-C must win over a merely-pending SIGWINCH, never the
            // reverse.
            io.pending_signal.store(libc::SIGINT, Ordering::SeqCst);
        } else {
            self.line.clear();
        }
        Ok(())
    }

    // `ssh host` with no command sends a shell request; russh's default
    // handler sends no reply at all. Answer success, then (#37.2) run
    // `$SHELL -l` as one long-lived child through the same relay as exec
    // when a shell file resolves; otherwise line-buffer stdin into the
    // builtin loop from here on (see `data`), exactly as before.
    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // #25.3: a shell channel never reads the Channel<Msg>.
        drop(self.release_pending(channel));
        if self.exec_running(channel) || self.is_sftp(channel) {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        match exec::shell_session(std::env::var_os("SHELL"), |p| p.is_file()) {
            exec::ShellSession::Spawn(shell) => {
                let user = self.user.as_deref().unwrap_or("root");
                let mut control = None;
                let command = exec::shell_l_command(&shell, user)
                    .and_then(|c| self.attach_terminal(c, channel, &mut control));
                match start_shell_exec(
                    command,
                    channel,
                    session,
                    self.onlcr(),
                    control,
                    self.term.clone(),
                ) {
                    Ok(io) => {
                        self.exec = Some(io);
                        Ok(())
                    }
                    Err(status) => {
                        self.closed = true;
                        finish(channel, status, session)
                    }
                }
            }
            exec::ShellSession::LineLoop => {
                self.shell = true;
                Ok(())
            }
        }
    }

    // `ssh host cmd args`: run the command, then end the channel with its
    // status. The handler runs to completion before russh reads the next
    // packet from this client, so a client EOF sent meanwhile lands after
    // `closed` is set and is ignored.
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // #25.3: an exec channel never reads the Channel<Msg>, except a
        // builtin stream (ITEM-160), which writes through it.
        let mut kept = self.release_pending(channel);
        if self.exec_running(channel) || self.is_sftp(channel) {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        let line = String::from_utf8_lossy(data);
        // #37.1: a resolvable shell file runs `$SHELL -c '<cmd>'` and the
        // relay task ends the channel. No shell file: builtin dispatch.
        if let Some(shell) = exec::resolve_shell(std::env::var_os("SHELL"), |p| p.is_file()) {
            drop(kept.take());
            let user = self.user.as_deref().unwrap_or("root");
            let mut control = None;
            let command = exec::shell_c_command(&shell, &line, user)
                .and_then(|c| self.attach_terminal(c, channel, &mut control));
            match start_shell_exec(
                command,
                channel,
                session,
                self.onlcr(),
                control,
                self.term.clone(),
            ) {
                Ok(io) => {
                    self.exec = Some(io);
                    return Ok(());
                }
                Err(status) => {
                    self.closed = true;
                    return finish(channel, status, session);
                }
            }
        }
        // ITEM-160: a builtin that never ends (`cat /dev/klog`) streams
        // from its own task until the client stops it.
        if let Some(io) = start_builtin_stream(&line, channel, &mut kept, session, self.onlcr()) {
            self.exec = Some(io);
            return Ok(());
        }
        drop(kept);
        let status = run_command(&line, channel, session, self.onlcr()).await;
        self.closed = true;
        finish(channel, status, session)
    }

    // #25.3: `ssh -s host <name>` (and sftp/scp, which ask for `sftp`).
    // The deciding request for the channel, so the kept Channel<Msg> is
    // taken here. Only `sftp` is known (#25.4: served on the kept handle by
    // psshd::sftp::serve_channel in its own task); every other name is
    // refused. One klog line per request: name, chan, accepted or refused;
    // a served channel adds one close line with its byte counts.
    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let kept = self.release_pending(channel);
        // The name is client-chosen: quoted and cut short for the log.
        let shown: String = name.chars().take(64).collect();
        let why = if name != SFTP_SUBSYSTEM {
            "unknown subsystem"
        } else {
            match kept {
                Some(ch) => {
                    platform::klog(&format!(
                        "psshd: subsystem name={:?} chan={} accepted",
                        shown, channel
                    ));
                    session.channel_success(channel)?;
                    self.sftp.push(channel);
                    tokio::spawn(async move {
                        let served = psshd::sftp::serve_channel_traced(ch, exec::SFTP_HOME, move |m| {
                            platform::klog(&format!("psshd: sftp chan={} {}", channel, m))
                        })
                        .await;
                        platform::klog(&format!(
                            "psshd: sftp close chan={} bytes_in={} bytes_out={}",
                            channel, served.bytes_in, served.bytes_out
                        ));
                        log_fds("close");
                    });
                    return Ok(());
                }
                // An exec/shell request already decided this channel, or its
                // handle was dropped (see MyHandler::pending).
                None => "channel already in use",
            }
        };
        platform::klog(&format!(
            "psshd: subsystem name={:?} chan={} refused: {}",
            shown, channel, why
        ));
        session.channel_failure(channel)
    }

    // #25.3: the four channel messages below are ones psshd otherwise
    // leaves to russh's defaults; they are overridden only to count them
    // against a kept Channel<Msg> (MyHandler::pending), and then do
    // exactly what the defaults do.
    async fn extended_data(
        &mut self,
        channel: ChannelId,
        _code: u32,
        _data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        drop(self.release_pending(channel));
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note_pending(channel);
        Ok(())
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        _single_connection: bool,
        _x11_auth_protocol: &str,
        _x11_auth_cookie: &str,
        _x11_screen_number: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.note_pending(channel);
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.note_pending(channel);
        Ok(false)
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        // #25.4: the sftp task already has these bytes (russh queued them
        // into its Channel<Msg> before calling this); no per-packet klog.
        if self.is_sftp(channel) {
            return Ok(());
        }
        // #25.3: data before any exec/shell/subsystem request: stop holding
        // the handle (its queue would otherwise fill).
        drop(self.release_pending(channel));
        // #24.3: under a PTY the bytes go through the line discipline first.
        if let Some(t) = &self.term {
            let actions = t.lock().unwrap_or_else(|e| e.into_inner()).input(data);
            return self.pty_actions(channel, actions, data.len(), session).await;
        }
        // #37.1: a `$SHELL -c`/`-l` child gets the bytes as stdin. A send after
        // the child is gone fails and the bytes are dropped.
        if let Some(io) = &self.exec {
            if let Some(tx) = &io.stdin {
                let _ = tx.send(data.to_vec());
            }
            return Ok(());
        }
        // Builtins read no stdin: outside a shell session the bytes are
        // dropped. Byte count only in the log, never contents.
        if !self.shell || self.closed {
            platform::klog(&format!(
                "psshd: stdin dropped chan={} bytes={}",
                channel,
                data.len()
            ));
            return Ok(());
        }
        self.feed_line_loop(data, channel, session).await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        platform::klog(&format!("psshd: eof chan={}", channel));
        // #25.4: the sftp task saw the EOF too; it answers what is queued,
        // then ends the channel itself (no finish here).
        if self.is_sftp(channel) {
            return Ok(());
        }
        drop(self.release_pending(channel));
        // #37.1: the client's EOF closes the child's stdin; the relay task
        // ends the channel when the child exits.
        if let Some(io) = &mut self.exec {
            io.stdin = None;
            return Ok(());
        }
        if self.closed {
            return Ok(());
        }
        // A shell session's stdin is drained (end_line_loop).
        self.end_line_loop(channel, session).await
    }

    // #37.1: the client closed the channel; kill a `$SHELL -c`/`-l` child that
    // is still running (the waiter sends SIGKILL on its next poll).
    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        // #25.4: the sftp task ends on the close itself.
        self.sftp.retain(|&c| c != channel);
        drop(self.release_pending(channel));
        if let Some(io) = &mut self.exec {
            io.stdin = None;
            io.kill.store(true, Ordering::SeqCst);
            platform::klog(&format!("psshd: close chan={}", channel));
        }
        Ok(())
    }
}

// current_thread: one worker is enough for #2.5's handshake-only slice
// and keeps the ELF smaller than the multi-thread scheduler path.
// russh's own `russh_util::runtime::spawn` wraps `tokio::spawn`, which
// works on current_thread -- spawned tasks run on the same runtime.
// ITEM-003 revisits if shell channels need the multi-thread scheduler.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    // ITEM-155: the run-time settings, before anything that uses them.
    // `--config F` names the file (init passes it); with none, the fixed
    // default path. A missing file is "no settings" (compiled defaults); a
    // bad one stops the start, after the banner so klog shows whose error
    // it is -- except in the maintenance build (ITEM-161), the rescue shell,
    // which klogs the error and runs on its compiled defaults
    // (`config::RESCUE`).
    let mut ignored = Vec::new();
    let loaded = psshd::config::config_arg(std::env::args_os().skip(1)).and_then(|(path, ign)| {
        ignored = ign;
        psshd::config::load(path.as_deref())
    });
    let settings = match psshd::config::start_with(loaded, psshd::config::RESCUE) {
        psshd::config::Start::Loaded(l) => {
            platform::boot_banner(l.settings.port);
            match &l.from {
                Some(p) => platform::klog(&format!(
                    "psshd: config {}: {}",
                    p.display(),
                    l.settings.describe()
                )),
                None => platform::klog(&format!(
                    "psshd: config {} missing, compiled defaults: {}",
                    l.looked_at.display(),
                    l.settings.describe()
                )),
            }
            l.settings
        }
        psshd::config::Start::Rescue(s, e) => {
            platform::boot_banner(s.port);
            platform::klog(&format!("psshd: {}", e));
            platform::klog(&format!(
                "psshd: config error ignored (maintenance build), compiled defaults: {}",
                s.describe()
            ));
            s
        }
        psshd::config::Start::Stop(e) => {
            platform::boot_banner(psshd::config::DEFAULT_PORT);
            platform::klog(&format!("psshd: {}", e));
            std::process::exit(1);
        }
    };
    // ITEM-258: name the firmware in klog, warn when it is not PS5 13.60.
    // Never stops the start (Decision 1: log + warn).
    platform::firmware::log_at_start();
    for a in ignored {
        platform::klog(&format!("psshd: ignoring argument {:?}", a));
    }
    if let Some(name) = &settings.name {
        if let Err(e) = platform::set_thread_name(name) {
            platform::klog(&format!("psshd: thr_set_name {} failed: {}", name, e));
        }
    }

    // ITEM-079 #79.11: under `stack-mmap`, allocate the procspawn
    // CHILD_STACK between two PROT_NONE guard pages at startup --
    // single-threaded, before any fork (do_spawn) can run. No-op without
    // the feature. Console-only: procspawn::child is target_vendor=sie.
    // SAFETY: first thing after boot_banner(), no concurrent caller.
    #[cfg(target_vendor = "sie")]
    unsafe {
        platform::procspawn::child::init_stack_mmap();
    }

    // Make the PREFIX tree (bin etc home tmp run) before anything
    // reads from it (ITEM-027 #27.6). A failure is logged, never fatal: the
    // password-file rule below is still what stops a bad start. The
    // maintenance build (ITEM-161) never touches PseudoBSD's tree: it runs
    // builtins only, its SFTP home is /data and its files live in its own
    // state directory.
    #[cfg(not(feature = "maint"))]
    for (dir, e) in psshd::layout::ensure_tree(std::path::Path::new(psshd::layout::PREFIX)) {
        platform::klog(&format!("psshd: mkdir {} failed: {}", dir, e));
    }
    // ITEM-155: a configured state directory holds the key files and
    // psshd.pid; make it private (0700, like etc/psshd). Not fatal: a
    // missing password file below is what stops a bad start.
    if let Some(dir) = &settings.state_dir {
        use std::os::unix::fs::DirBuilderExt;
        if !dir.is_dir() {
            if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
                platform::klog(&format!("psshd: mkdir {} failed: {}", dir.display(), e));
            }
        }
    }

    // Load an existing host key, or generate + persist one at first
    // boot. Fail-fast: a daemon with no host key cannot do SSH.
    let host_key = platform::host_key_load_or_generate(&settings.host_key_path())
        .expect("psshd: host key load/generate failed");

    // Load the credential once, before binding: a missing or
    // world-readable password file exits non-zero here (#3.1). #257.5: with
    // no password file and no key in authorized_keys a first-login password
    // is generated instead (`generated`).
    let password_path = settings.password_path();
    // #257.6: show it on the console until the first login. The marker
    // beside the password file is made before the file is linked into
    // place (#257.13, inside the generation), so a restart before the first
    // login (even one before the bind below) resumes the repeat with the
    // password read back from the file. The repeat starts after the bind.
    let first_login_marker = psshd::first_login::marker_path(&password_path);
    let loaded = platform::load_or_generate_credentials(
        &password_path,
        &settings.authorized_keys_path(),
        &first_login_marker,
    );
    let show = psshd::first_login::decide(loaded.generated, &first_login_marker, platform::klog);
    let first_login_password = match show {
        psshd::first_login::Show::No => None,
        _ => Some(loaded.password.clone()),
    };
    let creds: Creds = Arc::new((loaded.user, loaded.password));
    // Which user to log in as, for an operator reading klog. The user
    // name only: never the password or its hash.
    platform::klog(&format!("psshd: user={}", creds.0));
    // The pty control fd every spawned child gets (#137), so a klog read
    // cold names it without the source.
    platform::klog(&format!("psshd: control_fd={}", CONTROL_FD));

    // Key auth (ITEM-022): a missing or refused file logs and yields no
    // keys; it never stops the daemon.
    let authorized_keys: AuthorizedKeys = Arc::new(platform::load_authorized_keys(&settings.authorized_keys_path()));

    let config = Arc::new(ServerConfig {
        keys: vec![host_key],
        // ITEM-055: advertise only password and publickey; the handler
        // implements no keyboard-interactive.
        methods: platform::advertised_methods(),
        channel_buffer_size: CHANNEL_QUEUE,
        // #164: OpenSSH opens every login with a "none" auth probe; russh's default makes
        // that probe wait auth_rejection_time (1 s), which was 1 s of every login (live
        // 2026-12-08: first bytes at 2.5 s). The probe guesses nothing, so it gets no
        // delay; real rejections (a wrong password or key) keep the 1 s default.
        auth_rejection_time_initial: Some(std::time::Duration::ZERO),
        ..ServerConfig::default()
    });

    // ITEM-019: ask the previous psshd to stand down, then bind 2222,
    // retrying while it exits. ITEM-086 attempt 5: keep retrying for
    // STANDDOWN_WAIT_ALIVE_CAP while the previous pid is still alive
    // (e.g. Syscore crash-dumping an SIGABRT'd psshd holds the port
    // longer than STANDDOWN_WAIT). Still taken after the cap (an
    // instance that predates the handover, something else on 2222, or
    // a wedged previous that never releases the port): log and exit 1
    // -- a deployment problem, not a panic.
    let token = instance::new_token();
    let instance_path_buf = settings.instance_path();
    let instance_path = instance_path_buf.as_path();
    let previous = instance::ask_previous_to_stand_down(
        instance_path,
        settings.control_port,
        std::process::id(),
    );
    let previous_pid: Option<u32> = match previous {
        instance::Previous::None => None,
        instance::Previous::StoodDown { pid } => {
            platform::klog(&format!("psshd: previous pid={} stood down", pid));
            Some(pid)
        }
        instance::Previous::NoAnswer { pid } => {
            platform::klog(&format!(
                "psshd: previous pid={} did not answer the stand-down request",
                pid
            ));
            Some(pid)
        }
    };
    // ITEM-086 attempt 5 (86.5): the AddrInUse retry fallback is the
    // first line against a previous psshd that still holds tcp/2222
    // during its Syscore crash-dump; while the previous pid is still
    // alive (kill(pid, 0) == 0), extend the retry window to
    // STANDDOWN_WAIT_ALIVE_CAP (120 s), logging every 10 s. 86.8 then
    // hangs a crash-signal handler off this listener's fd so the dying
    // psshd close()s its own listen socket before the dump completes --
    // which is what frees the port fast for the next psshd. 86.6 and
    // 86.7 (SO_REUSEPORT on both listeners) were reverted here after
    // attempt 9 proved SO_REUSEPORT still routes new connections to
    // the crashed listener (0 session opens on each SIGABRT generation).
    let listener = match instance::bind_with_retry_while_previous_alive(
        settings.port,
        || std::net::TcpListener::bind(bind_addr(settings.port)),
        STANDDOWN_WAIT,
        STANDDOWN_WAIT_ALIVE_CAP,
        Duration::from_millis(100),
        Duration::from_secs(10),
        || match previous_pid {
            None => false,
            Some(pid) => unsafe { libc::kill(pid as libc::pid_t, 0) == 0 },
        },
        platform::klog,
    )
    .and_then(|l| l.set_nonblocking(true).map(|()| l))
    .and_then(TcpListener::from_std)
    {
        Ok(l) => l,
        Err(e) => {
            platform::klog(&format!("psshd: bind {} failed: {}", bind_addr(settings.port), e));
            std::process::exit(1);
        }
    };
    platform::klog("psshd: bind ok");

    // ITEM-086 86.8: seed the crash-signal handler's fd atomic for
    // tcp/2222 IMMEDIATELY after bind, BEFORE the handler install call
    // below. If start_control later fails, the main listener is still
    // protected (pi review of 86.8: previously the seed + install were
    // both inside start_control's Ok arm, so a start_control failure
    // left the main listener unprotected -- exactly the crash scenario
    // 86.8 exists to fix).
    crash_close::LISTEN_FD_MAIN.store(listener.as_raw_fd(), std::sync::atomic::Ordering::SeqCst);

    // The stand-down listener, then the instance file naming it. Either
    // failing only costs the next deploy its handover; serve anyway.
    // ITEM-086 86.8: start_control also returns the listening socket's
    // raw fd so the crash-signal handler installed below can close() it
    // on SIGABRT/SIGSEGV/SIGBUS/SIGILL -- a symmetric treatment with
    // tcp/2222's listener.
    match instance::start_control(settings.control_port, token, STANDDOWN_WAIT, || {
        platform::klog("psshd: stand-down requested by a new psshd, exiting");
        let left = kill_children_for_stand_down(STANDDOWN_REAP);
        if left > 0 {
            platform::klog(&format!("psshd: stand-down: {} child waiter(s) still alive at exit", left));
        }
        std::process::exit(0);
    }) {
        Ok((_port, control_fd)) => {
            // ITEM-086 86.8: seed the control listener's fd atomic.
            // LISTEN_FD_MAIN was seeded right after the main bind.
            crash_close::LISTEN_FD_CONTROL
                .store(control_fd, std::sync::atomic::Ordering::SeqCst);
            let id = instance::Identity {
                pid: std::process::id(),
                token,
            };
            if let Err(e) = instance::write_identity(instance_path, id) {
                platform::klog(&format!("psshd: instance file write failed: {}", e));
            }
        }
        Err(e) => platform::klog(&format!("psshd: control listener failed: {}", e)),
    }
    // ITEM-086 86.8: install the crash handler unconditionally, AFTER
    // every listener that could be seeded has been (or has failed to
    // start). On a start_control failure LISTEN_FD_CONTROL stays at
    // -1 (no-op in the handler); the main listener is still seeded and
    // protected. On success both atomics are populated.
    crash_close::install(platform::klog);
    log_fds("boot");

    // ITEM-160: psshd's own accept loop (psshd::listen) in place of
    // russh's run_on_socket, which returned on the first accept error and
    // never noticed a listener that died silently (as a wake from rest can
    // leave it). A dead listener is dropped and the same port (ITEM-155's
    // run-time setting) bound again in this process; each new listener
    // re-seeds the crash handler's fd.
    let port = settings.port;

    // #257.6: the first-login notification repeat, on its own std thread
    // (never a forked child): user, password and <console IP>:<port>, every
    // 6 s for 5 min then every 60 s, until the first accepted login. The
    // klog line names the user, port and why, never the password.
    let first_login: FirstLoginSlot = first_login_password.and_then(|password| {
        platform::klog(&format!(
            "psshd: first-login password notification on: user={} port={} ({})",
            creds.0,
            port,
            if show == psshd::first_login::Show::Generated { "generated" } else { "resumed, marker present" }
        ));
        psshd::first_login::start(psshd::first_login::Repeat {
            marker: first_login_marker,
            user: creds.0.clone(),
            password,
            port,
            ip: psshd::first_login::lan_ipv4,
            schedule: psshd::first_login::interval_after,
            send: platform::notify::send,
            log: platform::klog,
        })
    });

    let mut server = PsshdServer {
        creds,
        authorized_keys,
        first_login,
    };
    psshd::listen::serve(
        listener,
        || {
            let l = std::net::TcpListener::bind(bind_addr(port))?;
            l.set_nonblocking(true)?;
            let l = TcpListener::from_std(l)?;
            crash_close::LISTEN_FD_MAIN.store(l.as_raw_fd(), Ordering::SeqCst);
            Ok(l)
        },
        || crash_close::LISTEN_FD_MAIN.store(-1, Ordering::SeqCst),
        |stream, peer| serve_connection(&mut server, &config, stream, peer),
        psshd::listen::probe_addr,
        psshd::listen::TIMING,
        platform::klog,
    )
    .await
}

// One accepted connection (ITEM-160; what russh's run_on_socket did per
// accept): a handler from the factory, then the SSH session in its own
// task. Setup and session errors go to klog.
fn serve_connection(
    server: &mut PsshdServer,
    config: &Arc<ServerConfig>,
    stream: tokio::net::TcpStream,
    peer: std::net::SocketAddr,
) {
    if config.nodelay {
        let _ = stream.set_nodelay(true);
    }
    let handler = server.new_client(Some(peer));
    let config = Arc::clone(config);
    tokio::spawn(async move {
        let r = match russh::server::run_stream(config, stream, handler).await {
            Ok(session) => session.await,
            Err(e) => Err(e),
        };
        if let Err(e) = r {
            log_session_error(&e);
        }
    });
}

// Session-setup / mid-session errors go to klog rather than disappearing
// silently (the russh default drops them).
fn log_session_error(error: &russh::Error) {
    platform::klog(&format!("psshd: session error: {}", error));
}
