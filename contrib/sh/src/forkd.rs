// SPDX-License-Identifier: GPL-3.0-or-later
//
//! `sh --forkd`: the fork-server mode of the `sh` ELF (ITEM-064 sub-item
//! 64.7). The server is `sh.elf` itself, started by the spawn library
//! (64.11) through the loader with its control channel as fd 0 (Decision
//! D1). It runs BEFORE any tokio runtime is built: one `poll` loop over
//! fd 0 and the live per-command sockets, no threads and no tokio in the
//! server process.
//!
//! External requests from a forked `sh` child are routed by
//! `plan::external_route_with_fallback(path, argv0, bin_dir,
//! fallback::applet_fork_disabled())` (ITEM-065 #65.3, D2(a) + D7; #65.16
//! fallback): `ForkSh` goes through `fork_command` (forks a fresh `sh`
//! that runs brush in-process); `ForkApplet` goes through `fork_applet`
//! (forks and runs `coreutils::dispatch` in-process, no brush and no
//! external channel of its own -- an applet does not spawn children
//! through the fork server); `Loader` goes through `spawn_external`
//! (the server is forkd-disabled, so `process::spawn` goes through the
//! loader). The fallback flag, once flipped on the first Crashed from
//! a ForkApplet route, routes every widened applet to `Loader` for the
//! rest of this server's life. `bin_dir` is argv[2] parsed in main.rs:
//! `sh --forkd <sh_path>` (65.3); without it every external is
//! `Loader`, matching the base rule's "no bin_dir" semantics.
//!
//! Per `Run` (received on fd 0 with four fds by SCM_RIGHTS): make a
//! status pipe, fork; the child resets its budget, `dup2`s the received
//! stdio onto 0/1/2, closes every other fd (fd-0 channel and every
//! per-command socket included), applies env and cwd, builds a
//! current-thread tokio runtime and runs brush on the request's argv
//! in-process, flushes, writes the status byte and `_exit`s. The parent
//! sends `Started`, reaps with `waitpid(WNOHANG)` each loop tick and sends
//! `Exited`; a `Kill` signals only that command's child; a closed
//! per-command socket before `Exited` kills that child. EOF on fd 0 (the
//! calling process exited or dropped it) makes the server exit after its
//! children are reaped.
//!
//! The forked child runs normal Rust std (it forked from a
//! single-threaded server), so it is NOT bound by CLAUDE.md
//! "Child-process scheme"'s child-side rules. The server itself never
//! builds a runtime or starts a thread.
//!
//! The server calls `forkd::disable_in_this_process()` first, so a
//! `process::spawn` inside the server process routes to the loader (that
//! is how it runs the externals a forked `sh` asked for). Each forked
//! child is handed one end of a socketpair -- its external channel -- and
//! calls `forkd::set_external_channel(fd)` before running brush, so its
//! own `process::spawn` calls (a nested `sh` or an external) come back
//! over that channel; the server forks `sh` or loader-spawns the external
//! on the child's behalf (#64.15), because a fork child cannot do the
//! loader's `kernel_dynlib_resolve` itself (#64.13).

use std::ffi::c_int;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::time::Duration;

use psshd::platform::child::{STATUS_BUDGET_FAILED, STATUS_EXTRA_DUP2_FAILED};
use psshd::platform::forkd::{self, fallback, plan, proto};
use psshd::platform::{budget, klog, process};

/// The highest fd the child closes in its sweep (see `plan::MAX_FD`).
/// Kept here for the child body's loop bound.
const MAX_FD: c_int = plan::MAX_FD;

/// Poll tick: how often the loop wakes to reap finished children.
const POLL_MS: c_int = 10;

/// How many live commands the server tracks at once. A 65th concurrent
/// command is rejected with `SpawnFailed(ENOMEM)`.
const MAX_CMDS: usize = 64;

/// One live forked `sh` command: its forked child, the per-command
/// socket, and the server's end of the child's external channel.
///
/// For a forked applet (ITEM-065 #65.4), `ext_fd` is `-1`: an applet
/// does not spawn children through the fork server, so it has no
/// external channel. `poll()` ignores fds `< 0`, the ext_fd handler is
/// only entered when `revents != 0`, and the close sweeps guard on
/// `>= 0`, so a `-1` propagates safely.
struct Command {
    pid: libc::pid_t,
    /// The server's end of the per-command socketpair.
    sock: c_int,
    /// The status-pipe read end (the child wrote its exit byte to the
    /// write end).
    status_r: c_int,
    /// The server's end of the external channel to this child (the child
    /// sends its own external-spawn requests back over it), or `-1` for
    /// a forked applet (no external channel; applets do not spawn).
    ext_fd: c_int,
    /// The rlimit-pipe read end (ITEM-065 residue instrument,
    /// 2026-11-22): a forked applet writes a fixed 80-byte snapshot of
    /// its own `getrlimit` values here before `dispatch`, so the server
    /// can klog them after reap. `-1` for a forked `sh` (not
    /// instrumented in this lane: residue work targets the applet fork
    /// child, not brush).
    rlim_r: c_int,
    /// The fmem/budget-pipe read end (ITEM-066 row 66.1 residue
    /// instrument, 2026-11-22): a forked applet writes a fixed
    /// `proto::FMEM_SNAPSHOT_LEN`-byte snapshot of its own `budget_get`
    /// (syscall 0x23a, Dmem/Vmem/Fmem entries) and
    /// `get_resident_fmem_count` (syscall 0x267) values here before
    /// `dispatch`, so the server can klog them after reap. `-1` for a
    /// forked `sh` (Wall 3 instrument is per-round-trip inside the
    /// client, not per-fork-child, see `src/platform/forkd/client.rs`).
    fmem_r: c_int,
    /// Whether this command was routed `ForkApplet` (ITEM-065 #65.16
    /// safety net): on `Crashed` the server flips
    /// `fallback::APPLET_FORK_DISABLED` once per process and klogs the
    /// fallback banner. `false` for `ForkSh` (its crashes are a
    /// different failure mode, kept visible to the client).
    is_applet: bool,
    /// ITEM-079 #79.2 foundation-probe read end, or `-1` when the
    /// forkd-test feature is off or `init_from_file` never ran. The
    /// child writes one fixed frame (ARGC/ARGV/HOOK bytes, marker
    /// before + after a 0x55 write) via async-signal-safe `libc::write`
    /// BEFORE `install_fork_child_panic_hook`; the server reads and
    /// klogs after reap through `foundation_probe::klog_from`. Short
    /// records become `foundation=short` lines, distinct from a
    /// complete frame.
    foundation_r: c_int,
}

/// One external command the server loader-spawned on a forked `sh`'s
/// behalf: the loader child and the per-spawn socket.
struct External {
    child: process::Child,
    /// The per-spawn socket; -1 once a stop was reported (#224).
    sock: c_int,
    pid: libc::pid_t,
}

/// The server entry point. Never returns.
///
/// `bin_dir` is the parent of `argv[2]` (`sh --forkd <sh_path>`, see
/// main.rs). It is passed into every external-routing decision via
/// `plan::external_route` (ITEM-065 #65.3). `None` means no routing to
/// forked applets (the plan's "no bin_dir" semantics make every
/// external a `Loader` -- same as pre-65.4 behaviour for non-`sh`).
#[cfg(target_vendor = "sie")]
pub fn server(bin_dir: Option<PathBuf>) -> ! {
    forkd::disable_in_this_process();
    klog("forkd: start (single-threaded, control on fd 0)");
    // ITEM-079 #79.2 foundation probe: read offsets, compute PIE slide,
    // emit a one-line banner. forkd-test builds only; a missing file
    // leaves state=file-missing and later dumps klog the state label
    // instead of dereffing anything.
    #[cfg(feature = "forkd-test")]
    {
        crate::foundation_probe::init_from_file();
        klog(&format!(
            "forkd: foundation init state={} slide_ok={}",
            crate::foundation_probe::state_label(),
            crate::foundation_probe::slide_ok(),
        ));
        // ITEM-079 #79.6c: baseline parent vtable slot read. Temporarily
        // installs the fork-child panic hook, reads the 6 dyn-Fn vtable
        // slots the children will later read at their pre-dispatch
        // anchor, and restores the prior hook. Parent is single-threaded
        // here (fork server has not yet accepted commands).
        crate::foundation_probe::klog_parent_vtable_at_startup();
        // ITEM-079 #79.14: leak one 256-byte heap-marker block and fill
        // it with 0xAA. Primed ONCE at startup, never re-primed per fork
        // -- re-priming would overwrite a prior sibling's 0x55 write and
        // void the cross-child SHARED signal (pi review 2026-11-24). The
        // server's klog line names the address so the human can confirm
        // it lies inside SceLibcInternalHeap (79.13 vmem region).
        crate::foundation_probe::init_heap_marker();
    }

    // ITEM-079 #79.11: allocate the 2 MiB CHILD_STACK between two
    // PROT_NONE guard pages (no-op without `stack-mmap`). MUST run
    // before init_guard_canary(), since under stack-mmap child_stack_top()
    // is only valid once init_stack_mmap() set CHILD_STACK_MMAP_BASE.
    // Parent, single-threaded, before any fork.
    // SAFETY: server start-up, no concurrent caller, no fork child yet.
    unsafe { crate::platform::procspawn::child::init_stack_mmap() };

    // ITEM-079 #79.9: fill the CHILD_STACK guard with its canary byte.
    // Parent, single-threaded, before the first fork -- every forked
    // child COW-inherits the canary. Outside the `forkd-test` gate so
    // the `stack-guard` feature works on its own (production or
    // non-forkd-test builds); a no-op without `stack-guard`, and a hard
    // no-op under `stack-mmap` (the "guard" is PROT_NONE and a write
    // there would SIGSEGV the parent; see procspawn/child.rs).
    // SAFETY: server start-up, no concurrent writer, no rfork child
    // running (the fork server has not accepted commands yet).
    unsafe { crate::platform::procspawn::child::init_guard_canary() };
    #[cfg(feature = "forkd-test")]
    {
        // Banner reports both features' shapes so the probe evidence
        // names which layout the binary carries (79.9/79.11 docs).
        #[cfg(feature = "stack-mmap")]
        {
            let shape = match crate::platform::procspawn::child::stack_mmap_shape() {
                crate::platform::procspawn::child::StackMmapShape::Protnone => "protnone",
                crate::platform::procspawn::child::StackMmapShape::MunmapHole => "munmap-hole",
                crate::platform::procspawn::child::StackMmapShape::Uninit => "uninit",
            };
            klog(&format!(
                "forkd: stack-mmap shape={} top={:p} (stack-guard size={} canary=0x{:x})",
                shape,
                crate::platform::procspawn::child::child_stack_top(),
                crate::platform::procspawn::child::CHILD_STACK_GUARD_SIZE,
                crate::platform::procspawn::child::CHILD_STACK_GUARD_CANARY,
            ));
        }
        #[cfg(not(feature = "stack-mmap"))]
        klog(&format!(
            "forkd: stack-guard size={} canary=0x{:x} top={:p}",
            crate::platform::procspawn::child::CHILD_STACK_GUARD_SIZE,
            crate::platform::procspawn::child::CHILD_STACK_GUARD_CANARY,
            crate::platform::procspawn::child::child_stack_top(),
        ));
    }

    let control: c_int = 0;
    let mut cmds: Vec<Command> = Vec::with_capacity(4);
    let mut externals: Vec<External> = Vec::with_capacity(8);

    loop {
        // 1. Reap finished children and report `Exited`.
        reap_and_report(&mut cmds);
        reap_externals(&mut externals);

        // 2. Poll the control channel, each forked command's per-command
        //    socket and external channel, and each external's per-spawn
        //    socket.
        let n_cmds = cmds.len();
        let n_ext = externals.len();
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(1 + 2 * n_cmds + n_ext);
        fds.push(libc::pollfd { fd: control, events: libc::POLLIN, revents: 0 });
        for c in &cmds {
            fds.push(libc::pollfd { fd: c.sock, events: libc::POLLIN, revents: 0 });
        }
        for c in &cmds {
            fds.push(libc::pollfd { fd: c.ext_fd, events: libc::POLLIN, revents: 0 });
        }
        for e in &externals {
            fds.push(libc::pollfd { fd: e.sock, events: libc::POLLIN, revents: 0 });
        }
        let r = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, POLL_MS) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            klog(&format!("forkd: poll failed: {e}"));
            continue;
        }

        // 3. The control channel.
        let cev = fds[0].revents;
        if cev & libc::POLLIN != 0 {
            if !handle_control(control, &mut cmds) {
                break; // EOF: the caller is gone.
            }
        } else if cev & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            break;
        }

        // 4. The per-command sockets. Snapshot the count at poll time:
        // handle_control above may have pushed a command.
        for i in 0..n_cmds {
            let ev = fds[1 + i].revents;
            if ev != 0 {
                handle_cmd_sock(&mut cmds, i, ev);
            }
        }

        // 5. The external channels (one per forked command): the child's
        //    own spawns come back here. A forked applet has no external
        //    channel (ext_fd = -1): poll leaves its revents at 0, so it
        //    is skipped here naturally.
        for i in 0..n_cmds {
            let ev = fds[1 + n_cmds + i].revents;
            if ev != 0 {
                let ext_fd = cmds[i].ext_fd;
                handle_external_channel(&mut cmds, &mut externals, ext_fd, bin_dir.as_deref());
            }
        }

        // 6. The external per-spawn sockets.
        for j in 0..n_ext {
            let ev = fds[1 + 2 * n_cmds + j].revents;
            if ev != 0 {
                handle_external_sock(&mut externals, j, ev);
            }
        }
    }

    // The caller exited: reap every remaining child, then leave.
    reap_all(&mut cmds);
    reap_all_externals(&mut externals);
    klog("forkd: exit (caller closed the control channel)");
    std::process::exit(0);
}

/// Handle one frame on the control channel (fd 0). Returns false when the
/// caller is gone (EOF).
fn handle_control(control: c_int, cmds: &mut Vec<Command>) -> bool {
    let mut fds: Vec<c_int> = Vec::new();
    let body = match proto::recv_frame(control, &mut fds) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return false,
        Err(e) => {
            klog(&format!("forkd: recv on control failed: {e}"));
            reject_run(&fds, libc::EINVAL);
            return true;
        }
    };

    let run = match proto::decode_run(&body) {
        Ok(r) => r,
        Err(e) => {
            klog(&format!("forkd: bad Run frame: {e}"));
            reject_run(&fds, libc::EINVAL);
            return true;
        }
    };

    if fds.len() < proto::RUN_FD_COUNT {
        // No per-command socket to reply on: the client's first-reply
        // bound (client.rs FIRST_REPLY_TIMEOUT) ends its wait (#106.3).
        klog("forkd: Run with fewer than four fds; rejected");
        for f in &fds {
            unsafe { libc::close(*f) };
        }
        return true;
    }

    // ITEM-105 #105.4: the fd count the client actually sent by
    // SCM_RIGHTS must exactly match the four stdio/cmd-sock fds plus
    // however many extras this `Run` itself declares. Checked before
    // `validate_request` (which only checks the *numbers* the extras
    // name, not that this frame carried that many) and before the
    // `cmds.len()` cap, so a malformed count never reaches routing or
    // fork logic. `fds.len() >= RUN_FD_COUNT` is already guaranteed by
    // the check above, so the per-command socket is always present to
    // reply on here -- same close-every-fd-and-reply shape as that
    // case, via `reject_run`.
    if fds.len() != proto::RUN_FD_COUNT + run.extra_fds.len() {
        klog(&format!(
            "forkd: Run fd count {} does not match RUN_FD_COUNT ({}) + extra_fds.len() ({}); rejected",
            fds.len(),
            proto::RUN_FD_COUNT,
            run.extra_fds.len(),
        ));
        reject_run(&fds, libc::EINVAL);
        return true;
    }

    if cmds.len() >= MAX_CMDS {
        klog("forkd: too many concurrent commands; rejected");
        let sock = fds[proto::FD_CMD_SOCK];
        send_spawn_failed(sock, libc::ENOMEM);
        for f in &fds {
            unsafe { libc::close(*f) };
        }
        return true;
    }

    let req = match plan::validate_request(&run) {
        Ok(r) => r,
        Err(e) => {
            klog(&format!("forkd: invalid request: {e}"));
            let sock = fds[proto::FD_CMD_SOCK];
            send_spawn_failed(sock, e.errno());
            for f in &fds {
                unsafe { libc::close(*f) };
            }
            return true;
        }
    };

    match fork_command(&req, &fds) {
        Ok(cmd) => {
            send_started(cmd.sock, cmd.pid);
            klog(&format!("forkd: start pid={}", cmd.pid));
            cmds.push(cmd);
        }
        Err(e) => {
            klog(&format!("forkd: fork failed: {e}"));
            let sock = fds[proto::FD_CMD_SOCK];
            send_spawn_failed(sock, errno_of(&e));
            for f in &fds {
                unsafe { libc::close(*f) };
            }
        }
    }
    true
}

/// The production child body for a forked-sh route. Pulled out as a
/// function pointer so `fork_command_inner` can share its primitive
/// setup with the row 66.11 init-shape probe without duplicating the
/// fork/pipe/ext-channel setup (forest-check amendment C: A rides the
/// same primitive path the self-check uses).
/// The dup2-step list `fork_command_inner`/`fork_applet` build in the
/// PARENT (`plan::extra_dup2_plan`, before `libc::fork`) and hand to the
/// child body as its last two arguments: the fixed step array plus how
/// many of its slots are populated (ITEM-105 #105.5). Empty
/// (`dup2_len == 0`) for a request with no extras, including every
/// `forkd-test` probe body's own `plan::ValidatedRequest`.
type ChildBody = fn(
    &plan::ValidatedRequest,
    [c_int; 3],
    c_int,
    c_int,
    [(c_int, c_int); plan::MAX_DUP2_STEPS],
    usize,
) -> !;

/// Run `dup2_steps[..dup2_len]` in the child, then close any scratch fd
/// the plan used to break a collision cycle. Shared by every
/// `ChildBody` (ITEM-105 #105.5): `child_main`, `applet_child_main`, and
/// the `forkd-test` probe bodies that pass no extras (`dup2_len == 0`,
/// so this is a no-op for them).
///
/// Async-signal-safe and allocation-free (CLAUDE.md "Child-process
/// scheme"): fixed-size input, no locks, no formatting, no panics. A
/// failed `dup2` writes its errno as the status byte to `sw` and
/// `_exit`s instead of panicking or returning with a half-applied plan
/// (the discipline the DoD asks for).
///
/// The second pass closes every step whose target is `>= MAX_FD`:
/// `plan::extra_dup2_plan`'s own doc comment establishes that its
/// scratch relocation targets are the ONLY steps that can ever carry
/// such a target (every real placement's target is a validated child
/// fd, `< MAX_FD`), so this test exactly identifies them. Those scratch
/// fds sit above the close sweep's `3..MAX_FD` range (gap 1 flagged by
/// 105.2's review), so the sweep below never reaches them; closing them
/// here, after every dup2 step has already run (so nothing still needs
/// to read from one as a source), is the only place that does.
fn run_extra_dup2_plan(
    dup2_steps: [(c_int, c_int); plan::MAX_DUP2_STEPS],
    dup2_len: usize,
    sw: c_int,
) {
    let mut i = 0usize;
    while i < dup2_len {
        let (from, to) = dup2_steps[i];
        // SAFETY: from/to came from the parent's `plan::extra_dup2_plan`
        // run on validated inputs (received fds checked by
        // `plan::extra_received_fds_valid`, child targets by
        // `plan::validate_extra_child_fds`) or are a scratch fd the
        // plan itself chose; dup2 is async-signal-safe.
        if unsafe { libc::dup2(from, to) } < 0 {
            // SAFETY: __error() TLS deref, same pattern as
            // `budget::budget_set`'s failure path below.
            let e = unsafe { *libc::__error() };
            let byte = [e as u8];
            // SAFETY: one status byte to the still-open write end.
            unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
            // SAFETY: raw _exit, no atexit handlers, no std cleanup.
            unsafe { libc::_exit(STATUS_EXTRA_DUP2_FAILED as c_int) };
        }
        i += 1;
    }
    let mut i = 0usize;
    while i < dup2_len {
        let (_, to) = dup2_steps[i];
        if to >= MAX_FD {
            // SAFETY: close() is async-signal-safe; this scratch fd was
            // opened by the dup2 above and nothing reads it as a source
            // once every step in the plan has run.
            unsafe { libc::close(to) };
        }
        i += 1;
    }
}

/// Fork one command. On success the parent has closed the received stdio
/// fds (the child dup2'd them) and the status write end, and keeps the
/// per-command socket and the status read end.
fn fork_command(req: &plan::ValidatedRequest, fds: &[c_int]) -> std::io::Result<Command> {
    fork_command_inner(req, fds, child_main)
}

/// Primitive shared by `fork_command` (production: brush as the child
/// body) and the ITEM-066 #66.11 init-shape probe (row 66.11: a fork-
/// server loop as the child body). The fork site, pipe setup, external
/// channel, stdio prep, and parent-side close sweep are identical in
/// both callers; only `body` differs. Amendment C pins "A rides the
/// production ForkSh primitive".
fn fork_command_inner(
    req: &plan::ValidatedRequest,
    fds: &[c_int],
    body: ChildBody,
) -> std::io::Result<Command> {
    let mut sp = [0i32; 2];
    // SAFETY: two-int out-array.
    if unsafe { libc::pipe(sp.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (sr, sw) = (sp[0], sp[1]);

    // The external channel: the forked child sends its own spawns (a
    // nested `sh` or an external) back over this socketpair; the server
    // keeps the other end and polls it.
    let (ext_server, ext_child) = match proto::socketpair_stream() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(sr);
                libc::close(sw);
            }
            return Err(e);
        }
    };

    // ITEM-105 #105.5: `child_stdio` returns the received extras (the
    // server's own SCM_RIGHTS copies) alongside the stdio triple;
    // `extra_dup2_plan` below turns them, plus `req.extra_child_fds`
    // (already validated by `plan::validate_extra_child_fds`), into the
    // dup2 steps the child runs.
    let (stdio, extra_fds, extra_count) = match plan::child_stdio(fds, &req.extra_child_fds) {
        Ok(s) => s,
        Err(e) => {
            unsafe {
                libc::close(sr);
                libc::close(sw);
                libc::close(ext_server);
                libc::close(ext_child);
            }
            return Err(std::io::Error::from_raw_os_error(e.errno()));
        }
    };

    // ITEM-105 #105.5, gap 2 flagged by 105.2's review: a received
    // extra fd at or above `MAX_FD` would alias one of
    // `extra_dup2_plan`'s own scratch relocation fds for this very
    // request. Refuse rather than fork on that (believed unreachable in
    // practice -- see this row's commit message for the fd-count
    // argument -- but cheap to rule out explicitly rather than trust).
    // The other two gap-2 sub-cases (a received extra colliding with
    // the stdio triple, or with `sr`/`sw`/`ext_server`/`ext_child`
    // below) are structurally impossible, not merely checked: every
    // fd delivered in the same SCM_RIGHTS `recvmsg` gets a distinct
    // number (the kernel installs each at the next free slot before
    // considering the next one), and `sr`/`sw`/`ext_server`/`ext_child`
    // are allocated by this function AFTER those fds were already
    // open, so the kernel's "lowest free slot" rule can never hand one
    // of their numbers back out. No runtime check for those two is
    // added here (it would be dead code).
    if !plan::extra_received_fds_valid(&extra_fds[..extra_count]) {
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(ext_server);
            libc::close(ext_child);
        }
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    // Build the child's dup2 plan in the PARENT, before `libc::fork`
    // (ITEM-105 #105.5's DoD): pure and allocation-free, so there is no
    // reason to defer it into the child body.
    let dup2_plan = plan::extra_dup2_plan(&extra_fds[..extra_count], &req.extra_child_fds);

    // ITEM-079 #79.2 foundation-probe pipe (forkd-test builds only).
    // Created here so a complete failure to make the pipe still falls
    // through to the normal fork path with `foundation_r = -1`.
    let (foundation_r, foundation_w): (c_int, c_int);
    #[cfg(feature = "forkd-test")]
    {
        let mut fp = [0i32; 2];
        if unsafe { libc::pipe(fp.as_mut_ptr()) } != 0 {
            foundation_r = -1;
            foundation_w = -1;
        } else {
            foundation_r = fp[0];
            foundation_w = fp[1];
        }
    }
    #[cfg(not(feature = "forkd-test"))]
    {
        foundation_r = -1;
        foundation_w = -1;
    }

    // ITEM-105 #105.5 review (ask-claude.sh --diff), moved here (after
    // `foundation_w` exists) per the review's follow-up finding: a
    // *target* in `req.extra_child_fds` could equal `sw`, `ext_child`
    // or `foundation_w` -- all picked by the kernel's lowest-free-slot
    // rule at `pipe`/`socketpair` time, from the same `3..MAX_FD` range
    // `validate_extra_child_fds` draws targets from, so nothing already
    // rules this out. A collision would `dup2` an extra onto the
    // child's own status pipe, external-channel fd or (`forkd-test`
    // only) sweep-exempt probe fd, silently rerouting its status byte,
    // external-spawn traffic or crash-probe frames into the caller's
    // extra fd instead. `foundation_w` is `-1` outside `forkd-test`,
    // which no valid child fd (>= 3) can ever equal, so including it is
    // a harmless no-op in production. Refuse before `fork`.
    if plan::extra_child_fds_collide_with(&req.extra_child_fds, &[sw, ext_child, foundation_w]) {
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(ext_server);
            libc::close(ext_child);
            if foundation_r >= 0 {
                libc::close(foundation_r);
            }
            if foundation_w >= 0 {
                libc::close(foundation_w);
            }
        }
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    // Parent-side pre-fork baseline: prime the SHARED-vs-COW marker
    // to 0xAA, klog the parent's current ARGC/ARGV/HOOK bytes, and
    // hand the write-end to the child via the static. Any failure in
    // the probe path is gated on `slide_ok()` inside the dump so a
    // parent-side read never faults the server.
    #[cfg(feature = "forkd-test")]
    {
        crate::foundation_probe::parent_prime_marker();
        crate::foundation_probe::klog_parent_pre_fork("sh");
        crate::foundation_probe::set_child_write_fd(foundation_w);
    }

    // ITEM-248: the server's own ids and libthr's slot for them, read
    // before the fork for the child's correction.
    let before = psshd::platform::fork::before_fork();
    // SAFETY: fork() in a single-threaded process (no runtime, no std
    // thread has been started in the server).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = std::io::Error::last_os_error();
        #[cfg(feature = "forkd-test")]
        crate::foundation_probe::clear_child_write_fd();
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(ext_server);
            libc::close(ext_child);
            if foundation_r >= 0 {
                libc::close(foundation_r);
            }
            if foundation_w >= 0 {
                libc::close(foundation_w);
            }
        }
        return Err(e);
    }
    if pid == 0 {
        // CHILD: never returns. ITEM-248: correct libthr's thread id first.
        tid248_child_first("sh", &before, sw);
        body(req, stdio, sw, ext_child, dup2_plan.0, dup2_plan.1);
    }

    // PARENT.
    #[cfg(feature = "forkd-test")]
    crate::foundation_probe::clear_child_write_fd();
    unsafe {
        libc::close(sw); // the parent never writes the status pipe
        libc::close(stdio[0]);
        libc::close(stdio[1]);
        libc::close(stdio[2]);
        // ITEM-105 #105.5: the child dup2'd each of these onto its
        // validated target (or a scratch fd, now also closed in the
        // child); our own SCM_RIGHTS copies are no longer needed.
        for fd in extra_fds.iter().take(extra_count) {
            libc::close(*fd);
        }
        libc::close(ext_child); // the child owns its end
        if foundation_w >= 0 {
            libc::close(foundation_w); // the child owns the write end
        }
    }
    Ok(Command {
        pid,
        sock: fds[proto::FD_CMD_SOCK],
        status_r: sr,
        ext_fd: ext_server,
        rlim_r: -1,
        fmem_r: -1,
        is_applet: false,
        foundation_r,
    })
}

/// ITEM-248: a forked child's first act. Corrects libthr's cached thread
/// id (`psshd::platform::fork::child_correct`: one `forkd: tid248` line
/// before the write, one after, nothing in between). With the
/// `fork-tid-ids-only` feature the child then writes status byte 0 (so the
/// server reports `Exited(0)`, not a crash) and `_exit(0)`s before anything
/// else runs.
///
/// Async-signal-safe and allocation-free (CLAUDE.md "Child-process
/// scheme"): `thr_self`, `pthread_getthreadid_np` (a read of libthr's
/// per-thread structure), stack-buffer lines, the klog system call, one
/// `write`, `_exit`. No lock, condvar or thread before the id is corrected
/// (`docs/records/fork-tid-248.md`).
#[inline(always)]
fn tid248_child_first(route: &str, before: &psshd::platform::fork::BeforeFork, sw: c_int) {
    // SAFETY: called in the child of the fork `before` was read right before.
    unsafe { psshd::platform::fork::child_correct(route, before) };
    #[cfg(feature = "fork-tid-ids-only")]
    {
        let byte = [0u8];
        // SAFETY: one status byte to the still-open write end.
        unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
        // SAFETY: raw _exit, no atexit handlers, no std cleanup.
        unsafe { libc::_exit(0) };
    }
    #[cfg(not(feature = "fork-tid-ids-only"))]
    let _ = sw;
}

/// Reap every finished child and send `Exited` on its per-command socket.
fn reap_and_report(cmds: &mut Vec<Command>) {
    let mut i = 0;
    while i < cmds.len() {
        let mut status: c_int = 0;
        // SAFETY: plain syscall with a live out-param.
        let w = unsafe { libc::waitpid(cmds[i].pid, &mut status, libc::WNOHANG) };
        if w == cmds[i].pid {
            // Read any rlimit snapshot the applet child wrote before
            // dispatch (ITEM-065 residue instrument). Absent on the sh
            // fork path (rlim_r = -1); absent on an applet child that
            // crashed before its first write (no bytes in the pipe).
            if cmds[i].rlim_r >= 0 {
                klog_rlimits_from(cmds[i].rlim_r, cmds[i].pid);
            }
            if cmds[i].fmem_r >= 0 {
                klog_fmem_from(cmds[i].fmem_r, cmds[i].pid);
            }
            // ITEM-079 #79.2: read the foundation-probe frame AFTER
            // reap (write end is closed in the child, so read returns
            // on EOF) but BEFORE send_exited. A short frame prints
            // `foundation=short`; a complete frame prints the ARGC/
            // ARGV/HOOK/marker bytes. Then klog the parent's own
            // post-reap marker always (COW -> 0xAA, SHARED -> 0x55,
            // VM_INHERIT_NONE -> parent's page is untouched so still
            // 0xAA, plus the child's frame will be short).
            #[cfg(feature = "forkd-test")]
            {
                if cmds[i].foundation_r >= 0 {
                    crate::foundation_probe::klog_from(cmds[i].foundation_r, cmds[i].pid);
                    crate::foundation_probe::klog_parent_post_reap(cmds[i].pid);
                    // ITEM-079 #79.14: read the CURRENT bytes at HEAP_MARKER
                    // from the parent's own address space. Under COW: 0xAA
                    // (child's 0x55 landed in a private page). Under SHARED:
                    // 0x55 (child's write visible here).
                    crate::foundation_probe::klog_parent_post_reap_heap(cmds[i].pid);
                }
            }
            let byte = read_status_byte(cmds[i].status_r);
            let sock = cmds[i].sock;
            send_exited(sock, status, byte);
            let b = match byte {
                Some(v) => v.to_string(),
                None => "none".to_string(),
            };
            klog(&format!(
                "forkd: exit pid={} wait=0x{status:x} byte={b}",
                cmds[i].pid
            ));
            // ITEM-065 #65.16 safety net: the second-clap-payload-on-
            // same-boot crash (65.15 Run 2) comes back as `raw=0,
            // byte=none`, which `proto::decode_status` turns into
            // `ExitStatus::Crashed`. Run the host-tested
            // `fallback::decide_after_applet_exit` (same code the unit
            // tests exercise) on each exit: it flips the process-wide
            // fallback flag only on `Crashed` from a `ForkApplet` route
            // so future widened-applet requests land on the loader (see
            // `plan::external_route_with_fallback`). Always-safe applets
            // (`echo`/`false`/`true`) stay forked. The decision also
            // tells us whether to retry via loader -- production wiring
            // for that is deferred (no stdio to retry with at this
            // point), so we only honor `disable_future_applet_forks`.
            //
            // INVARIANT (ITEM-072 pi review 2026-11-23): the flag flip
            // below MUST stay inside the same `reap_and_report` loop
            // iteration as the `send_exited` above, with no early-return
            // between them. The 65.17 startup self-check's client sees
            // `Exited(139)` as soon as `send_exited` fires; the server
            // is single-threaded and the `poll()` that admits the next
            // user `Run` only resumes after this iteration returns, so
            // the flag is guaranteed to be set before the next widened-
            // applet request is dispatched. Reordering (or splitting the
            // flip out to a separate tick) would let the user's first
            // post-restart widened applet re-enter `fork_applet` and
            // crash visibly, which is exactly what 65.16 exists to
            // prevent.
            let route_taken = if cmds[i].is_applet {
                forkd::fallback::RouteTaken::ForkApplet
            } else {
                forkd::fallback::RouteTaken::ForkSh
            };
            let exit_shape = match proto::decode_status(status, byte) {
                process::ExitStatus::Crashed => forkd::fallback::ExitShape::Crashed,
                _ => forkd::fallback::ExitShape::Normal,
            };
            let decision = forkd::fallback::decide_after_applet_exit(
                route_taken,
                exit_shape,
                // No way to tell from the server whether the applet
                // wrote to its stdout before crashing; assume "no
                // output yet" for the decision so the retry bit is
                // true in the shape production would need, even though
                // the wiring is deferred.
                false,
                false,
            );
            if decision.disable_future_applet_forks
                && forkd::fallback::mark_applet_fork_disabled()
            {
                klog("forkd: applet fork crashed; falling back to loader for this process");
            }
            unsafe {
                libc::close(cmds[i].sock);
                libc::close(cmds[i].status_r);
                if cmds[i].ext_fd >= 0 {
                    libc::close(cmds[i].ext_fd);
                }
                if cmds[i].rlim_r >= 0 {
                    libc::close(cmds[i].rlim_r);
                }
                if cmds[i].fmem_r >= 0 {
                    libc::close(cmds[i].fmem_r);
                }
                if cmds[i].foundation_r >= 0 {
                    libc::close(cmds[i].foundation_r);
                }
            }
            cmds.swap_remove(i);
            // swap_remove moved the last element into i; do not advance.
        } else {
            i += 1;
        }
    }
}

/// Reap every child before the server exits (the caller is gone). Each
/// gets a best-effort `Exited`; a child still running is killed first.
fn reap_all(cmds: &mut Vec<Command>) {
    for c in cmds.drain(..) {
        // A still-running child's client is gone: kill it.
        unsafe { libc::kill(c.pid, libc::SIGKILL) };
        let mut status: c_int = 0;
        // SAFETY: blocking waitpid for the last reap.
        let _ = unsafe { libc::waitpid(c.pid, &mut status, 0) };
        if c.rlim_r >= 0 {
            klog_rlimits_from(c.rlim_r, c.pid);
        }
        if c.fmem_r >= 0 {
            klog_fmem_from(c.fmem_r, c.pid);
        }
        #[cfg(feature = "forkd-test")]
        {
            if c.foundation_r >= 0 {
                crate::foundation_probe::klog_from(c.foundation_r, c.pid);
                crate::foundation_probe::klog_parent_post_reap(c.pid);
                // ITEM-079 #79.14: heap-marker read in the parent, as above.
                crate::foundation_probe::klog_parent_post_reap_heap(c.pid);
            }
        }
        let byte = read_status_byte(c.status_r);
        send_exited(c.sock, status, byte);
        unsafe {
            libc::close(c.sock);
            libc::close(c.status_r);
            if c.ext_fd >= 0 {
                libc::close(c.ext_fd);
            }
            if c.rlim_r >= 0 {
                libc::close(c.rlim_r);
            }
            if c.fmem_r >= 0 {
                libc::close(c.fmem_r);
            }
            if c.foundation_r >= 0 {
                libc::close(c.foundation_r);
            }
        }
    }
}

/// Handle one event on a per-command socket: a `Kill` message, or EOF
/// (the client closed it before `Exited`), both of which signal the
/// child.
fn handle_cmd_sock(cmds: &mut [Command], i: usize, revents: i16) {
    let (sock, pid) = (cmds[i].sock, cmds[i].pid);

    // HUP/ERR/NVAL without POLLIN: the peer is gone.
    if revents & libc::POLLIN == 0 {
        klog(&format!("forkd: cmd {pid} peer closed before exit; kill"));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        return;
    }

    let mut fds = Vec::new();
    match proto::recv_frame(sock, &mut fds) {
        Ok(body) => match proto::decode_client_msg(&body) {
            Ok(proto::ClientMsg::Kill(sig)) => {
                klog(&format!("forkd: kill pid={pid} sig={sig}"));
                unsafe { libc::kill(pid, sig) };
            }
            Err(e) => klog(&format!("forkd: bad client message: {e}")),
        },
        Err(e) => {
            // EOF or error: the client is gone; kill the child.
            klog(&format!("forkd: cmd {pid} socket closed before exit: {e}; kill"));
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    for f in &fds {
        unsafe { libc::close(*f) };
    }
}

/// Handle one frame on a forked child's external channel: the child's own
/// `process::spawn` (a nested `sh`, a fork-safe applet, or an external)
/// comes back here. Routing lives in `plan::external_route` (ITEM-065
/// #65.3, D2(a) + D7): `ForkSh` goes through `fork_command`;
/// `ForkApplet` goes through `fork_applet`; `Loader` goes through
/// `spawn_external`.
fn handle_external_channel(
    cmds: &mut Vec<Command>,
    externals: &mut Vec<External>,
    ext_fd: c_int,
    bin_dir: Option<&std::path::Path>,
) {
    let mut fds: Vec<c_int> = Vec::new();
    let body = match proto::recv_frame(ext_fd, &mut fds) {
        Ok(b) => b,
        Err(e) => {
            klog(&format!("forkd: recv on external channel failed: {e}"));
            reject_run(&fds, libc::EINVAL);
            return;
        }
    };

    let run = match proto::decode_run(&body) {
        Ok(r) => r,
        Err(e) => {
            klog(&format!("forkd: bad external Run frame: {e}"));
            reject_run(&fds, libc::EINVAL);
            return;
        }
    };

    if fds.len() < proto::RUN_FD_COUNT {
        // No per-command socket to reply on: the client's first-reply
        // bound ends its wait (#106.3).
        klog("forkd: external Run with fewer than four fds; rejected");
        for f in &fds {
            unsafe { libc::close(*f) };
        }
        return;
    }

    // ITEM-105 #105.4: same fd-count-vs-declared-extras check as
    // `handle_control`, for the same reason -- this frame's declared
    // `extra_fds.len()` must match what was actually carried by
    // SCM_RIGHTS, checked before `validate_request` and before routing.
    if fds.len() != proto::RUN_FD_COUNT + run.extra_fds.len() {
        klog(&format!(
            "forkd: external Run fd count {} does not match RUN_FD_COUNT ({}) + extra_fds.len() ({}); rejected",
            fds.len(),
            proto::RUN_FD_COUNT,
            run.extra_fds.len(),
        ));
        reject_run(&fds, libc::EINVAL);
        return;
    }

    let req = match plan::validate_request(&run) {
        Ok(r) => r,
        Err(e) => {
            klog(&format!("forkd: invalid external request: {e}"));
            let sock = fds[proto::FD_CMD_SOCK];
            send_spawn_failed(sock, e.errno());
            for f in &fds {
                unsafe { libc::close(*f) };
            }
            return;
        }
    };

    // Routing (ITEM-065 #65.3, D2(a) + D7). argv0 is a UTF-8 string
    // (validated path lives in req.path); the route is decided purely
    // on strings, no syscalls.
    // Non-UTF-8 argv0: "" falls back to the loader. Safe default
    // (external_route with a weird argv0 would also miss the
    // `sh` check and land on Loader given no bin_dir match).
    let argv0_str = req.argv[0].to_str().unwrap_or_default();
    // ITEM-065 #65.16 safety net: once the process-wide fallback flag
    // is set, widened applets route to Loader; the always-safe set
    // (echo/false/true) and the coreutils multicall stay forked.
    let route = plan::external_route_with_fallback(
        &req.path,
        argv0_str,
        bin_dir,
        forkd::fallback::applet_fork_disabled(),
    );

    match route {
        plan::ExternalRoute::ForkSh => {
            if cmds.len() >= MAX_CMDS {
                klog("forkd: too many concurrent commands; rejected");
                let sock = fds[proto::FD_CMD_SOCK];
                send_spawn_failed(sock, libc::ENOMEM);
                for f in &fds {
                    unsafe { libc::close(*f) };
                }
                return;
            }
            match fork_command(&req, &fds) {
                Ok(cmd) => {
                    send_started(cmd.sock, cmd.pid);
                    klog(&format!("forkd: start (nested sh) pid={}", cmd.pid));
                    cmds.push(cmd);
                }
                Err(e) => {
                    klog(&format!("forkd: nested fork failed: {e}"));
                    let sock = fds[proto::FD_CMD_SOCK];
                    send_spawn_failed(sock, errno_of(&e));
                    for f in &fds {
                        unsafe { libc::close(*f) };
                    }
                }
            }
        }
        plan::ExternalRoute::ForkApplet => {
            if cmds.len() >= MAX_CMDS {
                klog("forkd: too many concurrent commands; rejected");
                let sock = fds[proto::FD_CMD_SOCK];
                send_spawn_failed(sock, libc::ENOMEM);
                for f in &fds {
                    unsafe { libc::close(*f) };
                }
                return;
            }
            match fork_applet(&req, &fds) {
                Ok(cmd) => {
                    send_started(cmd.sock, cmd.pid);
                    klog(&format!("forkd: start (applet) pid={}", cmd.pid));
                    cmds.push(cmd);
                }
                Err(e) => {
                    klog(&format!("forkd: applet fork failed: {e}"));
                    let sock = fds[proto::FD_CMD_SOCK];
                    send_spawn_failed(sock, errno_of(&e));
                    for f in &fds {
                        unsafe { libc::close(*f) };
                    }
                }
            }
        }
        plan::ExternalRoute::Loader => {
            if externals.len() >= MAX_CMDS {
                klog("forkd: too many concurrent externals; rejected");
                let sock = fds[proto::FD_CMD_SOCK];
                send_spawn_failed(sock, libc::ENOMEM);
                for f in &fds {
                    unsafe { libc::close(*f) };
                }
                return;
            }
            match spawn_external(&req, &fds) {
                Ok(ext) => {
                    send_started(ext.sock, ext.pid);
                    klog(&format!("forkd: external start pid={}", ext.pid));
                    // The loader dup'd the stdio fds and each extra
                    // (ITEM-105 #105.4: `spawn_external` put the extras
                    // in `cmd.extra_fds` as `(child_fd, received_fd)`
                    // pairs; `process::spawn` dup's `received_fd` into
                    // the child and leaves our copy for us to close,
                    // same contract as the stdio triple) -- close our
                    // copies of all of them. `fds[FD_CMD_SOCK]` is kept
                    // (it is `ext.sock`, reaped later); nothing above
                    // index `RUN_FD_COUNT + req.extra_child_fds.len()`
                    // exists in `fds` (checked at frame-receive time).
                    unsafe {
                        libc::close(fds[proto::FD_STDIN]);
                        libc::close(fds[proto::FD_STDOUT]);
                        libc::close(fds[proto::FD_STDERR]);
                        for i in 0..req.extra_child_fds.len() {
                            libc::close(fds[proto::RUN_FD_COUNT + i]);
                        }
                    }
                    externals.push(ext);
                }
                Err(e) => {
                    klog(&format!("forkd: external spawn failed: {e}"));
                    let sock = fds[proto::FD_CMD_SOCK];
                    send_spawn_failed(sock, errno_of(&e));
                    for f in &fds {
                        unsafe { libc::close(*f) };
                    }
                }
            }
        }
    }
}

/// Loader-spawn one external on a forked `sh`'s behalf. The server is
/// forkd-disabled, so `process::spawn` routes to the loader.
///
/// ITEM-105 #105.4, design call 3: refuses any child fd number
/// `crate::launcher::unsafe_extra_fd` refuses for this exact loader
/// hijack vehicle -- i.e. everything above 2 except
/// `launcher::SAFE_EXTRA_FDS` (`{10, 1023}`; `spawner.rs`'s own
/// `launcher::unsafe_extra_fd` call on the non-forkd path uses the same
/// rule). Design call 3's prose named "3, 4 and 5" as the refused set
/// (3 and 5 crash the loader before the child reaches `main()`; 4
/// installs but the byte never arrives at the parent -- live #48.4,
/// `docs/records/extra-descriptors-48.md`), but that is only the
/// smallest 3 members of the actually-refused set: a hardcoded `3 | 4 |
/// 5` match would have let fd 6, 7, 1022, etc. through this route
/// uninspected, each presumably as unsafe on this loader as 3/4/5 are
/// (nothing in #48.4's finding or `launcher.rs`'s own doc comment
/// suggests those numbers are special cases -- `SAFE_EXTRA_FDS` is an
/// allowlist of exactly two proven-safe numbers, not a denylist of
/// three proven-unsafe ones). Reusing the real rule here instead of
/// restating a guessed subset of it keeps the two call sites from
/// drifting apart (found by ask-claude.sh --diff reviewing #105.4,
/// 2026-12-03; recorded in ITEM-105.md's "Which row unblocks what" for
/// the maintainer to confirm before 105.8's live run). A forked child
/// (`fork_command`/`fork_applet`, wired in #105.5) has no such limit;
/// this restriction is specific to the loader route.
fn spawn_external(req: &plan::ValidatedRequest, fds: &[c_int]) -> std::io::Result<External> {
    if crate::launcher::unsafe_extra_fd(req.extra_child_fds.iter().copied()).is_some() {
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    let mut cmd = process::Command::new(req.path.clone());
    cmd.argv = req.argv.clone();
    cmd.env = req.env.clone();
    cmd.cwd = req
        .cwd
        .clone()
        .map(|c| PathBuf::from(std::ffi::OsStr::from_bytes(c.as_bytes())));

    // ITEM-105 #105.4: wire the validated extras into
    // `Command::extra_fds` as `(child_fd, received_fd)` pairs --
    // `received_fd` is this server's own copy of the fd it received by
    // SCM_RIGHTS at `fds[RUN_FD_COUNT + i]`, in the same order
    // `req.extra_child_fds` names their child numbers (`plan::child_stdio`'s
    // contract). `req.extra_child_fds` is already validated (>= 3, < MAX_FD,
    // no duplicates, at most `proto::MAX_EXTRA_FDS` -- the size of this
    // array) by `plan::validate_extra_child_fds`, so every index here is
    // in bounds. `process::spawn`'s own `validate_extra_fds` re-checks
    // the same shape defensively; `loader_spawn` dup's `received_fd` into
    // the child, and this function's caller
    // (`handle_external_channel`'s `Loader` arm) closes the server's
    // copy of `received_fd` afterward on every exit path.
    for (i, &child_fd) in req.extra_child_fds.iter().enumerate() {
        cmd.extra_fds[i] = Some((child_fd, fds[proto::RUN_FD_COUNT + i]));
    }

    let stdio = process::Stdio {
        stdin: process::StdioFd::Fd(fds[proto::FD_STDIN]),
        stdout: process::StdioFd::Fd(fds[proto::FD_STDOUT]),
        stderr: process::StdioFd::Fd(fds[proto::FD_STDERR]),
    };

    let child = process::spawn(&cmd, stdio)?;
    let pid = child.pid();
    Ok(External { child, sock: fds[proto::FD_CMD_SOCK], pid })
}

/// Fork one in-process applet (ITEM-065 #65.4, D2(a)+D7). Mirrors
/// `fork_command` but:
///  - no external-channel socketpair: an applet does not call
///    `process::spawn` itself, so there is nothing to route back;
///  - the child runs `coreutils::dispatch` via `applet_child_main`
///    instead of brush; and
///  - the returned `Command` carries `ext_fd = -1` (the server's close
///    sweeps and poll setup already guard on `>= 0`).
///
/// On success the parent has closed the received stdio fds and the
/// status write end, and keeps the per-command socket and the status
/// read end -- the same shape as `fork_command` minus the ext channel.
fn fork_applet(req: &plan::ValidatedRequest, fds: &[c_int]) -> std::io::Result<Command> {
    let mut sp = [0i32; 2];
    // SAFETY: two-int out-array.
    if unsafe { libc::pipe(sp.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let (sr, sw) = (sp[0], sp[1]);

    // Rlimit-pipe (ITEM-065 residue instrument, 2026-11-22): the applet
    // child writes a fixed 80-byte snapshot of its own `getrlimit`
    // values to `rlw` before `dispatch`; the server reads `rlr` after
    // reap in `reap_and_report`/`reap_all` and klogs them. A pipe()
    // failure here is a distinct outcome from a fork() failure
    // below (same shape as `fork_applet_probe`).
    let mut rp = [0i32; 2];
    if unsafe { libc::pipe(rp.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::close(sr);
            libc::close(sw);
        }
        return Err(e);
    }
    let (rlr, rlw) = (rp[0], rp[1]);

    // Fmem/budget-pipe (ITEM-066 row 66.1 residue instrument,
    // 2026-11-22; widened to the 66.5 shape with per-resource
    // BudgetInfo entries + errno-labelled rc). Same shape as the
    // rlimit pipe. The applet child writes a fixed
    // `proto::FMEM_SNAPSHOT_LEN`-byte snapshot (budget_get(0,
    // &mut [BudgetInfo; 10]) picking Dmem/Vmem/Fmem, and
    // get_resident_fmem_count(getpid(), &resident, &mapped)) to `fmw`
    // before `dispatch`; the server klogs them after reap via
    // `klog_fmem_from`. Separate pipe so a short write on one snapshot
    // does not leave the other's reader blocked on a partial frame.
    let mut fmp = [0i32; 2];
    if unsafe { libc::pipe(fmp.as_mut_ptr()) } != 0 {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(rlr);
            libc::close(rlw);
        }
        return Err(e);
    }
    let (fmr, fmw) = (fmp[0], fmp[1]);

    // ITEM-079 #79.2 foundation-probe pipe (forkd-test only). pipe()
    // failure here falls through to a `-1` fd pair; the fork still
    // proceeds and the parent reaps a `foundation=short` after.
    let (foundation_r, foundation_w): (c_int, c_int);
    #[cfg(feature = "forkd-test")]
    {
        let mut fp = [0i32; 2];
        if unsafe { libc::pipe(fp.as_mut_ptr()) } != 0 {
            foundation_r = -1;
            foundation_w = -1;
        } else {
            foundation_r = fp[0];
            foundation_w = fp[1];
        }
    }
    #[cfg(not(feature = "forkd-test"))]
    {
        foundation_r = -1;
        foundation_w = -1;
    }

    // ITEM-105 #105.5: see the matching comment in `fork_command_inner`
    // -- `extra_dup2_plan` below turns the received extras plus
    // `req.extra_child_fds` into the dup2 steps `applet_child_main`
    // runs.
    let (stdio, extra_fds, extra_count) = match plan::child_stdio(fds, &req.extra_child_fds) {
        Ok(s) => s,
        Err(e) => {
            unsafe {
                libc::close(sr);
                libc::close(sw);
                libc::close(rlr);
                libc::close(rlw);
                libc::close(fmr);
                libc::close(fmw);
                if foundation_r >= 0 {
                    libc::close(foundation_r);
                }
                if foundation_w >= 0 {
                    libc::close(foundation_w);
                }
            }
            return Err(std::io::Error::from_raw_os_error(e.errno()));
        }
    };

    // ITEM-105 #105.5, gap 2: see `fork_command_inner`'s identical
    // check and its commit message for the fd-allocation argument that
    // rules out the other two gap-2 sub-cases without a runtime check.
    if !plan::extra_received_fds_valid(&extra_fds[..extra_count]) {
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(rlr);
            libc::close(rlw);
            libc::close(fmr);
            libc::close(fmw);
            if foundation_r >= 0 {
                libc::close(foundation_r);
            }
            if foundation_w >= 0 {
                libc::close(foundation_w);
            }
        }
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    // ITEM-105 #105.5 review (ask-claude.sh --diff): see
    // `fork_command_inner`'s identical check -- a target in
    // `req.extra_child_fds` could equal `sw`, `rlw` or `fmw` (all
    // picked by the kernel's lowest-free-slot rule from the same
    // `3..MAX_FD` range extras draw targets from). `foundation_w` is
    // `-1` outside `forkd-test`, which no valid child fd (>= 3) can
    // ever equal, so including it unconditionally is a harmless no-op
    // in the production build.
    if plan::extra_child_fds_collide_with(&req.extra_child_fds, &[sw, rlw, fmw, foundation_w]) {
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(rlr);
            libc::close(rlw);
            libc::close(fmr);
            libc::close(fmw);
            if foundation_r >= 0 {
                libc::close(foundation_r);
            }
            if foundation_w >= 0 {
                libc::close(foundation_w);
            }
        }
        return Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
    }

    // Build the child's dup2 plan in the PARENT, before `libc::fork`.
    let dup2_plan = plan::extra_dup2_plan(&extra_fds[..extra_count], &req.extra_child_fds);

    // Parent-side pre-fork baseline for the applet route: prime the
    // SHARED-vs-COW marker to 0xAA, klog the parent's current ARGC/
    // ARGV/HOOK bytes, and hand the write-end to the child via the
    // static. Same shape as the `sh` fork route above.
    #[cfg(feature = "forkd-test")]
    {
        crate::foundation_probe::parent_prime_marker();
        crate::foundation_probe::klog_parent_pre_fork("applet");
        crate::foundation_probe::set_child_write_fd(foundation_w);
    }

    // ITEM-248: the server's own ids and libthr's slot for them, read
    // before the fork for the child's correction.
    let before = psshd::platform::fork::before_fork();
    // SAFETY: fork() in a single-threaded process (no runtime, no std
    // thread has been started in the server).
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let e = std::io::Error::last_os_error();
        #[cfg(feature = "forkd-test")]
        crate::foundation_probe::clear_child_write_fd();
        unsafe {
            libc::close(sr);
            libc::close(sw);
            libc::close(rlr);
            libc::close(rlw);
            libc::close(fmr);
            libc::close(fmw);
            if foundation_r >= 0 {
                libc::close(foundation_r);
            }
            if foundation_w >= 0 {
                libc::close(foundation_w);
            }
        }
        return Err(e);
    }
    if pid == 0 {
        // CHILD: never returns. ITEM-248: correct libthr's thread id first.
        tid248_child_first("applet", &before, sw);
        applet_child_main(req, stdio, sw, rlw, fmw, dup2_plan.0, dup2_plan.1);
    }

    // PARENT.
    #[cfg(feature = "forkd-test")]
    crate::foundation_probe::clear_child_write_fd();
    unsafe {
        libc::close(sw); // the parent never writes the status pipe
        libc::close(rlw); // nor the rlimit pipe
        libc::close(fmw); // nor the fmem pipe
        libc::close(stdio[0]);
        libc::close(stdio[1]);
        libc::close(stdio[2]);
        // ITEM-105 #105.5: the child dup2'd each of these onto its
        // validated target (or a scratch fd, now also closed in the
        // child); our own SCM_RIGHTS copies are no longer needed.
        for fd in extra_fds.iter().take(extra_count) {
            libc::close(*fd);
        }
        if foundation_w >= 0 {
            libc::close(foundation_w);
        }
    }
    Ok(Command {
        pid,
        sock: fds[proto::FD_CMD_SOCK],
        status_r: sr,
        ext_fd: -1,
        rlim_r: rlr,
        fmem_r: fmr,
        is_applet: true,
        foundation_r,
    })
}

/// Force-crash trigger (ITEM-072, forkd-test builds only). Checks a
/// sentinel file; on hit, `_exit(0)` without writing the status byte,
/// so the server's `read_status_byte` returns `None` and the raw wait
/// status is `0`, which `proto::decode_status(0, None)` classifies as
/// `ExitStatus::Crashed` -- the natural production applet-crash shape.
/// See the module-level invocation in `applet_child_main`.
///
/// Using `libc::unlink` (one async-signal-safe syscall) instead of
/// `std::fs::remove_file` keeps the operation allocation-free; the
/// child body already runs plain std after this point. Returns
/// without side effects when the sentinel is absent (ENOENT).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn maybe_force_crash_applet() {
    // NUL-terminated absolute path; `unlink(2)` takes a C string.
    let path = b"/data/psshd/forkd-force-crash\0";
    // SAFETY: valid NUL-terminated string, one syscall; result is
    // discarded on ENOENT. On success (file existed and was removed)
    // exit before writing the status byte; the parent's
    // `read_status_byte` returns `None` and `decode_status(0, None)`
    // classifies this as `Crashed` (see `proto::decode_status`).
    let rc = unsafe { libc::unlink(path.as_ptr() as *const _) };
    if rc == 0 {
        // SAFETY: raw `_exit` -- no atexit handlers, no std cleanup,
        // no status byte written to `sw`. The caller's normal exit
        // path (which writes the status byte) is not reached.
        unsafe { libc::_exit(0) };
    }
}

/// The forked applet child (ITEM-065 #65.4): budget reset, dup2 the
/// received stdio onto 0/1/2, place every extra fd this request carried
/// at its validated target (`dup2_steps[..dup2_len]`, ITEM-105 #105.5),
/// close every other fd except the status-pipe write end and the
/// extras just placed, apply env and cwd, run the applet in-process via
/// `coreutils::dispatch` (basename of `req.path` is the applet name,
/// validated by `plan::external_route_with_fallback` to be in a fork-safe
/// applet list or
/// literally `coreutils`), flush, write the status byte and `_exit`.
///
/// Like `child_main`, this runs in a fork() child of a single-threaded
/// server process, so normal Rust std is safe here -- CLAUDE.md's
/// "Child-process scheme" child-side rules apply to children of a
/// multi-threaded parent, not this one.
fn applet_child_main(
    req: &plan::ValidatedRequest,
    stdio: [c_int; 3],
    sw: c_int,
    rlw: c_int,
    fmw: c_int,
    dup2_steps: [(c_int, c_int); plan::MAX_DUP2_STEPS],
    dup2_len: usize,
) -> ! {
    // ITEM-079 #79.2 foundation probe (forkd-test only). FIRST act of
    // the child: before install_fork_child_panic_hook, before budget_set,
    // before any Rust panic path, dump the current bytes of libstd
    // ARGC/ARGV/HOOK and the SHARED-vs-COW marker to the probe pipe.
    // Strictly async-signal-safe: fixed stack buffer, libc::write +
    // libc::syscall only, no alloc / panic / std lock.
    // See docs/records/foundation-review-79.md "Foundation review (#79.1)" "What 79.2
    // should dump" for the spec. HOOK can be Custom+garbage at this
    // point (74.1b evidence); this code never calls through a hook
    // slot and never panics so the corruption cannot fire here.
    //
    // ITEM-079 #79.6 extends this probe: installs a SIGSEGV capture
    // handler FIRST, then after install_fork_child_panic_hook writes
    // a second HOOK-anchor frame (post-install), then before dispatch
    // writes a third (pre-dispatch). The capture handler's crash
    // frame, written to the same pipe, carries r14 + *(r14+0x28) at
    // the actual panic site.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    let probe_fd = {
        let fd = crate::foundation_probe::take_child_write_fd();
        if fd >= 0 {
            // SAFETY: fd was set by the parent just before fork;
            // write path is async-signal-safe.
            unsafe { crate::foundation_probe::child_write_frame(fd, 0) };
            // ITEM-079 #79.14: heap-COW probe. Writes a 0x14 frame to
            // the same pipe. NOT strictly async-signal-safe (it calls
            // Sony libc malloc for the child's own Box::leak), but
            // safe here because the fork server is single-threaded at
            // fork time, so no heap mutex can be held (pi review
            // 2026-11-24). Keep BEFORE install_fork_child_panic_hook
            // so the 0x14 frame always lands even when the hook path
            // later crashes.
            unsafe { crate::foundation_probe::child_write_heap_probe_frame(fd) };
            // #79.6: install the crash handler BEFORE anything that
            // can crash through a dyn-Fn vtable, including set_hook
            // itself. Share the foundation probe's pipe (same fd),
            // so all frames land in one stream the server reads
            // post-reap.
            crate::panic_capture::set_child_crash_write_fd(fd);
            crate::panic_capture::install_crash_capture();
        }
        fd
    };

    // ITEM-074 #74.2 (2026-11-23): install a null-safe panic hook as
    // the first thing the fork child does. #74.1b caught a fork-child
    // SIGSEGV in `std::panicking::panic_with_hook` at `callq
    // *0x28(%r14)` (Checked via core dump + unstripped symbolize) --
    // r14 was loaded from the `HOOK+0x10` fat-pointer slot, 0x28 is
    // the Fn::call vtable offset. HOOK's `Hook::Custom` enum tag was
    // set but its boxed vtable was garbage in the fork child
    // (libstd .bss COW residue, same class as #69/#71 fork-child
    // state inconsistencies). Installing `set_hook` here overwrites
    // the corrupted enum tag with a fresh valid Custom(Box<...>) that
    // short-circuits the default_hook's formatting/backtrace path.
    // `panic = "abort"` is already set in Cargo.toml but does NOT
    // skip the hook (panic_with_hook runs the hook FIRST, then
    // __rust_start_panic). Placed BEFORE budget_set (whose failure
    // path runs libc write/exit, not Rust panics) and BEFORE the
    // force-crash trigger (which explicitly _exit's, not panics).
    crate::panic_hook::install_fork_child_panic_hook();

    // ITEM-079 #79.6 second anchor: HOOK right after install
    // returned. This records whether set_hook actually wrote the
    // Custom box into the child's own COW-broken copy of HOOK.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    if probe_fd >= 0 {
        unsafe {
            crate::foundation_probe::child_write_hook_at_anchor(
                probe_fd,
                crate::foundation_probe::HOOK_TAG_POST_INSTALL,
            );
        }
    }

    // Force-crash trigger (ITEM-072, forkd-test builds only): if the
    // sentinel file `/data/psshd/forkd-force-crash` exists, unlink it
    // and `_exit(0)` WITHOUT writing the status byte. The server's
    // `reap_and_report` sees `wait=0x0000` + empty status pipe, which
    // `proto::decode_status` returns as `ExitStatus::Crashed` -- the
    // natural production crash shape (ITEM-065 Run 2 aged-boot applet
    // crashes). Both the 65.17 startup self-check and the 65.16
    // server-side `APPLET_FORK_DISABLED` flip then observe the exact
    // same `Crashed` input they would in production, without an actual
    // SIGSEGV + console coredump (which would taint the baseline).
    // Placed first so the trigger fires even if `budget_set(0)` would
    // have failed below. Not emitted in builds without `forkd-test`
    // (satisfies ITEM-072's DoD "a production build has no trigger
    // symbol").
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    maybe_force_crash_applet();

    // Console per-process accounting: reset first (CLAUDE.md
    // "Child-process scheme"). ITEM-065 #65.9 instrument (2026-11-22):
    // the aged-console 10/10 crash shape (raw 0, no status byte) is
    // consistent with budget_set silently failing and a later heavy
    // syscall tripping Syscore -- so on failure, write errno to the
    // status pipe and `_exit(STATUS_BUDGET_FAILED)` (parent sees
    // raw=0x6500 + byte=errno, distinct from a crash). sw is still the
    // open status-pipe write end from the parent; no allocation.
    if let Err(e) = budget::budget_set(0) {
        let byte = [e as u8];
        // SAFETY: one status byte to the still-open write end.
        unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
        // SAFETY: raw _exit, no atexit handlers, no std cleanup.
        unsafe { libc::_exit(STATUS_BUDGET_FAILED as c_int) };
    }

    // Rlimit snapshot (ITEM-065 residue instrument, 2026-11-22). Before
    // any allocating work -- so the writer stays on the strict
    // CLAUDE.md "Child-process scheme" discipline (fixed stack buffer,
    // `write(2)` only, async-signal-safe) -- capture the inherited
    // rlimits (RLIMIT_AS, DATA, NPROC, NOFILE, STACK) and send them to
    // the server through `rlw`. The server reads them after reap
    // (`klog_rlimits_from`). The write result is discarded: a short
    // write is best-effort; the child must not block or panic here.
    write_rlimits_async_signal_safe(rlw);

    // Fmem/budget snapshot (ITEM-066 row 66.1/66.5 residue instrument,
    // 2026-11-22). Same strict discipline as the rlimit write; the
    // server klogs it after reap via `klog_fmem_from`. The widened
    // 66.5 layout carries Dmem/Vmem/Fmem BudgetInfo entries + the
    // resident/mapped page pair with labelled errnos (ITEM-066 66.4
    // spec; `platform::budget` module doc).
    write_fmem_async_signal_safe(fmw);

    // SAFETY: dup2 to fixed descriptors 0/1/2.
    unsafe {
        libc::dup2(stdio[0], 0);
        libc::dup2(stdio[1], 1);
        libc::dup2(stdio[2], 2);
    }

    // ITEM-105 #105.5: place every extra fd this request carried at its
    // validated child target, right after the stdio dup2 and before the
    // close sweep below so the sweep cannot touch any of them first.
    // See `run_extra_dup2_plan`'s doc comment for the ordering and
    // scratch-fd argument; a no-op when this request had no extras.
    run_extra_dup2_plan(dup2_steps, dup2_len, sw);

    // Close everything from 3 up except the status-pipe write end and
    // the extras just placed. This drops the original copies of the
    // received stdio fds, the per-command socket, the status-pipe read
    // end and every other socket the server was holding. The rlimit-
    // pipe and fmem-pipe write ends are closed on purpose: their data
    // is already in each pipe, and the parent needs EOF to finish
    // reading.
    for fd in 3..MAX_FD {
        if plan::child_should_close(fd, sw, &req.extra_child_fds) {
            // ITEM-079 #79.6: exempt the probe pipe from the sweep so
            // the post-sweep pre-dispatch anchor + the SIGSEGV
            // handler's crash frame can still write (pi review
            // 2026-11-24 called out that a closed write-end turns
            // every later write into EBADF -- the "server holds the
            // read end" comment I wrote was wrong). The probe fd is
            // only live under `forkd-test`.
            #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
            if fd == probe_fd {
                continue;
            }
            // SAFETY: close() on a closed fd returns EBADF harmlessly.
            unsafe { libc::close(fd) };
        }
    }

    apply_env(&req.env);
    if let Some(cwd) = &req.cwd {
        // SAFETY: cwd is a NUL-terminated C string.
        if unsafe { libc::chdir(cwd.as_ptr()) } != 0 {
            let _ = writeln!(std::io::stderr(), "sh: chdir failed");
        }
    }

    // ITEM-079 #79.13: after apply_env (which has already written
    // ENV_LOCK on HOOK's page, legitimately) and after
    // install_fork_child_panic_hook (which wrote HOOK itself),
    // write-protect HOOK's .bss page so any later store into that
    // page faults AT ITS OWN INSTRUCTION. Syscore's prosperodmp
    // then captures the faulting trapframe (the in-process SIGSEGV
    // handler does not fire on PS5; see docs/records/foundation-review-79.md 79.6).
    // No-op when the `hook-wp` feature is off.
    #[cfg(all(feature = "hook-wp", target_vendor = "sie"))]
    crate::hook_wp::install(crate::foundation_probe::hook_addr_resolved());

    // Applet name: basename of req.path (validated by external_route
    // to be a known applet). coreutils::dispatch takes the applet name
    // and an iterator of OsString args (args[0] is the applet name).
    let applet = match req.path.file_name().and_then(|s| s.to_str()) {
        Some(s) => s,
        None => {
            // Should not happen: external_route only returns
            // ForkApplet when file_name().to_str() was Some(_).
            let _ = writeln!(std::io::stderr(), "sh: applet name unavailable");
            let byte = [127u8];
            unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
            unsafe { libc::_exit(127) };
        }
    };

    // ITEM-069 #69.2 fix: feed uucore the applet's real argv.
    //
    // Root cause (docs/records/wall-1-66-71.md "Wall-1 empty argv"): on a seeded
    // boot the forked applet child's `std::env::args_os()` can come
    // back empty (COW residue on either the argv scratch page from
    // the loader's argv_hijack, or the libstd `.bss` page carrying
    // its `ARGC`/`ARGV` atomics). uucore's `ARGV` LazyLock
    // then caches an empty `Vec<OsString>`, and `EXECUTION_PHRASE` /
    // `UTIL_NAME` index `ARGV[0]` and panic; `panic=abort` on this
    // target turns the panic into SIGABRT -> Syscore coredump-and-
    // reap (Wall 1).
    //
    // The vendored uucore 0.13.0 (`contrib/uucore-0.13.0`, applied
    // via `[patch.crates-io]` in Cargo.toml) exposes
    // `uucore::set_fork_child_argv`. Called BEFORE any uucore code
    // forces `ARGV` (and before the `coreutils::dispatch` call
    // below, which is the first path that forces it in this child),
    // the vendored `ARGV` LazyLock reads this slot instead of
    // `std::env::args_os()`. End result: the uucore ARGV is
    // non-empty and matches the applet's real argv; the panic cannot
    // fire regardless of what `std::env::args_os()` returns in the
    // child. This is the DoD's "(b) the applet path no longer reads
    // std::env::args_os()" branch.
    let args: Vec<std::ffi::OsString> = req
        .argv
        .iter()
        .map(|a| std::ffi::OsString::from(std::ffi::OsStr::from_bytes(a.as_bytes())))
        .collect();
    uucore::set_fork_child_argv(&args);

    // ITEM-079 #79.6 third anchor: HOOK just before dispatch runs,
    // so if dispatch or any downstream init re-writes HOOK we can
    // tell. Also closes the probe fd here (the server already has
    // its end), so the crash handler's fd (shared with us) stops
    // pointing at a now-closed descriptor. We keep the handler's
    // CHILD_CRASH_WRITE_FD static UNCHANGED on purpose: a crash
    // inside dispatch is exactly what #79.6 is trying to catch,
    // ITEM-079 #79.6: keep probe_fd OPEN through dispatch. The
    // SIGSEGV capture handler (panic_capture::handler) writes to the
    // same fd on any crash inside coreutils::dispatch, and the
    // child's _exit closes it implicitly so the server reads EOF
    // naturally. An explicit libc::close here (pi review 2026-11-24)
    // would turn every later write into EBADF -- the "server holds
    // the read end" claim doesn't carry a closed write-end.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    if probe_fd >= 0 {
        unsafe {
            crate::foundation_probe::child_write_hook_at_anchor(
                probe_fd,
                crate::foundation_probe::HOOK_TAG_PRE_DISPATCH,
            );
        }
    }

    // ITEM-065 #65.5 (D4): pipecount lives in the `sh` crate, not in
    // coreutils (coreutils is MIT/Apache; pipecount is a GPL-3 live-only
    // ratchet instrument). Dispatch it before coreutils::dispatch so a
    // forked `/data/psshd/bin/pipecount` request runs pipecount::run()
    // and prints `pipecount: N` on stdout; without this it would reach
    // coreutils::dispatch which returns None -> code 127. Gated on
    // `forkd-test` + `target_vendor = "sie"` to match both the plan.rs
    // allowlist entry and pipecount::run's own cfg (65.5 lives on the
    // forkd-test PS5 build only; 65.4 left this dispatch gap).
    //
    // ITEM-105 #105.7: fdwrite is dispatched the same way, beside
    // pipecount -- a forked `/data/psshd/bin/fdwrite <fd> <text>`
    // request runs fdwrite::run(&args) (args[0] is the applet name,
    // same convention coreutils::dispatch itself uses), which writes
    // `<text>` to descriptor `<fd>` and returns 0/1. `args` is borrowed
    // here (not moved) so the `else` branch's `args.into_iter()` still
    // type-checks; only one arm of this `if` ever runs.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    let code = if applet == "pipecount" {
        crate::pipecount::run()
    } else if applet == "fdwrite" {
        crate::fdwrite::run(&args)
    } else {
        coreutils::dispatch(applet, args.into_iter()).unwrap_or(127)
    };
    #[cfg(not(all(feature = "forkd-test", target_vendor = "sie")))]
    let code = coreutils::dispatch(applet, args.into_iter()).unwrap_or(127);

    // Flush std before the status byte, so buffered output reaches
    // the pipe before the child exits.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    // SAFETY: one status byte; async-signal-safe.
    let byte = [code as u8];
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    // SAFETY: raw _exit, no atexit handlers, no std cleanup in the child.
    unsafe { libc::_exit(code as c_int) };
}

/// Reap finished externals and send `Exited` on each per-spawn socket.
fn reap_externals(externals: &mut Vec<External>) {
    let mut i = 0;
    while i < externals.len() {
        let (sock, pid) = (externals[i].sock, externals[i].pid);
        match fallback::external_step(sock >= 0, externals[i].child.wait_timeout(Duration::ZERO)) {
            fallback::ExternalStep::Running => i += 1,
            fallback::ExternalStep::ReportStop(status) => {
                // #224: the console stop (`process::Child::try_reap` tried
                // `PT_KILL`, which did not take). Report it so the forked
                // sh goes on, and keep the pid: a later death is reaped here.
                send_exited_status(sock, status);
                unsafe { libc::close(sock) };
                externals[i].sock = -1;
                let kept = externals.iter().filter(|e| e.sock < 0).count();
                klog(&format!(
                    "forkd: external stopped pid={pid} status={status:?}: reported, kept (stopped kept={kept})"
                ));
                i += 1;
            }
            fallback::ExternalStep::Report(status) => {
                send_exited_status(sock, status);
                klog(&format!("forkd: external exit pid={pid} status={status:?}"));
                unsafe { libc::close(sock) };
                externals.swap_remove(i);
            }
            fallback::ExternalStep::DropReported(status) => {
                klog(&format!("forkd: stopped external pid={pid} ended status={status:?}"));
                externals.swap_remove(i);
            }
            fallback::ExternalStep::ReportError(e) => {
                klog(&format!("forkd: external reap error pid={pid}: {e}"));
                if sock >= 0 {
                    send_exited_status(sock, process::ExitStatus::Crashed);
                    unsafe { libc::close(sock) };
                }
                externals.swap_remove(i);
            }
        }
    }
}

/// How long `reap_all_externals` waits, in all, for the killed externals.
const EXIT_REAP_WAIT: Duration = Duration::from_millis(500);

/// Kill and reap every remaining external before the server exits. The
/// wait is bounded, one deadline for all (#224): a console-stopped external
/// ignores SIGKILL, so a blocking `wait` would hang the server's exit; the
/// kernel ends it once this process is gone (`docs/records/sh-sigint-213.md`).
fn reap_all_externals(externals: &mut Vec<External>) {
    for e in externals.iter_mut() {
        let _ = e.child.kill(libc::SIGKILL);
    }
    let deadline = std::time::Instant::now() + EXIT_REAP_WAIT;
    while !externals.is_empty() {
        externals.retain_mut(|e| match e.child.wait_timeout(Duration::ZERO) {
            Ok(None) | Ok(Some(process::ExitStatus::Stopped(_))) => true,
            _ => {
                if e.sock >= 0 {
                    unsafe { libc::close(e.sock) };
                }
                false
            }
        });
        if externals.is_empty() || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    for e in externals.drain(..) {
        klog(&format!("forkd: exit leaves external pid={} (still there after SIGKILL)", e.pid));
        if e.sock >= 0 {
            unsafe { libc::close(e.sock) };
        }
    }
}

/// Handle one event on an external's per-spawn socket: a `Kill` message,
/// or EOF (the forked sh dropped its `Child` before `Exited`), both of
/// which signal the loader child.
fn handle_external_sock(externals: &mut [External], i: usize, revents: i16) {
    let (sock, pid) = (externals[i].sock, externals[i].pid);

    if revents & libc::POLLIN == 0 {
        klog(&format!("forkd: external {pid} peer closed before exit; kill"));
        unsafe { libc::kill(pid, libc::SIGKILL) };
        return;
    }

    let mut fds = Vec::new();
    match proto::recv_frame(sock, &mut fds) {
        Ok(body) => match proto::decode_client_msg(&body) {
            Ok(proto::ClientMsg::Kill(sig)) => {
                klog(&format!("forkd: kill external pid={pid} sig={sig}"));
                // Through `Child::kill`, not a raw kill: a SIGINT to a
                // loader-spawned external goes as SIGTERM and reads back
                // as SIGINT (`process::loader_forward_signal`, #213).
                if let Err(e) = externals[i].child.kill(sig) {
                    klog(&format!("forkd: kill external pid={pid} sig={sig} failed: {e}"));
                }
            }
            Err(e) => klog(&format!("forkd: bad client message on external: {e}")),
        },
        Err(e) => {
            klog(&format!("forkd: external {pid} socket closed before exit: {e}; kill"));
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    for f in &fds {
        unsafe { libc::close(*f) };
    }
}

/// The forked child: budget reset, dup2 the stdio onto 0/1/2, place every
/// extra fd this request carried at its validated target
/// (`dup2_steps[..dup2_len]`, ITEM-105 #105.5), close every other fd
/// except the status-pipe write end, the external channel and the
/// extras just placed, set the external channel, apply env and cwd, run
/// brush in-process on a current-thread runtime, write the status byte
/// and `_exit`. Never returns.
fn child_main(
    req: &plan::ValidatedRequest,
    stdio: [c_int; 3],
    sw: c_int,
    ext_fd: c_int,
    dup2_steps: [(c_int, c_int); plan::MAX_DUP2_STEPS],
    dup2_len: usize,
) -> ! {
    // ITEM-079 #79.2 foundation probe (forkd-test only). Same first-
    // act as `applet_child_main`: dump libstd ARGC/ARGV/HOOK + marker
    // BEFORE install_fork_child_panic_hook, through the probe pipe,
    // strictly async-signal-safe. phase=1 (sh child). #79.6 extends
    // this: install the SIGSEGV capture handler before set_hook, and
    // add two more HOOK anchors (post-install, pre-dispatch).
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    let probe_fd = {
        let fd = crate::foundation_probe::take_child_write_fd();
        if fd >= 0 {
            // SAFETY: fd was set by the parent just before fork.
            unsafe { crate::foundation_probe::child_write_frame(fd, 1) };
            // ITEM-079 #79.14: heap-COW probe (sh-child body). Same
            // reasoning as the applet-child body: NOT strictly async-
            // signal-safe (malloc), but safe here because the fork
            // server is single-threaded at fork time. See doc comment
            // at `child_write_heap_probe_frame`.
            unsafe { crate::foundation_probe::child_write_heap_probe_frame(fd) };
            crate::panic_capture::set_child_crash_write_fd(fd);
            crate::panic_capture::install_crash_capture();
            // ITEM-079 #79.9: cache the probe fd for the SpawnLauncher's
            // mid-brush snapshots. Also resets the per-child iter
            // counter and the on-change baseline.
            crate::foundation_probe::set_probe_fd_in_child(fd);
        }
        fd
    };

    // ITEM-074 #74.2 (2026-11-23): null-safe panic hook, same
    // reasoning as `applet_child_main` above. `child_main` is the
    // nested-sh fork-child body; its pre-run_brush entry is where the
    // 74.1b panic_with_hook SIGSEGV fired. Install the hook as the
    // very first thing so any subsequent panic (brush init, tokio
    // runtime build, forkd re-entry) aborts cleanly instead of
    // dereferencing the corrupted HOOK vtable.
    crate::panic_hook::install_fork_child_panic_hook();

    // ITEM-079 #79.6 second anchor: HOOK right after install
    // returned. Records whether set_hook actually wrote the Custom
    // box into the sh child's own COW-broken copy of HOOK.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    if probe_fd >= 0 {
        unsafe {
            crate::foundation_probe::child_write_hook_at_anchor(
                probe_fd,
                crate::foundation_probe::HOOK_TAG_POST_INSTALL,
            );
        }
    }

    // Console per-process accounting: reset first (CLAUDE.md
    // "Child-process scheme"). ITEM-065 residue instrument
    // (2026-11-22): fix the class of the `let _ = budget_set` sites
    // that `applet_child_main`/`applet_child` already covered -- on
    // failure, write errno to the status pipe and
    // `_exit(STATUS_BUDGET_FAILED)` so parent sees (raw=0x6500,
    // byte=errno), distinct from a true child crash (raw=0, no byte).
    if let Err(e) = budget::budget_set(0) {
        let byte = [e as u8];
        // SAFETY: one status byte to the still-open write end.
        unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
        // SAFETY: raw _exit, no atexit handlers, no std cleanup.
        unsafe { libc::_exit(STATUS_BUDGET_FAILED as c_int) };
    }

    // SAFETY: dup2 to fixed descriptors 0/1/2.
    unsafe {
        libc::dup2(stdio[0], 0);
        libc::dup2(stdio[1], 1);
        libc::dup2(stdio[2], 2);
    }

    // ITEM-105 #105.5: place every extra fd this request carried at its
    // validated child target, right after the stdio dup2 and before the
    // close sweep below so the sweep cannot touch any of them first.
    // See `run_extra_dup2_plan`'s doc comment for the ordering and
    // scratch-fd argument; a no-op when this request had no extras.
    run_extra_dup2_plan(dup2_steps, dup2_len, sw);

    // Close everything from 3 up except the status-pipe write end, the
    // external channel, and the extras just placed. This drops the
    // original copies of the received stdio fds, the per-command
    // socket and the status-pipe read end.
    for fd in 3..MAX_FD {
        if fd == ext_fd {
            continue;
        }
        if plan::child_should_close(fd, sw, &req.extra_child_fds) {
            // ITEM-079 #79.6: see applet_child_main's identical
            // comment -- exempt the probe pipe so the pre-dispatch
            // anchor and the SIGSEGV handler can still write.
            #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
            if fd == probe_fd {
                continue;
            }
            // SAFETY: close() on a closed fd returns EBADF harmlessly.
            unsafe { libc::close(fd) };
        }
    }

    // Route this forked sh's own spawns (a nested `sh` or an external)
    // back to the server over the external channel: a fork child cannot do
    // the loader's `kernel_dynlib_resolve` itself (#64.13, #64.15).
    forkd::set_external_channel(ext_fd);

    // ITEM-066 row 66.1 (2026-11-22, Wall 3 baseline): one fmem/budget
    // snapshot at sh startup, so the per-round-trip lines
    // `forkd: sh-fmem seq=N ...` (emitted by client::recv_exited on
    // each external) have a baseline to diff against. The seq counter
    // is per-process in the client module; this line is tagged
    // `seq=init` to stay greppable.
    #[cfg(target_vendor = "sie")]
    {
        // Use the shared writer so the baseline line carries the same
        // widened layout as the per-round-trip and per-applet lines
        // (one layout definition, one decoder). ITEM-066 row 66.5.
        let mut buf = [0u8; proto::FMEM_SNAPSHOT_LEN];
        budget::fill_fmem_snapshot(&mut buf);
        let snap = proto::decode_fmem_snapshot(&buf);
        // ITEM-248: libthr's id for this thread next to the kernel's;
        // unequal means `platform::fork::child_correct` could not correct it.
        let (libthr, kernel) = psshd::platform::fork::thread_ids().unwrap_or((-1, -1));
        klog(&format!(
            "forkd: sh-fmem seq=init pid={} tid={libthr} thr_self={kernel} {}",
            unsafe { libc::getpid() },
            proto::format_fmem(snap),
        ));
    }

    apply_env(&req.env);
    if let Some(cwd) = &req.cwd {
        // SAFETY: cwd is a NUL-terminated C string.
        if unsafe { libc::chdir(cwd.as_ptr()) } != 0 {
            let _ = writeln!(std::io::stderr(), "sh: chdir failed");
        }
    }

    // ITEM-079 #79.13: write-protect HOOK's .bss page after apply_env.
    // Same reasoning as the applet-child-main call above.
    #[cfg(all(feature = "hook-wp", target_vendor = "sie"))]
    crate::hook_wp::install(crate::foundation_probe::hook_addr_resolved());

    // ITEM-079 #79.6 third anchor: HOOK just before run_brush, the
    // call that reaches the 74.1b/74.3 crash site. Then close the
    // Keep probe_fd OPEN through run_brush. The SIGSEGV capture
    // handler writes to the same fd on any crash inside brush/tokio;
    // the child's _exit closes it implicitly so the server reads
    // EOF naturally. See the identical applet comment above and pi
    // review 2026-11-24.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    if probe_fd >= 0 {
        unsafe {
            crate::foundation_probe::child_write_hook_at_anchor(
                probe_fd,
                crate::foundation_probe::HOOK_TAG_PRE_DISPATCH,
            );
        }
    }

    // ITEM-079 #79.10: entry marker for the nested-sh fork-child's
    // run_brush call. Paired with the `post-run-brush` line below:
    // if the entry line appears without the matching post line in a
    // slice, brush exited this process via a signal, an abort, or a
    // `std::process::exit` -- NOT a normal return. 79.9's A-noredir
    // (pid=118) saw a clean `wait=0x0 byte=0` after iter 1 but no
    // `IT=1 end`, so the forked sh's exit path between the first
    // external and process end is the open question.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    klog(&format!(
        "forkd: child-main pre-run-brush pid={} tid={}",
        unsafe { libc::getpid() },
        // ITEM-079 #79.17: the calling thread's kernel id as libthr
        // caches it, 6 digits on the console (not a small counter: a
        // forked child showed its parent's until ITEM-248 corrected it,
        // docs/records/fork-tid-248.md). Logged here and at
        // `post-run-brush` + after each spawn-wait: a change within one
        // pid means the line came from another thread.
        unsafe { libc::pthread_getthreadid_np() },
    ));

    let code = run_brush(&req.argv);

    // ITEM-079 #79.10: run_brush returned normally. `code` is brush's
    // own exit status (shell_status mapping of the last external's
    // ExitStatus, or a usage/runtime error). A missing post line
    // whose pre line fired indicates a non-return exit path.
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    klog(&format!(
        "forkd: child-main post-run-brush pid={} tid={} code={}",
        unsafe { libc::getpid() },
        // ITEM-079 #79.17: see pre-run-brush above.
        unsafe { libc::pthread_getthreadid_np() },
        code,
    ));

    // ITEM-079 #79.9: stop the mid-brush snapshots pointing at a fd
    // the child is about to close (the _exit closes it anyway, but
    // clearing here is a belt-and-suspenders no-op on the normal
    // path and prevents a stale write if any post-run_brush code is
    // added later).
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    crate::foundation_probe::clear_probe_fd_in_child();

    // Flush std before the status byte, so buffered output reaches the
    // pipe before the child exits.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    // SAFETY: one status byte; async-signal-safe.
    let byte = [code as u8];
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    // SAFETY: raw _exit, no atexit handlers, no std cleanup in the child.
    unsafe { libc::_exit(code as c_int) };
}

/// Run brush on the request's argv in this process: parse the command
/// line, build a current-thread tokio runtime, and run the invocation.
/// Returns the shell's exit status.
fn run_brush(argv: &[std::ffi::CString]) -> i32 {
    let argv: Vec<String> = argv
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let inv = match crate::args::parse(&argv) {
        Ok(i) => i,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sh: {e}");
            return i32::from(crate::args::USAGE_STATUS);
        }
    };
    let rt = match crate::build_current_thread_runtime() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sh: cannot start the async runtime: {e}");
            return 1;
        }
    };
    i32::from(rt.block_on(crate::run(inv)))
}

/// Replace this process's environment with `env` (each entry `K=V`). The
/// child is single-threaded, so std env access is safe here.
fn apply_env(env: &[std::ffi::CString]) {
    let keys: Vec<String> = std::env::vars().map(|(k, _)| k).collect();
    for k in keys {
        std::env::remove_var(&k);
    }
    for e in env {
        let s = match e.to_str() {
            Ok(s) => s,
            Err(_) => continue,
        };
        if let Some(eq) = s.find('=') {
            std::env::set_var(&s[..eq], &s[eq + 1..]);
        }
    }
}

/// The five rlimits captured by one applet-child snapshot, in on-wire
/// order (same as `proto::RLIMITS_LABELS`). Kept beside the snapshot
/// length (`proto::RLIMITS_SNAPSHOT_LEN`) so parent and child cannot
/// disagree.
#[cfg(target_vendor = "sie")]
const RLIMITS_IDS: [c_int; proto::RLIMITS_COUNT] = [
    libc::RLIMIT_AS as c_int,
    libc::RLIMIT_DATA as c_int,
    libc::RLIMIT_NPROC as c_int,
    libc::RLIMIT_NOFILE as c_int,
    libc::RLIMIT_STACK as c_int,
];

/// Write the current process's rlimit snapshot to `fd`
/// (`proto::RLIMITS_SNAPSHOT_LEN` bytes). Must be async-signal-safe:
/// fixed stack buffer, `write(2)` only, no std alloc, no panic, no std
/// lock. A short write or an error is best effort -- the caller
/// discards the return. ITEM-065 residue instrument (2026-11-22).
#[cfg(target_vendor = "sie")]
fn write_rlimits_async_signal_safe(fd: c_int) {
    // Fixed stack buffer; no heap.
    let mut buf = [0u8; proto::RLIMITS_SNAPSHOT_LEN];
    let mut i = 0;
    while i < RLIMITS_IDS.len() {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain syscall with a live out-param on the stack.
        unsafe { libc::getrlimit(RLIMITS_IDS[i] as _, &mut rl) };
        let off = i * 16;
        let cur = (rl.rlim_cur as u64).to_le_bytes();
        let max = (rl.rlim_max as u64).to_le_bytes();
        // Stack `copy_from_slice` is a memcpy, allocation-free and
        // async-signal-safe.
        buf[off..off + 8].copy_from_slice(&cur);
        buf[off + 8..off + 16].copy_from_slice(&max);
        i += 1;
    }
    // SAFETY: fixed-size stack buffer; best-effort write. We do not
    // retry on EINTR: the server treats a short write as
    // "rlimits=short" rather than blocking.
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, proto::RLIMITS_SNAPSHOT_LEN);
    }
}

/// Write the current process's rusage snapshot to `fd`
/// (`proto::RUSAGE_SNAPSHOT_LEN` bytes, five u64 LE fields:
/// `ru_maxrss`, `ru_minflt`, `ru_majflt`, `ru_nvcsw`, `ru_nivcsw`).
/// Must be async-signal-safe: fixed stack buffer, `getrusage(2)` +
/// `write(2)` only, no std alloc, no panic, no std lock. Caller
/// discards the return: a short write is best-effort.
///
/// ITEM-065 row 65.15 residue instrument (2026-11-22). Rank-1 under
/// `## 65.14 root-cause analysis (desk, 2026-11-22)`: rlimits are
/// byte-identical across the 0/10 -> 10/10 flip, so a per-child
/// resource counter the fork child inherits (page-fault counters,
/// context-switch counters, maxrss) is the next window to check.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn write_rusage_async_signal_safe(fd: c_int) {
    // Fixed stack buffer; no heap.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: plain syscall with a live out-param on the stack.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };

    // Five u64 LE fields in RUSAGE_LABELS order: maxrss, minflt, majflt,
    // nvcsw, nivcsw. FreeBSD rusage fields are i64/long; cast to u64 so
    // a negative (should never happen for these counters) still encodes
    // without panic.
    let fields: [u64; proto::RUSAGE_COUNT] = [
        ru.ru_maxrss as u64,
        ru.ru_minflt as u64,
        ru.ru_majflt as u64,
        ru.ru_nvcsw as u64,
        ru.ru_nivcsw as u64,
    ];
    let mut buf = [0u8; proto::RUSAGE_SNAPSHOT_LEN];
    let mut i = 0;
    while i < proto::RUSAGE_COUNT {
        let off = i * 8;
        let bytes = fields[i].to_le_bytes();
        buf[off..off + 8].copy_from_slice(&bytes);
        i += 1;
    }
    // SAFETY: fixed-size stack buffer; best-effort write, no EINTR
    // retry (the reader treats a short write as "rusage=short").
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, proto::RUSAGE_SNAPSHOT_LEN);
    }
}

/// Write the current process's fmem/budget snapshot to `fd`
/// (`proto::FMEM_SNAPSHOT_LEN` bytes; layout in `proto`). Must be
/// async-signal-safe: fixed stack buffer, two raw syscalls (+ one
/// `__error()` deref each on failure), `write(2)` only, no std alloc,
/// no panic, no std lock.
///
/// ITEM-066 row 66.5 residue instrument (2026-11-22, supersedes the
/// 66.1 shape that returned -1 everywhere). The three BudgetInfo
/// entries + the resident/mapped pair let a residue reader check
/// Wall 1 (drift across runs on one boot) and Wall 3 (drift inside a
/// long-lived forked sh), and tell a real EPERM/NOSYS apart from a
/// garbled-arg -1 via the labelled errno.
#[cfg(target_vendor = "sie")]
fn write_fmem_async_signal_safe(fd: c_int) {
    // Fixed stack buffer; no heap.
    let mut buf = [0u8; proto::FMEM_SNAPSHOT_LEN];
    budget::fill_fmem_snapshot(&mut buf);
    // SAFETY: fixed-size stack buffer; best-effort write. No EINTR
    // retry: the reader treats a short write as "fmem=short".
    unsafe {
        libc::write(fd, buf.as_ptr() as *const _, proto::FMEM_SNAPSHOT_LEN);
    }
}

/// Server-side: read one applet child's fmem/budget snapshot from `fmr`
/// and klog it. A short record (crashed before the write, interrupted)
/// klogs "fmem=short" and does not block reaping. Called after the
/// child is reaped, so the write end is closed in the child and the
/// read returns on EOF. ITEM-066 rows 66.1/66.5 (2026-11-22; see
/// `proto::FMEM_SNAPSHOT_LEN` for the widened layout).
#[cfg(target_vendor = "sie")]
fn klog_fmem_from(fmr: c_int, pid: libc::pid_t) {
    let mut buf = [0u8; proto::FMEM_SNAPSHOT_LEN];
    let mut filled = 0usize;
    loop {
        let n = unsafe {
            libc::read(
                fmr,
                buf.as_mut_ptr().add(filled) as *mut _,
                proto::FMEM_SNAPSHOT_LEN - filled,
            )
        };
        if n <= 0 {
            break;
        }
        filled += n as usize;
        if filled >= proto::FMEM_SNAPSHOT_LEN {
            break;
        }
    }
    if filled < proto::FMEM_SNAPSHOT_LEN {
        klog(&format!(
            "forkd: fmem pid={pid} short {filled}/{len}",
            len = proto::FMEM_SNAPSHOT_LEN
        ));
        return;
    }
    // Decode and klog. `format!` + klog allocate; this runs in the
    // server (single-threaded, not a fork child), where std is free.
    let values = proto::decode_fmem_snapshot(&buf);
    klog(&format!(
        "forkd: fmem pid={pid} {}",
        proto::format_fmem(values)
    ));
}

/// Server-side: read one applet child's rlimit snapshot from `rlr` and
/// klog it. A short record (crashed before the write, interrupted)
/// klogs "rlimits=short" and does not block reaping. Called after the
/// child is reaped, so the write end is closed in the child and the
/// read returns on EOF.
#[cfg(target_vendor = "sie")]
fn klog_rlimits_from(rlr: c_int, pid: libc::pid_t) {
    let mut buf = [0u8; proto::RLIMITS_SNAPSHOT_LEN];
    let mut filled = 0usize;
    loop {
        let n = unsafe {
            libc::read(
                rlr,
                buf.as_mut_ptr().add(filled) as *mut _,
                proto::RLIMITS_SNAPSHOT_LEN - filled,
            )
        };
        if n <= 0 {
            break;
        }
        filled += n as usize;
        if filled >= proto::RLIMITS_SNAPSHOT_LEN {
            break;
        }
    }
    if filled < proto::RLIMITS_SNAPSHOT_LEN {
        klog(&format!(
            "forkd: rlimits pid={pid} short {filled}/{len}",
            len = proto::RLIMITS_SNAPSHOT_LEN
        ));
        return;
    }
    // Decode and klog. `format!` + klog allocate; this runs in the
    // server (single-threaded, not a fork child), where std is free.
    let pairs = proto::decode_rlimits_snapshot(&buf);
    klog(&format!(
        "forkd: rlimits pid={pid} {}",
        proto::format_rlimits(&pairs)
    ));
}

/// Read the status byte from the status-pipe read end after the child is
/// reaped: one byte if the child wrote it, EOF (None) if it crashed or
/// was killed first.
fn read_status_byte(sr: c_int) -> Option<u8> {
    let mut buf = [0u8; 1];
    // SAFETY: buf is live for the call.
    let n = unsafe { libc::read(sr, buf.as_mut_ptr() as *mut _, 1) };
    if n == 1 {
        Some(buf[0])
    } else {
        None
    }
}

fn errno_of(e: &std::io::Error) -> c_int {
    e.raw_os_error().unwrap_or(libc::EIO)
}

/// Read an fd to EOF, bounded: poll (200 ms ticks) and give up after
/// `timeout_ms`, so a child that hangs (never closes its pipe ends) does
/// not hang the self-test parent. Returns the bytes read so far.
/// Gated like its only callers (the forkd-test probes), or it is dead code.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn read_fd_bounded(fd: c_int, timeout_ms: u64) -> String {
    let mut out = Vec::<u8>::new();
    let mut buf = [0u8; 4096];
    let start = std::time::Instant::now();
    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // POLLHUP/POLLERR are always reported even without a POLLIN event.
        let r = unsafe { libc::poll(&mut pfd, 1, 200) };
        if r > 0 {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 {
                break; // EOF (0) or error
            }
            out.extend_from_slice(&buf[..n as usize]);
        } else if r == 0 {
            if start.elapsed().as_millis() as u64 >= timeout_ms {
                break;
            }
        } else {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn send_started(sock: c_int, pid: libc::pid_t) {
    let body = proto::encode_server_msg(&proto::ServerMsg::Started(pid));
    if let Err(e) = proto::send_frame(sock, &body, &[]) {
        klog(&format!("forkd: send Started failed: {e}"));
    }
}

/// Drop a request the server will not start (#106.3): reply
/// `SpawnFailed(errno)` on its per-command socket when the frame carried
/// all four fds, then close every fd it carried. The client holds its end
/// of that socket until the first reply (client.rs `Client::spawn`), so a
/// request dropped without a reply would cost it the full first-reply
/// bound; with fewer than four fds there is nothing to reply on and the
/// bound covers it.
fn reject_run(fds: &[c_int], errno: c_int) {
    if fds.len() >= proto::RUN_FD_COUNT {
        send_spawn_failed(fds[proto::FD_CMD_SOCK], errno);
    }
    for f in fds {
        unsafe { libc::close(*f) };
    }
}

fn send_spawn_failed(sock: c_int, errno: c_int) {
    let body = proto::encode_server_msg(&proto::ServerMsg::SpawnFailed(errno));
    if let Err(e) = proto::send_frame(sock, &body, &[]) {
        klog(&format!("forkd: send SpawnFailed failed: {e}"));
    }
}

fn send_exited(sock: c_int, raw: c_int, byte: Option<u8>) {
    let body = proto::encode_server_msg(&proto::ServerMsg::Exited { raw, byte });
    if let Err(e) = proto::send_frame(sock, &body, &[]) {
        klog(&format!("forkd: send Exited failed: {e}"));
    }
}

/// Send `Exited` for a loader-spawned external: re-encode the spawn
/// library's `ExitStatus` into the same `raw`/`byte` shape the forked
/// child's `ForkedChild` decodes (`proto::decode_status`).
fn send_exited_status(sock: c_int, st: process::ExitStatus) {
    let (raw, byte) = match st {
        process::ExitStatus::Exited(c) => ((c as c_int) << 8, Some(c)),
        process::ExitStatus::Signaled(s) => (s, None),
        process::ExitStatus::Crashed => (0, None),
        // #224: the raw stop status; `proto::decode_status` reads it back.
        process::ExitStatus::Stopped(s) => ((s << 8) | 0x7f, None),
    };
    send_exited(sock, raw, byte);
}

// -------------------------------------------------------------------
// Loader-spawn self-test (the #64.13 externals probe, 2026-11-21)
// -------------------------------------------------------------------

/// Probe self-test for the #64.13 externals defect: does THIS
/// loader-spawned `sh` process succeed at starting an external through
/// the loader? A fork() child of a loader-spawned process cannot (the
/// live 64.13 finding: `kernel_dynlib_resolve` returns 0), but the fork
/// server itself was started by the loader, so the #65 fix direction
/// (a forked `sh` sends its externals back to the server, which runs
/// them via the loader) only works if the server CAN do that loader
/// spawn.
///
/// Triggered by the sentinel file `/data/psshd/forkd-selftest` (reactor
/// sends payloads with no argv, and the server's env is empty, so
/// neither an argv flag nor an env var can reach this process; a file on
/// /data/psshd is the reliable trigger). Runs before any tokio runtime
/// or fork, in the same single-threaded no-runtime context as the
/// server's poll loop. Spawns `ls /data/psshd` and `wc -l` through
/// `process::spawn` (which routes to the loader: forkd is disabled and
/// the basename is not `sh`), captures each child's output and exit
/// status, writes the answer to `/data/psshd/forkd-loader-spawn.txt`,
/// and returns true (the caller then exits without serving).
pub fn run_loader_spawn_selftest_if_requested() -> bool {
    #[cfg(target_vendor = "sie")]
    {
        if std::path::Path::new("/data/psshd/forkd-selftest").exists() {
            run_loader_spawn_selftest();
            return true;
        }
    }
    false
}

/// The self-test body (PS5 only). Writes one line per step to
/// `/data/psshd/forkd-loader-spawn.txt`, so a failed first spawn still
/// leaves a readable answer.
#[cfg(target_vendor = "sie")]
fn run_loader_spawn_selftest() {
    use std::io::Write as _;

    let out_path = "/data/psshd/forkd-loader-spawn.txt";
    let mut log = match std::fs::File::create(out_path) {
        Ok(f) => f,
        Err(e) => {
            klog(&format!("forkd-selftest: cannot create {out_path}: {e}"));
            std::process::exit(2);
        }
    };
    let _ = writeln!(log, "forkd-selftest: start (this sh is loader-spawned)");

    probe_spawn(&mut log, "/data/psshd/bin/ls", &["ls", "/data/psshd"], b"");
    probe_spawn(&mut log, "/data/psshd/bin/wc", &["wc", "-l"], b"one\ntwo\n");

    let _ = writeln!(log, "forkd-selftest: end");
    let _ = log.flush();
}

/// One loader-spawn: start `path argv...` via `process::spawn`, feed
/// `stdin_bytes` (then EOF), capture stdout/stderr, and log the status.
#[cfg(target_vendor = "sie")]
fn probe_spawn(log: &mut std::fs::File, path: &str, argv: &[&str], stdin_bytes: &[u8]) {
    use std::ffi::CString;
    use std::io::{Read as _, Write as _};

    use psshd::platform::process::{self, Command, Stdio, StdioFd};

    let _ = writeln!(log, "forkd-selftest: spawn {path} {argv:?}");
    let _ = log.flush();

    let mut cmd = Command::new(std::path::PathBuf::from(path));
    cmd.argv = argv.iter().map(|a| CString::new(*a).unwrap()).collect();
    cmd.env = vec![CString::new("PATH=/data/psshd/bin").unwrap()];
    cmd.cwd = Some(std::path::PathBuf::from("/data/psshd"));

    let mut child = match process::spawn(
        &cmd,
        Stdio {
            stdin: if stdin_bytes.is_empty() { StdioFd::Null } else { StdioFd::Pipe },
            stdout: StdioFd::Pipe,
            stderr: StdioFd::Pipe,
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(log, "forkd-selftest: {path} SPAWN ERROR: {e}");
            return;
        }
    };

    // Feed stdin (if piped), then drop it so the child sees EOF.
    if !stdin_bytes.is_empty() {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(stdin_bytes);
            let _ = sin.flush();
        } // dropped here -> EOF
    }

    // Drain stdout/stderr to EOF (the child exits, closing its pipe ends).
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(f) = child.stdout.as_mut() {
        let _ = f.read_to_string(&mut stdout);
    }
    if let Some(f) = child.stderr.as_mut() {
        let _ = f.read_to_string(&mut stderr);
    }

    let status = match child.wait() {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(log, "forkd-selftest: {path} WAIT ERROR: {e}");
            return;
        }
    };
    let _ = writeln!(log, "forkd-selftest: {path} status={status:?}");
    let _ = writeln!(log, "forkd-selftest: {path} stdout={stdout:?}");
    let _ = writeln!(log, "forkd-selftest: {path} stderr={stderr:?}");
    let _ = log.flush();
}

// -------------------------------------------------------------------
// Applet self-test (ITEM-065 #65.2, forkd-test builds only)
// -------------------------------------------------------------------

/// Applet probe self-test for #65.2: does a forked child of THIS
/// loader-spawned `sh` process succeed at running a linked coreutils
/// applet IN-PROCESS (uutils `dispatch`), and does a forked applet leak
/// pipe space? This is the cheapest live de-risk before the server change
/// (65.4) forks applets: if a fork child cannot run an applet (heap,
/// rayon startup, uu_env's exec), the server must not route applets to a
/// fork.
///
/// Triggered by the sentinel file `/data/psshd/forkd-applet-selftest`
/// (same trigger mechanism as the #64.13 probe: reactor sends payloads
/// with no argv, and the server's env is empty, so a file is the reliable
/// trigger). Runs before any tokio runtime, in the same single-threaded
/// no-runtime context as the server. Forks a child per case with piped
/// stdio and a status byte and runs the applet in-process, times one
/// forked `ls` against one loader-spawned `ls`, then measures the
/// pipe-space ratchet (N0, 100 forked `ls`, N1). Writes the answer to
/// `/data/psshd/forkd-applet-selftest.txt` and returns true (the caller
/// then exits without serving).
pub fn run_applet_selftest_if_requested() -> bool {
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    {
        if std::path::Path::new("/data/psshd/forkd-applet-selftest").exists() {
            run_applet_selftest();
            return true;
        }
    }
    false
}

/// The self-test body (PS5, forkd-test builds only). Writes one line per
/// step to `/data/psshd/forkd-applet-selftest.txt`, so a failed first
/// fork still leaves a readable answer.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_applet_selftest() {
    use std::io::Write as _;

    const OUT: &str = "/data/psshd/forkd-applet-selftest.txt";
    let mut log = match std::fs::File::create(OUT) {
        Ok(f) => f,
        Err(e) => {
            klog(&format!("forkd-applet-selftest: cannot create {OUT}: {e}"));
            std::process::exit(2);
        }
    };
    let _ = writeln!(log, "forkd-applet-selftest: start pid={}", unsafe { libc::getpid() });

    // Parent state at self-test start (ITEM-065 residue instrument,
    // 2026-11-22): print `getrusage(RUSAGE_SELF).ru_maxrss` plus the
    // same five rlimits the per-applet first-run lines carry, so the
    // applet rows have a reference point for what the fork child
    // inherited.
    log_parent_state(&mut log);

    // ITEM-065 residue-isolation switch (2026-11-22, forkd-test only): when
    // /data/psshd/forkd-applet-selftest.no-sort-env is present, skip the
    // `sort` and `env` cases of the fixed-cases loop. The two applets are
    // the only ones in `cases` that crash in a fork child even on a
    // first-of-boot run (`sort` 8-9/10 from rayon's pool, `env` ENOEXEC
    // 0x7f00 from exec'ing a payload ELF). Excluding them lets one boot
    // carry two back-to-back probe runs with no crash-in-fork-child on
    // run 1, so run 2's crash shape says whether the residue comes from
    // sort/env's fork-child crashes (run 2 passes 0/10) or from the clap
    // applets themselves (run 2 still crashes 10/10).
    let no_sort_env = std::path::Path::new(
        "/data/psshd/forkd-applet-selftest.no-sort-env",
    )
    .exists();
    let _ = writeln!(log, "forkd-applet-selftest: no-sort-env={no_sort_env}");

    // ITEM-065 `--only <applet>` selector (2026-11-22, forkd-test only).
    // Generalizes `--no-sort-env`: when
    // /data/psshd/forkd-applet-selftest.only names one applet, skip every
    // case whose applet does not match AND redirect the timing probe and
    // the 100-fork ratchet at the same applet (or skip them, when it is
    // not ratchet-safe). Pi's forest check: `--only true` on run 1 forks
    // ZERO clap applets, so run 2's crash shape tells whether any clean
    // fork-child `_exit` seeds the per-boot kernel residue (10/10 =
    // yes, clap is only the victim) or whether clap-path fork children
    // are required (0/10 = yes).
    //
    // Parse errors (missing applet, unknown name, unreadable file,
    // non-UTF-8 content) are loud: every case skips and the log says
    // why, so a bad sentinel cannot pass as a clean "nothing crashed"
    // result. Only a true NotFound reads as "no filter"; any other
    // read error folds into an INVALID sentinel (treated as empty).
    let only_raw: Option<String> = match std::fs::read_to_string(
        "/data/psshd/forkd-applet-selftest.only",
    ) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(String::new()),
    };
    let only: Option<&'static str> = only_raw.as_deref()
        .and_then(crate::forkd_only::parse_only_sentinel);
    match (&only_raw, only) {
        (None, _) => {
            let _ = writeln!(log, "forkd-applet-selftest: only=none");
        }
        (Some(_), Some(a)) => {
            let _ = writeln!(log, "forkd-applet-selftest: only={a}");
        }
        (Some(raw), None) => {
            let _ = writeln!(
                log,
                "forkd-applet-selftest: only=INVALID (content={:?}); every applet case will skip",
                raw.lines().next().unwrap_or("").trim(),
            );
        }
    }

    // Each case: (applet, argv, stdin bytes). The applet runs in-process
    // in a forked child (coreutils::dispatch), not via the loader.
    let cases: &[(&str, &[&str], &[u8])] = &[
        ("echo", &["echo", "hi"], b""),
        ("ls", &["ls", "/data/psshd"], b""),
        ("wc", &["wc", "-l"], b"one\ntwo\n"),
        ("false", &["false"], b""),
        ("sort", &["sort"], b"c\na\nb\n"),
        ("env", &["env", "true"], b""),
    ];
    // N=10 per applet: count how many runs fail (no status byte = crash
    // or hang), so a heisenbug shows as a fraction, not a single result.
    //
    // Two filters stack on top of the cases list:
    //   no_sort_env: skip `sort` and `env` only (prior switch).
    //   only=Some(a): skip every case whose applet != a.
    //                 (only=INVALID: every case skips, by construction.)
    // Cases `only` can filter out are logged as `skipped (only=<a>)`
    // so the result file names each applet the operator asked to see.
    const N: usize = 10;
    let only_filter_active = only_raw.is_some();
    for (applet, argv, stdin_bytes) in cases {
        if no_sort_env && (*applet == "sort" || *applet == "env") {
            let _ = writeln!(log, "case {applet}: skipped (no-sort-env)");
            continue;
        }
        if only_filter_active && only != Some(*applet) {
            let only_s = only.unwrap_or("INVALID");
            let _ = writeln!(log, "case {applet}: skipped (only={only_s})");
            continue;
        }
        let mut failures = 0usize;
        let mut first: Option<AppletProbeOutcome> = None;
        for _ in 0..N {
            let out = fork_applet_probe(applet, argv, stdin_bytes);
            if out.is_failure() {
                failures += 1;
            }
            if first.is_none() {
                first = Some(out);
            }
        }
        write_case_line(&mut log, applet, failures, N, first);
    }

    // ITEM-065 row 65.8 additions: N=10 per applet for the remaining
    // thread-free candidates (D7). File applets work under a scratch dir
    // this self-test creates and removes. `tail` is excluded (its `-f`
    // starts a notify thread, D7).
    //
    // When a `--only` filter is active and names a case in this
    // run_case_n block, we still need the scratch dir; when it names
    // a case in the fixed loop or is INVALID, SCRATCH stays untouched
    // to keep the no-op path cheap and visible. `run_case_n_only` logs
    // one `case <applet>: skipped (only=<a>)` per skipped name so the
    // operator sees which applets were filtered.
    const SCRATCH: &str = "/data/psshd/fork-probe-65";
    let need_scratch = only_raw.is_none()
        || only.map(|a| matches!(
            a, "cat" | "head" | "uniq" | "mkdir" | "rmdir" | "rm" | "cp" | "mv"
        )).unwrap_or(false);
    if need_scratch {
        let _ = std::fs::remove_dir_all(SCRATCH);
        let _ = std::fs::create_dir_all(SCRATCH);
    }

    // No-file applets.
    run_case_n_only(&mut log, only, only_filter_active, "true", "true", b"", |_| vec!["true".to_string()]);
    run_case_n_only(&mut log, only, only_filter_active, "pwd", "pwd", b"", |_| vec!["pwd".to_string()]);

    // cat: a small file; argv is the same each iteration.
    if need_scratch {
        let cat_path = format!("{SCRATCH}/cat.txt");
        let _ = std::fs::write(&cat_path, b"hello\n");
        let cat_p = cat_path.clone();
        run_case_n_only(&mut log, only, only_filter_active, "cat", "cat", b"", move |_| {
            vec!["cat".to_string(), cat_p.clone()]
        });
    } else {
        run_case_n_only(&mut log, only, only_filter_active, "cat", "cat", b"", |_| vec![]);
    }

    // head -n 1: a multi-line file.
    if need_scratch {
        let head_path = format!("{SCRATCH}/head.txt");
        let _ = std::fs::write(&head_path, b"one\ntwo\n");
        let head_p = head_path.clone();
        run_case_n_only(&mut log, only, only_filter_active, "head", "head", b"", move |_| {
            vec![
                "head".to_string(),
                "-n".to_string(),
                "1".to_string(),
                head_p.clone(),
            ]
        });
    } else {
        run_case_n_only(&mut log, only, only_filter_active, "head", "head", b"", |_| vec![]);
    }

    // uniq: stdin.
    run_case_n_only(&mut log, only, only_filter_active, "uniq", "uniq", b"a\na\nb\n", |_| {
        vec!["uniq".to_string()]
    });

    // mkdir: N fresh target paths (one per iteration).
    run_case_n_only(&mut log, only, only_filter_active, "mkdir", "mkdir", b"", |i| {
        vec!["mkdir".to_string(), format!("{SCRATCH}/mkdir-{i}")]
    });

    // rmdir: pre-create N dirs, remove each.
    if need_scratch {
        for i in 0..10 {
            let _ = std::fs::create_dir(format!("{SCRATCH}/rmdir-{i}"));
        }
    }
    run_case_n_only(&mut log, only, only_filter_active, "rmdir", "rmdir", b"", |i| {
        vec!["rmdir".to_string(), format!("{SCRATCH}/rmdir-{i}")]
    });

    // rm: pre-create N files, rm each.
    if need_scratch {
        for i in 0..10 {
            let _ = std::fs::write(format!("{SCRATCH}/rm-{i}.txt"), b"x");
        }
    }
    run_case_n_only(&mut log, only, only_filter_active, "rm", "rm", b"", |i| {
        vec!["rm".to_string(), format!("{SCRATCH}/rm-{i}.txt")]
    });

    // cp: pre-create N sources, cp src -> dst per iter.
    if need_scratch {
        for i in 0..10 {
            let _ = std::fs::write(format!("{SCRATCH}/cp-src-{i}.txt"), b"x");
        }
    }
    run_case_n_only(&mut log, only, only_filter_active, "cp", "cp", b"", |i| {
        vec![
            "cp".to_string(),
            format!("{SCRATCH}/cp-src-{i}.txt"),
            format!("{SCRATCH}/cp-dst-{i}.txt"),
        ]
    });

    // mv: pre-create N sources, mv src -> dst per iter.
    if need_scratch {
        for i in 0..10 {
            let _ = std::fs::write(format!("{SCRATCH}/mv-src-{i}.txt"), b"x");
        }
    }
    run_case_n_only(&mut log, only, only_filter_active, "mv", "mv", b"", |i| {
        vec![
            "mv".to_string(),
            format!("{SCRATCH}/mv-src-{i}.txt"),
            format!("{SCRATCH}/mv-dst-{i}.txt"),
        ]
    });

    if need_scratch {
        let _ = std::fs::remove_dir_all(SCRATCH);
    }

    // Primitive bisect (the 65.2 finding): which operation do the
    // crashing applets reach that the working ones do not? Each runs in
    // its own fork child with a status byte, so a crash shows as raw 0
    // with no byte. Maps: ls -> read_dir, wc/sort -> read_stdin, sort ->
    // thread, env -> env_get/execve, any -> malloc/read_file.
    //
    // Skipped under `--only` (pi's lane-65 review, 2026-11-22): these
    // probes fire 11 extra fork children -- 10 raw libc probes AND one
    // `probe_execve` that execs a coreutils ELF -- and would confound
    // the forest-check seed experiment's "run 1 has zero fork-child
    // traffic besides the single --only applet" property. Operator can
    // skip the filter if they want the primitives on a given run.
    if only_filter_active {
        let _ = writeln!(log, "primitives: skipped (only filter active)");
    } else {
        type Prim<'a> = (&'a str, fn() -> i32, &'a [u8]);
        let prims: &[Prim<'_>] = &[
            ("read_dir", probe_read_dir, b""),
            ("read_file", probe_read_file, b""),
            ("read_stdin", probe_read_stdin, b"x\n"),
            ("malloc", probe_malloc, b""),
            ("thread", probe_thread, b""),
            ("env_get", probe_env_get, b""),
            ("execve", probe_execve, b""),
            ("is_terminal", probe_is_terminal, b""),
            ("setlocale", probe_setlocale, b""),
            ("ioctl_winsz", probe_ioctl_winsz, b""),
            ("sysconf_nproc", probe_sysconf_nproc, b""),
            // ITEM-065 row 65.15 (2026-11-22): rank-1 probes --
            // heap-growth via sbrk one page at a time (`probe_brk`)
            // and many small malloc()+write steps
            // (`probe_small_alloc`). Both report progress as
            // fixed-size records (write_u64_record), so a mid-run
            // fault leaves the LAST completed count on the stdout
            // pipe where the parent can read it.
            ("brk", probe_brk, b""),
            ("small_alloc", probe_small_alloc, b""),
        ];
        for (name, body, stdin_bytes) in prims {
            let (raw, byte, stdout, stderr) = fork_probe(*body, stdin_bytes);
            let byte_s = byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string());
            let _ = writeln!(
                log,
                "prim {name}: raw=0x{raw:x} byte={byte_s} status={:?}",
                proto::decode_status(raw, byte)
            );
            let _ = writeln!(log, "  stdout={stdout:?}");
            let _ = writeln!(log, "  stderr={stderr:?}");
            let _ = log.flush();
        }
    }

    // Time one forked applet against one loader-spawned ls.
    //
    // Default applet is `ls` (so the baseline carries on matching prior
    // runs). A `--only` filter redirects both the forked-side timing
    // AND the 100-fork ratchet below at the same applet via
    // `forkd_only::ratchet_argv`, so a `--only true` run forks ZERO
    // clap applets (pi's forest check decision gate). For a `--only`
    // applet that is NOT ratchet-safe (sort/env/cat/head/uniq/mkdir/
    // rmdir/rm/cp/mv -- either self-crashing or requires per-iter
    // scratch), both the timing probe and the ratchet SKIP and log
    // one line each so the operator sees the gap.
    let (timing_applet, timing_argv, timing_stdin): (&'static str, &'static [&'static str], &'static [u8]) =
        match only {
            Some(a) if crate::forkd_only::is_ratchet_safe(a) => (
                a,
                crate::forkd_only::ratchet_argv(a).expect("ratchet-safe"),
                crate::forkd_only::ratchet_stdin(a),
            ),
            Some(a) => {
                let _ = writeln!(log, "timing forked {a}: skipped (only={a}, not ratchet-safe)");
                ("", &[], b"")
            }
            None if only_filter_active => {
                let _ = writeln!(log, "timing forked INVALID: skipped (only=INVALID)");
                ("", &[], b"")
            }
            None => ("ls", &["ls", "/data/psshd"], b""),
        };
    if !timing_applet.is_empty() {
        let t0 = std::time::Instant::now();
        let out_t = fork_applet_probe(timing_applet, timing_argv, timing_stdin);
        let forked_ms = t0.elapsed().as_millis();
        let raw_s = match &out_t {
            AppletProbeOutcome::Reaped { raw, .. } => format!("raw=0x{raw:x}"),
            AppletProbeOutcome::PipeFailed(e) => format!("pipe-failed errno={e}"),
            AppletProbeOutcome::ForkFailed(e) => format!("fork-failed errno={e}"),
        };
        let _ = writeln!(log, "timing forked {timing_applet}: {forked_ms} ms ({raw_s})");
    }
    let loader_ms = time_loader_ls(&mut log);
    let _ = writeln!(log, "timing loader ls: {loader_ms} ms");

    // Pipe-space ratchet: N0, 100 forked `ls /data/psshd` (output read
    // back and discarded, same as /dev/null for the leak), N1. A forked
    // applet inherits the initialized runtime, so it leaks no 16 KiB pipe
    // (the #41 leak is per loader-spawn), and N1 == N0.
    //
    // Ratchet applet selection mirrors the timing probe above. For a
    // `--only` target that is not ratchet-safe, the ratchet SKIPS
    // entirely (one `ratchet skipped (only=<a>, not ratchet-safe)` line)
    // -- otherwise the probe would either self-crash (sort) or need
    // 100 pre-staged scratch paths (mkdir/rm/cp/mv); keep this run
    // decisive instead of patched-around.
    if timing_applet.is_empty() {
        match only {
            Some(a) => {
                let _ = writeln!(log, "ratchet skipped (only={a}, not ratchet-safe)");
            }
            None => {
                let _ = writeln!(log, "ratchet skipped (only=INVALID)");
            }
        }
    } else {
        let n0 = crate::pipecount::count_pipes();
        let _ = writeln!(log, "ratchet N0={n0} applet={timing_applet}");
        for _ in 0..100 {
            let _ = fork_applet_probe(timing_applet, timing_argv, timing_stdin);
        }
        let n1 = crate::pipecount::count_pipes();
        let _ = writeln!(log, "ratchet N1={n1} delta={}", n0 - n1);
    }

    // ITEM-065 row 65.15 `--rfork <applet>` comparison arm
    // (2026-11-22, forkd-test only): when
    // /data/psshd/forkd-applet-selftest.rfork names one self-test
    // applet, additionally run that applet N=10 through the proven
    // rfork_thread(RFPROC | RFCFDG) child scheme
    // (src/platform/child.rs::rfork_thread_proc_cfdg) and log it as
    // `case <applet>-rfork` alongside the plain-fork row above. The
    // two rows let the residue experiment compare `forked-rfork`
    // against `forked-fork` on one boot: if the rfork arm still
    // crashes on run 2 the mechanism is unaffected by which fork
    // primitive the child comes from; if it stops crashing, the
    // plain-fork path IS what seeds the residue.
    //
    // Parse errors (missing file / unknown applet) read the same as
    // `--only`: NotFound is "no filter", any other read is INVALID
    // and skips the arm with one log line.
    let rfork_raw: Option<String> = match std::fs::read_to_string(
        "/data/psshd/forkd-applet-selftest.rfork",
    ) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(String::new()),
    };
    let rfork: Option<&'static str> = rfork_raw.as_deref()
        .and_then(crate::forkd_rfork::parse_rfork_sentinel);
    match (&rfork_raw, rfork) {
        (None, _) => {
            let _ = writeln!(log, "forkd-applet-selftest: rfork=none");
        }
        (Some(_), Some(a)) => {
            let _ = writeln!(log, "forkd-applet-selftest: rfork={a}");
            run_rfork_arm(&mut log, a);
        }
        (Some(raw), None) => {
            let _ = writeln!(
                log,
                "forkd-applet-selftest: rfork=INVALID (content={:?}); rfork arm skipped",
                raw.lines().next().unwrap_or("").trim(),
            );
        }
    }

    let _ = writeln!(log, "forkd-applet-selftest: end");
    let _ = log.flush();
}

/// Run the given applet N=10 through the proven
/// `rfork_thread(RFPROC | RFCFDG)` child scheme (ITEM-065 row 65.15,
/// 2026-11-22). Resolves `argv` from the fixed matrix / `run_case_n`
/// defaults so the rfork arm matches the plain-fork arm's input
/// exactly for comparison.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_rfork_arm(log: &mut std::fs::File, applet: &str) {
    use std::io::Write as _;
    const N: usize = 10;
    // Pick the same argv and stdin the plain-fork arm uses. Only the
    // fixed/matrix cases are supported here -- the per-iter file
    // applets (mkdir/rmdir/rm/cp/mv) would need scratch pre-staged
    // again, which this arm skips with one log line. The residue
    // decision is the same per-applet-plus-per-run pattern across
    // every clap applet, so `ls`/`wc`/`cat`/`head`/`pwd`/`uniq`/`true`
    // give the full signal.
    let (argv, stdin_bytes): (&[&str], &[u8]) = match applet {
        "echo" => (&["echo", "hi"], b""),
        "ls" => (&["ls", "/data/psshd"], b""),
        "wc" => (&["wc", "-l"], b"one\ntwo\n"),
        "false" => (&["false"], b""),
        "sort" => (&["sort"], b"c\na\nb\n"),
        "env" => (&["env", "true"], b""),
        "true" => (&["true"], b""),
        "pwd" => (&["pwd"], b""),
        "cat" => (&["cat"], b""),
        "head" => (&["head"], b""),
        "uniq" => (&["uniq"], b"a\na\nb\n"),
        other => {
            let _ = writeln!(
                log,
                "case {other}-rfork: skipped (rfork arm supports no per-iter scratch)"
            );
            return;
        }
    };
    let mut failures = 0usize;
    let mut first: Option<AppletProbeOutcome> = None;
    for _ in 0..N {
        let out = fork_applet_rfork_probe(applet, argv, stdin_bytes);
        if out.is_failure() {
            failures += 1;
        }
        if first.is_none() {
            first = Some(out);
        }
    }
    let label = format!("{applet}-rfork");
    write_case_line(log, &label, failures, N, first);
}

/// N=10 one case, with a per-iteration argv builder. Used for file
/// applets where each iteration needs a fresh path (mkdir, rm, cp, mv)
/// and for the fixed-argv cases (true, pwd, cat, head, uniq) alike.
/// Writes one summary line to `log` plus the first iteration's stdout/
/// stderr.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_case_n<F>(log: &mut std::fs::File, name: &str, applet: &str, stdin_bytes: &[u8], argv_builder: F)
where
    F: Fn(usize) -> Vec<String>,
{
    const N: usize = 10;
    let mut failures = 0usize;
    let mut first: Option<AppletProbeOutcome> = None;
    for i in 0..N {
        let argv_owned = argv_builder(i);
        let argv: Vec<&str> = argv_owned.iter().map(|s| s.as_str()).collect();
        let out = fork_applet_probe(applet, &argv, stdin_bytes);
        if out.is_failure() {
            failures += 1;
        }
        if first.is_none() {
            first = Some(out);
        }
    }
    write_case_line(log, name, failures, N, first);
}

/// [`run_case_n`] wrapper gated by ITEM-065's `--only <applet>` selector
/// (2026-11-22, forkd-test only). When a filter is active and `name`
/// does not match, writes one `case <name>: skipped (only=<a>)` line
/// and returns without forking.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_case_n_only<F>(
    log: &mut std::fs::File,
    only: Option<&'static str>,
    only_filter_active: bool,
    name: &str,
    applet: &str,
    stdin_bytes: &[u8],
    argv_builder: F,
) where
    F: Fn(usize) -> Vec<String>,
{
    use std::io::Write as _;
    if only_filter_active && only != Some(name) {
        let only_s = only.unwrap_or("INVALID");
        let _ = writeln!(log, "case {name}: skipped (only={only_s})");
        return;
    }
    run_case_n(log, name, applet, stdin_bytes, argv_builder);
}

/// Write the one case summary line (shared between the top-cases loop
/// and `run_case_n`). The first-run `AppletProbeOutcome` carries the
/// rlimit snapshot the applet child captured; this is where "per
/// applet per run (first run of each applet is enough)" lands in the
/// result file. A setup failure (`PipeFailed`/`ForkFailed`) is logged
/// as its own tag with the errno; a reaped run keeps the
/// raw/byte/status shape callers already parse.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn write_case_line(
    log: &mut std::fs::File,
    name: &str,
    failures: usize,
    n: usize,
    first: Option<AppletProbeOutcome>,
) {
    use std::io::Write as _;
    match first {
        Some(AppletProbeOutcome::Reaped { raw, byte, rlimits, rusage, fmem, stdout, stderr }) => {
            let byte_s = byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string());
            let _ = writeln!(
                log,
                "case {name}: failures {failures}/{n} (first raw=0x{raw:x} byte={byte_s} status={:?})",
                proto::decode_status(raw, byte)
            );
            match rlimits {
                Some(buf) => {
                    let pairs = proto::decode_rlimits_snapshot(&buf);
                    let _ = writeln!(log, "  rlimits={}", proto::format_rlimits(&pairs));
                }
                None => {
                    let _ = writeln!(log, "  rlimits=short");
                }
            }
            match rusage {
                Some(buf) => {
                    let values = proto::decode_rusage_snapshot(&buf);
                    let _ = writeln!(log, "  rusage={}", proto::format_rusage(&values));
                }
                None => {
                    let _ = writeln!(log, "  rusage=short");
                }
            }
            // ITEM-066 row 66.1/66.5: per-applet fmem/budget line. A
            // drift across runs 1 and 2 is the Wall 1 probe signal;
            // the host stub prints `budget_rc=-1 ... dmem=absent ...`
            // so the shape is exercisable without the PS5 syscalls.
            match fmem {
                Some(buf) => {
                    let values = proto::decode_fmem_snapshot(&buf);
                    let _ = writeln!(log, "  fmem={}", proto::format_fmem(values));
                }
                None => {
                    let _ = writeln!(log, "  fmem=short");
                }
            }
            let _ = writeln!(log, "  stdout={stdout:?}");
            let _ = writeln!(log, "  stderr={stderr:?}");
        }
        Some(AppletProbeOutcome::PipeFailed(e)) => {
            let _ = writeln!(
                log,
                "case {name}: failures {failures}/{n} (first pipe-failed errno={e})"
            );
        }
        Some(AppletProbeOutcome::ForkFailed(e)) => {
            let _ = writeln!(
                log,
                "case {name}: failures {failures}/{n} (first fork-failed errno={e})"
            );
        }
        None => {
            // Only reachable if N==0, which we never pass.
            let _ = writeln!(log, "case {name}: failures {failures}/{n} (no runs)");
        }
    }
    let _ = log.flush();
}

/// Log the parent's rusage + rlimits once at self-test start. Runs in
/// the self-test parent (not a fork child), so std alloc is free.
///
/// ITEM-065 row 65.15 (2026-11-22): also print the full rusage
/// snapshot (maxrss/minflt/majflt/nvcsw/nivcsw) so the per-applet
/// child rusage lines have a parent reference point. The standalone
/// `parent: maxrss=<N>` stays alongside for the existing residue
/// grep pattern.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn log_parent_state(log: &mut std::fs::File) {
    use std::io::Write as _;
    // SAFETY: zeroed rusage is fine as an out-parameter for getrusage.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let _ = unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let maxrss = ru.ru_maxrss as i64;

    // Reuse the async-signal-safe writers: write each snapshot into a
    // pipe we own, read it back, and format with the same helpers the
    // per-applet lines use.
    let rlimits_str = pipe_snapshot_through(
        write_rlimits_async_signal_safe,
        read_rlimits_snapshot,
        |buf| proto::format_rlimits(&proto::decode_rlimits_snapshot(&buf)),
    );
    let rusage_str = pipe_snapshot_through(
        write_rusage_async_signal_safe,
        read_rusage_snapshot,
        |buf| proto::format_rusage(&proto::decode_rusage_snapshot(&buf)),
    );
    // ITEM-066 row 66.1 (2026-11-22): parent fmem/budget baseline, so
    // the applet lines' fmem have a reference point.
    let fmem_str = pipe_snapshot_through(
        write_fmem_async_signal_safe,
        read_fmem_snapshot,
        |buf| proto::format_fmem(proto::decode_fmem_snapshot(&buf)),
    );
    let _ = writeln!(log, "parent: maxrss={maxrss} rlimits={rlimits_str}");
    let _ = writeln!(log, "parent: rusage={rusage_str}");
    let _ = writeln!(log, "parent: {fmem_str}");
    let _ = log.flush();
}

/// Write a snapshot into a pipe this process owns, read it back on the
/// same side, and format. Used only by `log_parent_state` so it can
/// reuse the async-signal-safe writers without a fork. Returns
/// `"pipe-failed"` when `pipe()` fails, `"short"` on a truncated read,
/// or the formatted snapshot otherwise.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn pipe_snapshot_through<W, R, B, F>(write_fn: W, read_fn: R, format_fn: F) -> String
where
    W: Fn(c_int),
    R: Fn(c_int) -> Option<B>,
    F: Fn(B) -> String,
{
    let mut p = [0i32; 2];
    if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
        return "pipe-failed".to_string();
    }
    write_fn(p[1]);
    unsafe { libc::close(p[1]) };
    let got = read_fn(p[0]);
    unsafe { libc::close(p[0]) };
    match got {
        Some(buf) => format_fn(buf),
        None => "short".to_string(),
    }
}

/// One applet-probe outcome. ITEM-065 residue instrument
/// (2026-11-22): before this split a `pipe()` or `fork()` failure
/// returned `(0, None, ..)` just like a child crash, so the self-test
/// could label a setup error as `Crashed`. A `Crashed` status now
/// means a child fault only; setup failures surface as
/// `PipeFailed`/`ForkFailed` with their errno.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
#[allow(clippy::large_enum_variant)] // one short-lived probe value, never stored in bulk
pub(crate) enum AppletProbeOutcome {
    /// The child was forked and reaped. `byte.is_none()` with `raw==0`
    /// is the Syscore coredump-and-reap shape (a real child fault).
    Reaped {
        raw: c_int,
        byte: Option<u8>,
        /// Rlimit snapshot (`proto::RLIMITS_SNAPSHOT_LEN` bytes) when
        /// the child wrote one before `dispatch`; `None` when the
        /// child faulted before the write, or when the self-test's
        /// own read truncated.
        rlimits: Option<[u8; proto::RLIMITS_SNAPSHOT_LEN]>,
        /// Rusage snapshot (`proto::RUSAGE_SNAPSHOT_LEN` bytes) when
        /// the child wrote one before `dispatch`; `None` when the
        /// child faulted before the write, or when the self-test's
        /// own read truncated. ITEM-065 row 65.15 (2026-11-22).
        rusage: Option<[u8; proto::RUSAGE_SNAPSHOT_LEN]>,
        /// Fmem/budget snapshot (`proto::FMEM_SNAPSHOT_LEN` bytes)
        /// when the child wrote one before `dispatch`; `None` when
        /// the child faulted before the write, or when the self-test's
        /// own read truncated. ITEM-066 row 66.1 (2026-11-22).
        fmem: Option<[u8; proto::FMEM_SNAPSHOT_LEN]>,
        stdout: String,
        stderr: String,
    },
    /// `pipe()` in the parent failed before any fork: setup error,
    /// not a child fault. Carries the errno.
    PipeFailed(c_int),
    /// `fork()` in the parent failed after the pipes were made: setup
    /// error, not a child fault. Carries the errno.
    ForkFailed(c_int),
}

#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
impl AppletProbeOutcome {
    /// True when the outcome counts as a self-test failure (either a
    /// real child fault or a setup error that stopped the probe).
    pub(crate) fn is_failure(&self) -> bool {
        match self {
            Self::Reaped { byte, .. } => byte.is_none(),
            Self::PipeFailed(_) | Self::ForkFailed(_) => true,
        }
    }
}

/// Fork one applet, running `coreutils::dispatch` in the child with piped
/// stdio, a status byte, and an rlimit snapshot. Returns
/// `AppletProbeOutcome`: `Reaped` (the child was forked and we have a
/// wait status), `PipeFailed(errno)` (a `pipe()` call in the parent
/// failed before any fork), or `ForkFailed(errno)` (the fork itself
/// failed). The child resets its budget, writes the rlimit snapshot
/// to its rlim pipe, and closes its fd table like the server's
/// `child_main`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn fork_applet_probe(
    applet: &str,
    argv: &[&str],
    stdin_bytes: &[u8],
) -> AppletProbeOutcome {
    use std::io::Write as _;
    use std::os::fd::FromRawFd;

    // Each pipe()'s failure is reported individually so the errno
    // reaches the caller. On any failure, close whatever is open.
    let mut inp = [0i32; 2];
    let mut outp = [0i32; 2];
    let mut errp = [0i32; 2];
    let mut statp = [0i32; 2];
    let mut rlimp = [0i32; 2];
    let mut rusp = [0i32; 2];
    if unsafe { libc::pipe(inp.as_mut_ptr()) } != 0 {
        return AppletProbeOutcome::PipeFailed(errno_now());
    }
    if unsafe { libc::pipe(outp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(errp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
            libc::close(outp[0]);
            libc::close(outp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(statp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
            libc::close(outp[0]);
            libc::close(outp[1]);
            libc::close(errp[0]);
            libc::close(errp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(rlimp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
            libc::close(outp[0]);
            libc::close(outp[1]);
            libc::close(errp[0]);
            libc::close(errp[1]);
            libc::close(statp[0]);
            libc::close(statp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(rusp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
            libc::close(outp[0]);
            libc::close(outp[1]);
            libc::close(errp[0]);
            libc::close(errp[1]);
            libc::close(statp[0]);
            libc::close(statp[1]);
            libc::close(rlimp[0]);
            libc::close(rlimp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    // ITEM-066 row 66.1/66.5 (2026-11-22): fmem/budget pipe, same shape
    // as rlimp/rusp. `proto::FMEM_SNAPSHOT_LEN`-byte widened layout
    // (budget_get Dmem/Vmem/Fmem entries + resident_fmem_count's
    // resident/mapped pages, with labelled errnos).
    let mut fmemp = [0i32; 2];
    if unsafe { libc::pipe(fmemp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(inp[0]);
            libc::close(inp[1]);
            libc::close(outp[0]);
            libc::close(outp[1]);
            libc::close(errp[0]);
            libc::close(errp[1]);
            libc::close(statp[0]);
            libc::close(statp[1]);
            libc::close(rlimp[0]);
            libc::close(rlimp[1]);
            libc::close(rusp[0]);
            libc::close(rusp[1]);
        }
        return AppletProbeOutcome::PipeFailed(e);
    }
    let (ir_, iw) = (inp[0], inp[1]);
    let (or_, ow) = (outp[0], outp[1]);
    let (er_, ew) = (errp[0], errp[1]);
    let (sr, sw) = (statp[0], statp[1]);
    let (rlr, rlw) = (rlimp[0], rlimp[1]);
    let (rur, ruw) = (rusp[0], rusp[1]);
    let (fmr, fmw) = (fmemp[0], fmemp[1]);

    // SAFETY: fork() in the single-threaded no-runtime self-test process;
    // the child's libthr thread id is corrected (ITEM-248).
    let pid = unsafe { psshd::platform::fork::fork() };
    if pid < 0 {
        let e = errno_now();
        unsafe {
            libc::close(ir_);
            libc::close(iw);
            libc::close(or_);
            libc::close(ow);
            libc::close(er_);
            libc::close(ew);
            libc::close(sr);
            libc::close(sw);
            libc::close(rlr);
            libc::close(rlw);
            libc::close(rur);
            libc::close(ruw);
            libc::close(fmr);
            libc::close(fmw);
        }
        return AppletProbeOutcome::ForkFailed(e);
    }
    if pid == 0 {
        // CHILD: never returns.
        applet_child(applet, argv, [ir_, ow, ew], sw, rlw, ruw, fmw);
    }

    // PARENT.
    unsafe {
        libc::close(ir_);
        libc::close(ow);
        libc::close(ew);
        libc::close(sw);
        libc::close(rlw); // nor the rlimit pipe
        libc::close(ruw); // nor the rusage pipe
        libc::close(fmw); // nor the fmem pipe
    }

    // Feed stdin, then close the write end so the child sees EOF.
    {
        let mut sin = unsafe { std::fs::File::from_raw_fd(iw) };
        if !stdin_bytes.is_empty() {
            let _ = sin.write_all(stdin_bytes);
            let _ = sin.flush();
        }
        // dropped here -> EOF for the child
    }

    // Drain stdout/stderr with a bound (a hung child must not hang us).
    let stdout = read_fd_bounded(or_, 3000);
    let stderr = read_fd_bounded(er_, 3000);
    unsafe {
        libc::close(or_);
        libc::close(er_);
    }

    // Read the rlimit + rusage + fmem snapshots (best effort: a
    // truncated read means the child crashed before completing the
    // write).
    let rlimits = read_rlimits_snapshot(rlr);
    unsafe { libc::close(rlr) };
    let rusage = read_rusage_snapshot(rur);
    unsafe { libc::close(rur) };
    let fmem = read_fmem_snapshot(fmr);
    unsafe { libc::close(fmr) };

    let (raw, _) = wait_child_bounded(pid, 3000);
    let byte = read_status_byte(sr);
    unsafe { libc::close(sr) };
    AppletProbeOutcome::Reaped { raw, byte, rlimits, rusage, fmem, stdout, stderr }
}

/// Current errno via libc's thread-local. One TLS deref; async-safe
/// in a single-threaded parent.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn errno_now() -> c_int {
    // SAFETY: reading the platform errno slot.
    unsafe { *libc::__error() }
}

/// Parent-side read of the child's rlimit snapshot. Returns `Some(buf)`
/// when the full `proto::RLIMITS_SNAPSHOT_LEN` bytes arrived, `None`
/// on a short/empty pipe (a child that faulted before writing).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn read_rlimits_snapshot(rlr: c_int) -> Option<[u8; proto::RLIMITS_SNAPSHOT_LEN]> {
    let mut buf = [0u8; proto::RLIMITS_SNAPSHOT_LEN];
    let mut filled = 0usize;
    loop {
        let n = unsafe {
            libc::read(
                rlr,
                buf.as_mut_ptr().add(filled) as *mut _,
                proto::RLIMITS_SNAPSHOT_LEN - filled,
            )
        };
        if n <= 0 {
            break;
        }
        filled += n as usize;
        if filled >= proto::RLIMITS_SNAPSHOT_LEN {
            break;
        }
    }
    if filled == proto::RLIMITS_SNAPSHOT_LEN {
        Some(buf)
    } else {
        None
    }
}

/// Arguments passed to the rfork_thread-arm child via a parent-stack
/// pointer (ITEM-065 row 65.15 instrument, 2026-11-22). Without RFMEM
/// the child gets a copy-on-write copy of the parent's memory, so all
/// strings and slices this struct points at stay valid in the child
/// for the fork_applet_rfork_probe call that built them. `#[repr(C)]`
/// keeps the layout predictable (the child casts the opaque void *
/// back to this type).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
#[repr(C)]
struct RforkAppletArgs<'a> {
    ppid: libc::pid_t,
    /// Parent's pipe fds (as numbers in the parent's descriptor
    /// table). The child rdups each back into its own table, as the
    /// production `child_entry` does for status + stdout
    /// (src/platform/child.rs:465-473).
    stdin_fd: c_int,
    stdout_fd: c_int,
    stderr_fd: c_int,
    status_fd: c_int,
    rlim_fd: c_int,
    rusage_fd: c_int,
    /// Fmem/budget pipe write fd in the parent's table (ITEM-066 row
    /// 66.1/66.5, 2026-11-22). The child rdups it and writes a
    /// `proto::FMEM_SNAPSHOT_LEN`-byte snapshot (budget_get(0, ...)
    /// Dmem/Vmem/Fmem entries + resident_fmem_count(getpid(), ...)
    /// resident/mapped pages, labelled errnos) to it before
    /// `dispatch`.
    fmem_fd: c_int,
    /// The applet name (`ls`, `wc`, ...) and its argv. The slices
    /// live in the parent's stack; the child reads them directly.
    applet: &'a str,
    argv: &'a [&'a str],
}

/// Ready-byte marker written on the status pipe after the child's
/// rdup sweep completes (ITEM-065 row 65.15). Distinct value so the
/// parent's `wait_ready_byte` reads it unambiguously; the child's
/// final status byte is the applet's exit code (0-255), which can
/// coincide with this value but comes LATER in the pipe stream (the
/// parent reads ready byte first, then the status byte at reap).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_READY_BYTE: u8 = 0xBE;

/// Distinct status-byte values the rfork-arm child uses for its
/// pre-dispatch setup failures. Chosen OUTSIDE applet exit-code
/// range (0-127 for coreutils) so a parent that reads one of these
/// in the status byte never confuses it with a legitimate applet
/// exit. Mirrors the production `STATUS_RDUP_*` constants in
/// src/platform/child.rs but kept local to this probe.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_IN: u8 = 0xF1;
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_OUT: u8 = 0xF2;
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_ERR: u8 = 0xF3;
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_RLIM: u8 = 0xF4;
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_RUSAGE: u8 = 0xF5;
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const RFORK_STATUS_RDUP_FMEM: u8 = 0xF6;

/// Child entry for the rfork_thread-arm applet probe (ITEM-065 row
/// 65.15, 2026-11-22). Mirrors `src/platform/child.rs::child_entry`'s
/// signal reset -> `budget_set(0)` -> `rdup` -> ready byte pattern,
/// then falls into the same shape as `applet_child` (write rlimits +
/// rusage, dup2 stdio, close extras, `coreutils::dispatch`, status
/// byte, `_exit`). Never returns.
///
/// Ready-byte handshake (fix from pi review, 2026-11-22): the parent
/// cannot close its copies of the six pipe write ends until the
/// child has rdup'd them all, or the child's rdup races the
/// parent's close(). The child writes `RFORK_READY_BYTE` to its
/// (rdup'd) status-pipe write end after every rdup succeeds; the
/// parent reads one byte on the status-pipe read end before
/// closing. Mirrors `src/platform/child.rs:wait_ready`.
///
/// # Safety
/// Only for the child side of `rfork_thread_proc_cfdg`: `arg` must
/// point at a live `RforkAppletArgs` on the parent's stack (CoW
/// copied by the kernel). Must stay async-signal-safe-ish through
/// the `rdup` sweep (see CLAUDE.md "Child-process scheme"); the
/// applet dispatch itself allocates like `applet_child`'s path.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
unsafe extern "C" fn rfork_applet_entry(arg: *mut std::ffi::c_void) -> c_int {
    use std::io::Write as _;

    // Match src/platform/child.rs::child_reset_signals: SIG_DFL on
    // SIGINT/SIGTERM/SIGPIPE before anything that could block or
    // write (signal-safety(7); no heap, no lock).
    libc::signal(libc::SIGINT, libc::SIG_DFL);
    libc::signal(libc::SIGTERM, libc::SIG_DFL);
    libc::signal(libc::SIGPIPE, libc::SIG_DFL);

    if arg.is_null() {
        libc::_exit(1);
    }
    let a = &*(arg as *const RforkAppletArgs);

    // RFCFDG left the table empty: rdup the status descriptor FIRST
    // so every subsequent failure can report via a distinct status
    // byte (matching `src/platform/child.rs::child_entry`'s
    // STATUS_RDUP_STATUS_FAILED early exit). budget_set runs after:
    // if it fails, the status pipe is already open and we can
    // report errno + STATUS_BUDGET_FAILED the same way
    // applet_child does.
    let sw = psshd::platform::rdup::rdup(a.ppid, a.status_fd);
    if sw < 0 {
        // No way to tell the parent (the status pipe is unreachable).
        // Match child.rs's STATUS_RDUP_STATUS_FAILED exit code.
        libc::_exit(1);
    }

    // budget_set, with the same instrument shape as applet_child:
    // on failure write errno to the status pipe and _exit with
    // STATUS_BUDGET_FAILED, so the parent decodes (raw=0x6500,
    // byte=errno). No byte with status 0 means a true fork-child
    // fault (Syscore coredump-and-reap).
    if let Err(e) = budget::budget_set(0) {
        let byte = [e as u8];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(STATUS_BUDGET_FAILED as c_int);
    }

    // rdup the remaining five descriptors. On each failure, write
    // a DISTINCT status byte (RFORK_STATUS_RDUP_*) that is outside
    // the applet exit-code range so the parent cannot confuse it
    // with a legitimate applet result. _exit code mirrors the byte
    // for symmetry.
    let in_fd = psshd::platform::rdup::rdup(a.ppid, a.stdin_fd);
    if in_fd < 0 {
        let byte = [RFORK_STATUS_RDUP_IN];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_IN as c_int);
    }
    let out_fd = psshd::platform::rdup::rdup(a.ppid, a.stdout_fd);
    if out_fd < 0 {
        let byte = [RFORK_STATUS_RDUP_OUT];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_OUT as c_int);
    }
    let err_fd = psshd::platform::rdup::rdup(a.ppid, a.stderr_fd);
    if err_fd < 0 {
        let byte = [RFORK_STATUS_RDUP_ERR];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_ERR as c_int);
    }
    let rlw = psshd::platform::rdup::rdup(a.ppid, a.rlim_fd);
    if rlw < 0 {
        let byte = [RFORK_STATUS_RDUP_RLIM];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_RLIM as c_int);
    }
    let ruw = psshd::platform::rdup::rdup(a.ppid, a.rusage_fd);
    if ruw < 0 {
        let byte = [RFORK_STATUS_RDUP_RUSAGE];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_RUSAGE as c_int);
    }
    let fmw = psshd::platform::rdup::rdup(a.ppid, a.fmem_fd);
    if fmw < 0 {
        let byte = [RFORK_STATUS_RDUP_FMEM];
        libc::write(sw, byte.as_ptr() as *const _, 1);
        libc::_exit(RFORK_STATUS_RDUP_FMEM as c_int);
    }

    // READY byte: every rdup succeeded. The parent waits on the
    // status pipe for one byte before closing its copies of the
    // write ends; this write unblocks it. Pre-dispatch so a slow
    // dispatch cannot stall the handshake.
    let ready = [RFORK_READY_BYTE];
    libc::write(sw, ready.as_ptr() as *const _, 1);

    // Rlimit + rusage + fmem snapshots before any allocating work
    // (strict CLAUDE.md "Child-process scheme" discipline: fixed
    // stack buffer, write(2) only, async-signal-safe).
    write_rlimits_async_signal_safe(rlw);
    write_rusage_async_signal_safe(ruw);
    write_fmem_async_signal_safe(fmw);

    // dup2 stdio onto 0/1/2.
    libc::dup2(in_fd, 0);
    libc::dup2(out_fd, 1);
    libc::dup2(err_fd, 2);

    // Close everything from 3 up except the status-pipe write end.
    // This drops the rdup'd stdin/stdout/stderr and the rlim+rusage
    // write ends (so their parent ends see EOF).
    for fd in 3..MAX_FD {
        if fd != sw {
            libc::close(fd);
        }
    }

    // A defined PATH for the `env true` case; same as applet_child.
    std::env::set_var("PATH", "/data/psshd/bin");

    let args: Vec<std::ffi::OsString> =
        a.argv.iter().map(|s| std::ffi::OsString::from(*s)).collect();
    // ITEM-069 #69.2: the rfork_thread-arm applet probe is also a
    // fork child whose std::env::args_os() can come back empty on a
    // seeded boot. Feed uucore the explicit argv BEFORE dispatch so
    // its ARGV LazyLock reads this instead of args_os() and does
    // not panic. The call is async-signal-safe in the sense that
    // matters here (the applet_child_main scheme runs normal std in
    // a fork child of a single-threaded parent; this rfork arm is a
    // stricter probe but set_fork_child_argv's std::sync::Mutex and
    // the follow-on allocation are the same shape dispatch itself
    // uses immediately below, so this adds no new constraint).
    uucore::set_fork_child_argv(&args);
    let code = coreutils::dispatch(a.applet, args.into_iter()).unwrap_or(127);

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    let byte = [code as u8];
    libc::write(sw, byte.as_ptr() as *const _, 1);
    libc::_exit(code);
}

/// Fork one applet via the proven `rfork_thread(RFPROC | RFCFDG)`
/// child scheme (ITEM-065 row 65.15 instrument, 2026-11-22) instead
/// of plain `libc::fork()`, with the same stdio/status/rlim/rusage
/// pipe set as `fork_applet_probe`. Reuses src/platform/child.rs via
/// its plain-Rust `rfork_thread_proc_cfdg` wrapper (holds SPAWN_LOCK
/// through the spawn via `try_spawn_guard`); the platform-crate
/// boundary (see CLAUDE.md) stays respected -- no dependencies on
/// the vendored PS5 Rust runtime are added here.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn fork_applet_rfork_probe(
    applet: &str,
    argv: &[&str],
    stdin_bytes: &[u8],
) -> AppletProbeOutcome {
    use std::io::Write as _;
    use std::os::fd::FromRawFd;

    let mut inp = [0i32; 2];
    let mut outp = [0i32; 2];
    let mut errp = [0i32; 2];
    let mut statp = [0i32; 2];
    let mut rlimp = [0i32; 2];
    let mut rusp = [0i32; 2];
    // Close helper that covers every pipe pair opened so far.
    macro_rules! close_pipes {
        ($($p:expr),*) => {
            $(unsafe {
                if $p[0] >= 0 { libc::close($p[0]); }
                if $p[1] >= 0 { libc::close($p[1]); }
            })*
        };
    }
    if unsafe { libc::pipe(inp.as_mut_ptr()) } != 0 {
        return AppletProbeOutcome::PipeFailed(errno_now());
    }
    if unsafe { libc::pipe(outp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp);
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(errp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp, outp);
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(statp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp, outp, errp);
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(rlimp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp, outp, errp, statp);
        return AppletProbeOutcome::PipeFailed(e);
    }
    if unsafe { libc::pipe(rusp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp, outp, errp, statp, rlimp);
        return AppletProbeOutcome::PipeFailed(e);
    }
    // ITEM-066 row 66.1 (2026-11-22): fmem/budget pipe for the rfork
    // arm too, same shape as fork_applet_probe.
    let mut fmemp = [0i32; 2];
    if unsafe { libc::pipe(fmemp.as_mut_ptr()) } != 0 {
        let e = errno_now();
        close_pipes!(inp, outp, errp, statp, rlimp, rusp);
        return AppletProbeOutcome::PipeFailed(e);
    }

    let (ir_, iw) = (inp[0], inp[1]);
    let (or_, ow) = (outp[0], outp[1]);
    let (er_, ew) = (errp[0], errp[1]);
    let (sr, sw) = (statp[0], statp[1]);
    let (rlr, rlw) = (rlimp[0], rlimp[1]);
    let (rur, ruw) = (rusp[0], rusp[1]);
    let (fmr, fmw) = (fmemp[0], fmemp[1]);

    let mut args = RforkAppletArgs {
        // SAFETY: plain getpid.
        ppid: unsafe { libc::getpid() },
        stdin_fd: ir_,
        stdout_fd: ow,
        stderr_fd: ew,
        status_fd: sw,
        rlim_fd: rlw,
        rusage_fd: ruw,
        fmem_fd: fmw,
        applet,
        argv,
    };
    let argp = &mut args as *mut RforkAppletArgs as *mut std::ffi::c_void;

    // Take the shared spawn gate -- SPAWN_LOCK through the whole
    // rfork + pipe setup. Rejects if libSceSystemService is loaded.
    let _guard = match psshd::platform::child::try_spawn_guard() {
        Ok(g) => g,
        Err(_) => {
            unsafe {
                libc::close(ir_); libc::close(iw);
                libc::close(or_); libc::close(ow);
                libc::close(er_); libc::close(ew);
                libc::close(sr); libc::close(sw);
                libc::close(rlr); libc::close(rlw);
                libc::close(rur); libc::close(ruw);
                libc::close(fmr); libc::close(fmw);
            }
            // EPERM is the closest fit: SYSSVC_LOADED is a policy
            // refusal, not a system error.
            return AppletProbeOutcome::ForkFailed(libc::EPERM);
        }
    };

    // SAFETY: SPAWN_LOCK is held (the `try_spawn_guard` taken above) and
    // `argp` points at the arg block `rfork_applet_entry` reads.
    let pid = unsafe { psshd::platform::child::rfork_thread_proc_cfdg(rfork_applet_entry, argp) };
    if pid < 0 {
        let e = errno_now();
        unsafe {
            libc::close(ir_); libc::close(iw);
            libc::close(or_); libc::close(ow);
            libc::close(er_); libc::close(ew);
            libc::close(sr); libc::close(sw);
            libc::close(rlr); libc::close(rlw);
            libc::close(rur); libc::close(ruw);
            libc::close(fmr); libc::close(fmw);
        }
        return AppletProbeOutcome::ForkFailed(e);
    }

    // PARENT.
    //
    // Ready-byte handshake (pi review, 2026-11-22): read one byte
    // on the status pipe BEFORE closing our copies of the write
    // ends. Without it, the parent's close() would race the child's
    // rdup() -- a child that loses the race gets EBADF on rdup and
    // exits with a spurious status byte that has nothing to do
    // with the residue. Timeout bounds the wait: a child that dies
    // mid-rdup gives EOF on the status pipe, surfacing as
    // `ready=None` -> treat like a crash.
    let ready = read_ready_byte_bounded(sr, 3000);
    unsafe {
        libc::close(ir_);
        libc::close(ow);
        libc::close(ew);
        libc::close(sw);
        libc::close(rlw);
        libc::close(ruw);
        libc::close(fmw);
    }

    // Feed stdin, then close so the child sees EOF.
    {
        let mut sin = unsafe { std::fs::File::from_raw_fd(iw) };
        if !stdin_bytes.is_empty() {
            let _ = sin.write_all(stdin_bytes);
            let _ = sin.flush();
        }
    }

    let stdout = read_fd_bounded(or_, 3000);
    let stderr = read_fd_bounded(er_, 3000);
    unsafe {
        libc::close(or_);
        libc::close(er_);
    }

    let rlimits = read_rlimits_snapshot(rlr);
    unsafe { libc::close(rlr) };
    let rusage = read_rusage_snapshot(rur);
    unsafe { libc::close(rur) };
    let fmem = read_fmem_snapshot(fmr);
    unsafe { libc::close(fmr) };

    let (raw, _) = wait_child_bounded(pid, 3000);
    // After a ready byte arrived, the NEXT byte on the pipe is the
    // final status byte (the child wrote it before `_exit`). If the
    // ready byte never arrived, the child crashed or an rdup wrote
    // a distinct `RFORK_STATUS_RDUP_*` byte in its place -- read it
    // as the status byte so the parent still decodes a signal.
    let byte = match ready {
        Some(RFORK_READY_BYTE) => read_status_byte(sr),
        Some(early) => Some(early),
        None => None,
    };
    unsafe { libc::close(sr) };
    // Guard dropped here, after the whole spawn.
    drop(_guard);
    AppletProbeOutcome::Reaped { raw, byte, rlimits, rusage, fmem, stdout, stderr }
}

/// Read exactly one byte from the status pipe, giving up after
/// `timeout_ms`. Returns `Some(byte)` on success, `None` on EOF
/// (peer closed write end before writing) or timeout (peer hung
/// before a write). ITEM-065 row 65.15 rfork-arm ready-byte
/// handshake (fix from pi review, 2026-11-22): the parent cannot
/// close its copies of the six pipe write ends until the child's
/// rdup sweep finishes; this is how it waits. Mirrors the
/// bounded-poll shape of `read_fd_bounded`, but reads exactly one
/// byte (no buffer growth).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn read_ready_byte_bounded(fd: c_int, timeout_ms: u64) -> Option<u8> {
    let start = std::time::Instant::now();
    loop {
        let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        let remaining = timeout_ms.saturating_sub(start.elapsed().as_millis() as u64);
        if remaining == 0 {
            return None;
        }
        // SAFETY: plain poll syscall on a live fd.
        let r = unsafe { libc::poll(&mut pfd, 1, remaining.min(1000) as c_int) };
        if r < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
            || pfd.revents & libc::POLLIN != 0
        {
            let mut buf = [0u8; 1];
            // SAFETY: buf is live for the call.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, 1) };
            if n == 1 {
                return Some(buf[0]);
            }
            return None; // EOF or error
        }
        if start.elapsed().as_millis() as u64 >= timeout_ms {
            return None;
        }
    }
}

/// Parent-side read of the child's fmem/budget snapshot. Returns
/// `Some(buf)` when the full `proto::FMEM_SNAPSHOT_LEN` bytes arrived,
/// `None` on a short/empty pipe (a child that faulted before writing).
/// ITEM-066 row 66.1 instrument (2026-11-22).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn read_fmem_snapshot(fmr: c_int) -> Option<[u8; proto::FMEM_SNAPSHOT_LEN]> {
    let mut buf = [0u8; proto::FMEM_SNAPSHOT_LEN];
    let mut filled = 0usize;
    loop {
        let n = unsafe {
            libc::read(
                fmr,
                buf.as_mut_ptr().add(filled) as *mut _,
                proto::FMEM_SNAPSHOT_LEN - filled,
            )
        };
        if n <= 0 {
            break;
        }
        filled += n as usize;
        if filled >= proto::FMEM_SNAPSHOT_LEN {
            break;
        }
    }
    if filled == proto::FMEM_SNAPSHOT_LEN {
        Some(buf)
    } else {
        None
    }
}

/// Parent-side read of the child's rusage snapshot. Returns `Some(buf)`
/// when the full `proto::RUSAGE_SNAPSHOT_LEN` bytes arrived, `None`
/// on a short/empty pipe (a child that faulted before writing).
/// ITEM-065 row 65.15 instrument.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn read_rusage_snapshot(rur: c_int) -> Option<[u8; proto::RUSAGE_SNAPSHOT_LEN]> {
    let mut buf = [0u8; proto::RUSAGE_SNAPSHOT_LEN];
    let mut filled = 0usize;
    loop {
        let n = unsafe {
            libc::read(
                rur,
                buf.as_mut_ptr().add(filled) as *mut _,
                proto::RUSAGE_SNAPSHOT_LEN - filled,
            )
        };
        if n <= 0 {
            break;
        }
        filled += n as usize;
        if filled >= proto::RUSAGE_SNAPSHOT_LEN {
            break;
        }
    }
    if filled == proto::RUSAGE_SNAPSHOT_LEN {
        Some(buf)
    } else {
        None
    }
}

/// The forked applet child: budget reset, dup2 the stdio onto 0/1/2,
/// close every other fd except the status-pipe write end, set a defined
/// PATH, run the applet in-process via `coreutils::dispatch`, flush,
/// write the status byte and `_exit`. Never returns.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn applet_child(
    applet: &str,
    argv: &[&str],
    stdio: [c_int; 3],
    sw: c_int,
    rlw: c_int,
    ruw: c_int,
    fmw: c_int,
) -> ! {
    // ITEM-065 #65.9 instrument (2026-11-22): see applet_child_main
    // above -- on an aged console the forest check's prime suspect is
    // this discarded `budget_set(0)`. A failure now exits
    // `STATUS_BUDGET_FAILED` (raw=0x6500) with errno in the status
    // byte, distinct from the crash (raw=0, no byte) shape.
    if let Err(e) = budget::budget_set(0) {
        let byte = [e as u8];
        // SAFETY: one status byte to the still-open write end.
        unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
        // SAFETY: raw _exit, no atexit handlers, no std cleanup.
        unsafe { libc::_exit(STATUS_BUDGET_FAILED as c_int) };
    }

    // Rlimit + rusage + fmem snapshots before any allocating work
    // (ITEM-065 residue instruments, 2026-11-22; row 65.15 adds
    // rusage; ITEM-066 row 66.1 adds fmem/budget). Same strict
    // discipline as `applet_child_main`: fixed stack buffer, one
    // raw syscall per field, `write(2)` only. The close-all-fds
    // loop below drops the three pipe write ends as a side effect,
    // giving the parent EOF on each.
    write_rlimits_async_signal_safe(rlw);
    write_rusage_async_signal_safe(ruw);
    write_fmem_async_signal_safe(fmw);

    // SAFETY: dup2 to fixed descriptors 0/1/2.
    unsafe {
        libc::dup2(stdio[0], 0);
        libc::dup2(stdio[1], 1);
        libc::dup2(stdio[2], 2);
    }

    // Close everything from 3 up except the status-pipe write end.
    for fd in 3..MAX_FD {
        if fd != sw {
            // SAFETY: close() on a closed fd returns EBADF harmlessly.
            unsafe { libc::close(fd) };
        }
    }

    // A defined PATH so the `env true` case can resolve `true` (installed
    // as /data/psshd/bin/true by the run script). The loader gives sh an
    // empty env; the child is single-threaded, so std env access is safe.
    std::env::set_var("PATH", "/data/psshd/bin");

    let args: Vec<std::ffi::OsString> =
        argv.iter().map(|a| std::ffi::OsString::from(*a)).collect();
    // ITEM-069 #69.2: same reason as applet_child_main -- the
    // fork child's std::env::args_os() can come back empty on a
    // seeded boot and uucore's ARGV[0] would panic. Feed uucore
    // the explicit argv.
    uucore::set_fork_child_argv(&args);
    let code = coreutils::dispatch(applet, args.into_iter()).unwrap_or(127);

    // Flush std before the status byte, so buffered output reaches the
    // pipe before the child exits.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    // SAFETY: one status byte; async-signal-safe.
    let byte = [code as u8];
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    // SAFETY: raw _exit, no atexit handlers, no std cleanup in the child.
    unsafe { libc::_exit(code) };
}

/// Bounded reap: poll `waitpid(WNOHANG)` until the child is reaped or the
/// timeout expires. Returns (raw status, reaped). The applets are quick;
/// the bound catches a hung applet so the self-test still writes a result.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn wait_child_bounded(pid: libc::pid_t, timeout_ms: u64) -> (c_int, bool) {
    let start = std::time::Instant::now();
    loop {
        let mut status: c_int = 0;
        // SAFETY: plain syscall with a live out-param.
        let w = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if w == pid {
            return (status, true);
        }
        if w < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD) {
            return (0, false);
        }
        if start.elapsed().as_millis() as u64 >= timeout_ms {
            // SAFETY: give up on a hung child and move on.
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let _ = unsafe { libc::waitpid(pid, &mut 0, 0) };
            return (0, false);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Time one loader-spawned `ls /data/psshd` (the server's external path:
/// `process::spawn` routes a non-`sh` basename to the loader) so the
/// self-test can compare it against the forked `ls` timing.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn time_loader_ls(log: &mut std::fs::File) -> u128 {
    use std::ffi::CString;
    use std::io::{Read as _, Write as _};

    use psshd::platform::process::{self, Command, Stdio, StdioFd};

    let start = std::time::Instant::now();
    let mut cmd = Command::new(std::path::PathBuf::from("/data/psshd/bin/ls"));
    cmd.argv = vec![
        CString::new("ls").unwrap(),
        CString::new("/data/psshd").unwrap(),
    ];
    cmd.env = vec![CString::new("PATH=/data/psshd/bin").unwrap()];
    cmd.cwd = Some(std::path::PathBuf::from("/data/psshd"));

    let mut child = match process::spawn(
        &cmd,
        Stdio {
            stdin: StdioFd::Null,
            stdout: StdioFd::Pipe,
            stderr: StdioFd::Pipe,
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(log, "timing loader ls: SPAWN ERROR: {e}");
            return 0;
        }
    };

    if let Some(f) = child.stdout.as_mut() {
        let mut s = String::new();
        let _ = f.read_to_string(&mut s);
    }
    if let Some(f) = child.stderr.as_mut() {
        let mut s = String::new();
        let _ = f.read_to_string(&mut s);
    }
    let _ = child.wait();
    start.elapsed().as_millis()
}

// -------------------------------------------------------------------
// Primitive bisect probes (ITEM-065 #65.2 finding, forkd-test builds)
// -------------------------------------------------------------------

/// Fork a child that runs `body` (with stdin already piped) and returns
/// (raw wait status, status byte, stdout, stderr). Same fork/pipe/status
/// machinery as `fork_applet_probe`, but the child runs `body` in place of
/// `coreutils::dispatch`, so a single primitive can be tested in
/// isolation.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn fork_probe(body: fn() -> i32, stdin_bytes: &[u8]) -> (c_int, Option<u8>, String, String) {
    use std::io::Write as _;
    use std::os::fd::FromRawFd;

    let mut inp = [0i32; 2];
    let mut outp = [0i32; 2];
    let mut errp = [0i32; 2];
    let mut statp = [0i32; 2];
    if unsafe { libc::pipe(inp.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(outp.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(errp.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(statp.as_mut_ptr()) } != 0
    {
        return (0, None, String::new(), String::new());
    }
    let (ir_, iw) = (inp[0], inp[1]);
    let (or_, ow) = (outp[0], outp[1]);
    let (er_, ew) = (errp[0], errp[1]);
    let (sr, sw) = (statp[0], statp[1]);

    // SAFETY: fork() in the single-threaded no-runtime self-test process;
    // the child's libthr thread id is corrected (ITEM-248).
    let pid = unsafe { psshd::platform::fork::fork() };
    if pid < 0 {
        unsafe {
            libc::close(ir_);
            libc::close(iw);
            libc::close(or_);
            libc::close(ow);
            libc::close(er_);
            libc::close(ew);
            libc::close(sr);
            libc::close(sw);
        }
        return (0, None, String::new(), String::new());
    }
    if pid == 0 {
        // CHILD: never returns.
        probe_child(body, [ir_, ow, ew], sw);
    }

    // PARENT.
    unsafe {
        libc::close(ir_);
        libc::close(ow);
        libc::close(ew);
        libc::close(sw);
    }
    {
        let mut sin = unsafe { std::fs::File::from_raw_fd(iw) };
        if !stdin_bytes.is_empty() {
            let _ = sin.write_all(stdin_bytes);
            let _ = sin.flush();
        }
    }
    let stdout = read_fd_bounded(or_, 3000);
    let stderr = read_fd_bounded(er_, 3000);
    unsafe {
        libc::close(or_);
        libc::close(er_);
    }
    let (raw, _) = wait_child_bounded(pid, 3000);
    let byte = read_status_byte(sr);
    unsafe { libc::close(sr) };
    (raw, byte, stdout, stderr)
}

/// The forked primitive child: budget reset, dup2 stdio, close sweep,
/// set PATH, run `body`, flush, write the status byte and `_exit`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_child(body: fn() -> i32, stdio: [c_int; 3], sw: c_int) -> ! {
    let _ = budget::budget_set(0);
    unsafe {
        libc::dup2(stdio[0], 0);
        libc::dup2(stdio[1], 1);
        libc::dup2(stdio[2], 2);
    }
    for fd in 3..MAX_FD {
        if fd != sw {
            unsafe { libc::close(fd) };
        }
    }
    std::env::set_var("PATH", "/data/psshd/bin");

    let code = body();

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    let byte = [code as u8];
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    unsafe { libc::_exit(code) };
}

/// `ls`'s core: list a directory.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_read_dir() -> i32 {
    match std::fs::read_dir("/data/psshd") {
        Ok(entries) => {
            let n = entries.count();
            println!("read_dir: {n} entries");
            0
        }
        Err(e) => {
            eprintln!("read_dir: {e}");
            1
        }
    }
}

/// File read (a control: does plain file access crash?).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_read_file() -> i32 {
    match std::fs::read("/data/psshd/password") {
        Ok(b) => {
            println!("read_file: {} bytes", b.len());
            0
        }
        Err(e) => {
            eprintln!("read_file: {e}");
            1
        }
    }
}

/// stdin read (`wc`, `sort` read stdin through uucore).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_read_stdin() -> i32 {
    use std::io::Read as _;
    let mut s = String::new();
    match std::io::stdin().read_to_string(&mut s) {
        Ok(n) => {
            println!("read_stdin: {n} bytes");
            0
        }
        Err(e) => {
            eprintln!("read_stdin: {e}");
            1
        }
    }
}

/// Allocation: a 1 MiB buffer (does a big malloc crash?).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_malloc() -> i32 {
    let mut v: Vec<u8> = Vec::with_capacity(1 << 20);
    v.resize(1 << 20, 0x5a);
    println!("malloc: {} bytes", v.len());
    0
}

/// Thread creation (`sort` via rayon).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_thread() -> i32 {
    let h = std::thread::spawn(|| 1 + 1);
    match h.join() {
        Ok(r) => {
            println!("thread: {r}");
            0
        }
        Err(_) => {
            eprintln!("thread: join failed");
            1
        }
    }
}

/// Environment read (`env`, uucore locale/locale lookup).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_env_get() -> i32 {
    match std::env::var("PATH") {
        Ok(p) => {
            println!("env_get: PATH={p}");
            0
        }
        Err(_) => {
            eprintln!("env_get: PATH unset");
            1
        }
    }
}

/// execve of the coreutils ELF (`env true` does this).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_execve() -> i32 {
    use std::ffi::CString;
    let path = match CString::new("/data/psshd/bin/true") {
        Ok(p) => p,
        Err(_) => return 127,
    };
    let arg0 = match CString::new("true") {
        Ok(a) => a,
        Err(_) => return 127,
    };
    let argv = [arg0.as_ptr(), std::ptr::null()];
    // SAFETY: the strings are NUL-terminated and argv is null-terminated.
    unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), std::ptr::null()) };
    eprintln!("execve failed: {}", std::io::Error::last_os_error());
    127
}

/// `isatty` (the lead suspect: `ls` calls it for terminal-width layout,
/// uucore may for buffering/colour).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_is_terminal() -> i32 {
    use std::io::IsTerminal as _;
    let t = std::io::stdout().is_terminal();
    println!("is_terminal(stdout): {t}");
    0
}

/// `setlocale` (uucore locale init, e.g. `ls` sort order, `wc` encoding).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_setlocale() -> i32 {
    let name = b"\0";
    let r = unsafe { libc::setlocale(libc::LC_ALL, name.as_ptr() as *const libc::c_char) };
    if r.is_null() {
        eprintln!("setlocale: failed");
        1
    } else {
        println!("setlocale: ok");
        0
    }
}

/// `ioctl(TIOCGWINSZ)` (terminal-width ioctl, the other half of isatty).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_ioctl_winsz() -> i32 {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut ws) };
    if r == 0 {
        println!("ioctl TIOCGWINSZ: ok ({}x{})", ws.ws_col, ws.ws_row);
        0
    } else {
        eprintln!("ioctl TIOCGWINSZ: {}", std::io::Error::last_os_error());
        1
    }
}

/// `sysconf(_SC_NPROCESSORS_ONLN)` (rayon's `available_parallelism`, for
/// `sort`).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_sysconf_nproc() -> i32 {
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) };
    if n < 0 {
        eprintln!("sysconf nproc: failed");
        1
    } else {
        println!("sysconf nproc: {n}");
        0
    }
}

/// Write a short labelled record (`<label>=<n>\n`) to stdout (fd 1)
/// using a fixed stack buffer, no Rust alloc. Used by `probe_brk` and
/// `probe_small_alloc` to report progress one record at a time
/// (ITEM-065 row 65.15, "progress written to the existing pipe as
/// fixed-size records, no allocation for the reporting itself"). The
/// label is a small static string; `n` is a u64 counter. The record
/// is at most `32 + label.len()` bytes; larger counters are truncated
/// at 20 digits (u64::MAX).
///
/// Async-signal-safe: `write(2)` only, no heap, no panic. A failed
/// write is dropped silently (the probe's purpose is leaving the LAST
/// completed count where the parent can still read it; a write error
/// to fd 1 would mean the stdout pipe is closed, in which case losing
/// a record is the parent's choice).
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn write_u64_record(label: &str, n: u64) {
    // Stack buffer: 32 label bytes + "=" + 20 decimal digits + "\n".
    let mut buf = [0u8; 64];
    let label_bytes = label.as_bytes();
    let llen = if label_bytes.len() <= 32 { label_bytes.len() } else { 32 };
    let mut pos = 0;
    buf[..llen].copy_from_slice(&label_bytes[..llen]);
    pos += llen;
    buf[pos] = b'=';
    pos += 1;
    // u64 -> decimal, by division. Max 20 digits.
    let mut digits = [0u8; 20];
    let mut dlen = 0;
    let mut v = n;
    if v == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while v > 0 && dlen < 20 {
            digits[dlen] = b'0' + (v % 10) as u8;
            v /= 10;
            dlen += 1;
        }
    }
    // Reverse into the buffer.
    let mut i = 0;
    while i < dlen {
        buf[pos + i] = digits[dlen - 1 - i];
        i += 1;
    }
    pos += dlen;
    buf[pos] = b'\n';
    pos += 1;
    // SAFETY: write(2) on fd 1 (dup2'd stdout) with a fixed-size
    // stack buffer. Short writes dropped: the probe reports the LAST
    // completed value, not every value.
    unsafe {
        libc::write(1, buf.as_ptr() as *const _, pos);
    }
}

// FreeBSD payload SDK (target/include/unistd.h, Checked 2026-11-22
// via libc 0.2.191 inspection: `sbrk` is declared on Linux/Apple/Haiku
// but not in the BSD common block). Explicit extern keeps the probe
// local to `forkd-test` and the forkd.rs module.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
extern "C" {
    fn sbrk(increment: libc::intptr_t) -> *mut libc::c_void;
}

/// `probe_brk` (ITEM-065 row 65.15): walk the heap break up by 64 KiB
/// and touch one byte per 4 KiB page, reporting pages written as
/// fixed-size records on stdout. The LAST `pages=N` record the parent
/// receives is the count before any fault; a successful run writes 16
/// records (64 KiB / 4 KiB).
///
/// Decision table (ITEM-065 `## 65.14 root-cause analysis`): a run 2
/// child that faults after a small number of pages (parent sees
/// `pages=3` then crash + a new coredump) confirms rank 1 (per-child
/// kernel memory accounting the fork child inherits and
/// `budget_set(0)` does not reset); a graceful `sbrk == -1` ENOMEM
/// (no coredump; `brk=sbrk(0)` records the inherited break, then no
/// pages written) refutes the commit-at-fault reading; all 16 pages
/// written and no fault refutes rank 1.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_brk() -> i32 {
    // sbrk(0): record the inherited break the fork child starts at.
    // A u64 cast is fine: an address never exceeds u64::MAX.
    let base = unsafe { sbrk(0) };
    if base.is_null() || (base as isize) == -1 {
        // -1 from sbrk means the heap is unavailable; still print the
        // record so the parent sees we reached this point.
        write_u64_record("brk", 0);
        return 1;
    }
    write_u64_record("brk", base as usize as u64);

    // sbrk(64 KiB): grow the heap by 16 pages. The pre-fault break is
    // what the child owns; the write loop below then commits each page.
    let delta: libc::intptr_t = 64 * 1024;
    let start = unsafe { sbrk(delta) };
    if start.is_null() || (start as isize) == -1 {
        // Graceful ENOMEM at sbrk() -- not a fault. The parent sees
        // the brk record but no pages record (so no faulted-mid-write
        // reading) and a clean nonzero status byte.
        write_u64_record("pages", 0);
        return 1;
    }

    // One byte per 4 KiB page. The write of each page's byte commits
    // the page in the kernel's VM layer -- that is the operation
    // rank 1 predicts fails on a residue-laden boot.
    let page: usize = 4096;
    let npages: u64 = (delta as usize / page) as u64;
    let mut p = start as *mut u8;
    let mut i: u64 = 0;
    while i < npages {
        // SAFETY: p points inside the freshly-sbrk'd range; one byte
        // write. A fault here crashes the child mid-record, and the
        // parent sees the last `pages=N` record from the prior
        // iteration -- the signal.
        unsafe {
            core::ptr::write_volatile(p, 0x5a);
            p = p.add(page);
        }
        i += 1;
        write_u64_record("pages", i);
    }
    0
}

/// `probe_small_alloc` (ITEM-065 row 65.15): ~10,000 iterations of
/// `malloc(64)` + write one byte, reporting the completed count every
/// 256 steps (and one final record on success). A fault leaves the
/// LAST `steps=N` record on the pipe.
///
/// Decision table: a run 2 child that faults after a small count
/// (parent sees `steps=256` then crash) confirms rank 1 narrowed to
/// the Rust/C malloc arena's commit-at-fault behaviour; a run that
/// completes 10,000 steps clean refutes small-alloc as the mechanism.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_small_alloc() -> i32 {
    // ~10,000 x (malloc(64) + write one byte). Mid-run reporting
    // every 256 steps and once at end. The probe body uses the C
    // malloc deliberately (that is the allocator rank 1 predicts
    // fails at commit time); the reporting mechanism stays
    // async-signal-safe (fixed stack buffer, `write(2)` only).
    const TOTAL: u64 = 10_000;
    const REPORT_EVERY: u64 = 256;
    let mut i: u64 = 0;
    while i < TOTAL {
        // SAFETY: a plain malloc of a small block.
        let p = unsafe { libc::malloc(64) } as *mut u8;
        if p.is_null() {
            // Graceful ENOMEM at malloc(). Write the final count
            // (one short of the rank-1 shape, but distinct from a
            // mid-record crash because the status byte will be
            // written cleanly below).
            write_u64_record("steps", i);
            write_u64_record("malloc-null", i);
            return 1;
        }
        // SAFETY: freshly-malloc'd 64-byte block; one byte write.
        // A fault here crashes the child before the next record.
        unsafe { core::ptr::write_volatile(p, 0x5a) };
        // Deliberately never free: the residue hypothesis is about
        // the kernel VM layer's growth path, not the heap arena's
        // free list; keeping every allocation live makes the probe
        // monotonic in committed pages. The child `_exit`s below,
        // which releases the whole arena at once.
        i += 1;
        if i.is_multiple_of(REPORT_EVERY) {
            write_u64_record("steps", i);
        }
    }
    write_u64_record("steps", TOTAL);
    0
}

// -------------------------------------------------------------------
// Forkspawn self-test (ITEM-065 #65.8 / D8, forkd-test builds only)
// -------------------------------------------------------------------

/// Probe self-test for the #64.13 externals defect, repeated N=10 on a
/// clean baseline (65.8 / D8): can a fork() child of THIS loader-spawned
/// `sh` process itself start an external through the loader? Each
/// iteration forks a child from the loader-spawned `sh`; the child calls
/// `process::spawn("/data/psshd/bin/ls", ["ls", "/data/psshd"])` itself
/// (the #64.13 shape, minus brush). The child's exit code encodes:
///   0 = Exited(0) from `ls`
///   1 = `process::spawn` returned an error naming `DynlibResolveFailed`
///   2 = `process::spawn` returned any other error
///   3 = spawn succeeded but `wait()` returned a non-zero / non-exit
///        status or errored
///   no status byte = the child itself crashed (coredump-and-reap).
///
/// Triggered by the sentinel file `/data/psshd/forkd-forkspawn-selftest`
/// (same mechanism as the applet probe: reactor sends payloads with no
/// argv, so a file is the reliable trigger). Writes the counts to
/// `/data/psshd/forkd-forkspawn-result.txt` and returns true (the caller
/// then exits without serving). 65.10 reads those counts to decide
/// whether 64.15's per-child external channel was necessary.
pub fn run_forkspawn_selftest_if_requested() -> bool {
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    {
        if std::path::Path::new("/data/psshd/forkd-forkspawn-selftest").exists() {
            run_forkspawn_selftest();
            return true;
        }
    }
    false
}

/// The self-test body (PS5, forkd-test builds only). N=10 fork children
/// of this loader-spawned `sh`, each calling `process::spawn` on the
/// installed `/data/psshd/bin/ls`. Writes one iteration line and a
/// summary to `/data/psshd/forkd-forkspawn-result.txt`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_forkspawn_selftest() {
    use std::io::Write as _;

    const OUT: &str = "/data/psshd/forkd-forkspawn-result.txt";
    let mut log = match std::fs::File::create(OUT) {
        Ok(f) => f,
        Err(e) => {
            klog(&format!("forkd-forkspawn-selftest: cannot create {OUT}: {e}"));
            std::process::exit(2);
        }
    };
    let _ = writeln!(
        log,
        "forkd-forkspawn-selftest: start pid={}",
        unsafe { libc::getpid() }
    );

    const N: usize = 10;
    let mut exited_ok = 0usize;
    let mut dynlib = 0usize;
    let mut other_spawn = 0usize;
    let mut other_wait = 0usize;
    let mut crashed = 0usize;

    for i in 0..N {
        let (raw, byte, stdout, stderr) = fork_probe(probe_forkspawn_ls, b"");
        match byte {
            Some(0) => exited_ok += 1,
            Some(1) => dynlib += 1,
            Some(2) => other_spawn += 1,
            Some(3) => other_wait += 1,
            _ => crashed += 1,
        }
        let byte_s = byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string());
        let _ = writeln!(
            log,
            "iter {i}: raw=0x{raw:x} byte={byte_s} status={:?}",
            proto::decode_status(raw, byte)
        );
        let _ = writeln!(log, "  stdout={stdout:?}");
        let _ = writeln!(log, "  stderr={stderr:?}");
        let _ = log.flush();
    }

    let _ = writeln!(
        log,
        "forkd-forkspawn-selftest: exited_ok={exited_ok}/{N} dynlib={dynlib} other_spawn={other_spawn} other_wait={other_wait} crashed={crashed}"
    );
    let _ = writeln!(log, "forkd-forkspawn-selftest: end");
    let _ = log.flush();
}

/// The forked child's body for the forkspawn probe: call
/// `process::spawn` on `/data/psshd/bin/ls` and wait for it. Encodes the
/// outcome into the exit code (see `run_forkspawn_selftest_if_requested`
/// doc-comment for the table). Runs inside `fork_probe`'s standard
/// budget-reset + fd-sweep + stdio dup2 child context.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn probe_forkspawn_ls() -> i32 {
    use std::ffi::CString;

    use psshd::platform::process::{self, Command, ExitStatus, Stdio, StdioFd};

    let mut cmd = Command::new(std::path::PathBuf::from("/data/psshd/bin/ls"));
    cmd.argv = vec![
        CString::new("ls").unwrap(),
        CString::new("/data/psshd").unwrap(),
    ];
    cmd.env = vec![CString::new("PATH=/data/psshd/bin").unwrap()];
    cmd.cwd = Some(std::path::PathBuf::from("/data/psshd"));

    let mut child = match process::spawn(
        &cmd,
        Stdio {
            stdin: StdioFd::Null,
            stdout: StdioFd::Null,
            stderr: StdioFd::Null,
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            // The loader_spawn error path wraps SpawnError variants as
            // `Other` with `format!("procspawn::spawn failed: {:?}", e)`,
            // so a Debug-string match keeps the categorization stable
            // without depending on SpawnError's textual Display.
            let msg = format!("{e:?}");
            eprintln!("forkspawn: spawn error: {msg}");
            if msg.contains("DynlibResolveFailed") {
                return 1;
            }
            return 2;
        }
    };

    match child.wait() {
        Ok(ExitStatus::Exited(0)) => 0,
        Ok(s) => {
            eprintln!("forkspawn: wait status {s:?}");
            3
        }
        Err(e) => {
            eprintln!("forkspawn: wait error: {e}");
            3
        }
    }
}

// -------------------------------------------------------------------
// Init-shape self-test (ITEM-066 #66.11, forkd-test builds only)
// -------------------------------------------------------------------
//
// Row 66.11 open question: Wall-1 hits a LATER loader-started payload
// (65.15 Run 2, 66.5/66.10 Run 2). Does it also hit a later FORKED
// successor -- what a Unix init supervisor would do when it respawns a
// crashed service? This probe answers it.
//
// Shape: this `sh.elf` process stands in for init (the ONLY loader-
// spawned payload; the server is never started). For 10 generations:
//   - init forks child A via `fork_command_inner` (SAME primitive as the
//     production `ForkSh` route -- forest-check amendment C), with a
//     fork-server body (`init_shape_a_server`) in place of brush.
//   - A forks the 11 fork-set applets (`plan::FORK_SAFE_APPLETS_WIDE`)
//     round-robin for 50 iterations per generation via `fork_applet`
//     (SAME in-process primitive production uses; amendment C again).
//   - A writes its per-applet results to
//     `/data/psshd/forkd-init-shape.gen-N.out`, then `_exit(0)`.
//   - init reaps A, classifies A's death (amendment D):
//       applet-crash -- A exited 0 but recorded at least one crashed
//                       applet in the per-gen file,
//       SIGSEGV      -- A died with wait=0x8b00 (66.10's "peer closed
//                       mid-frame" shape -- recorded as a specific
//                       variant of "signalled"),
//       clean-kill   -- init had to SIGKILL A (timeout; A never
//                       finished; "clean kill by init").
//   - Next generation.
//
// Boot-class control (amendment B): BEFORE generation 0, init runs one
// `fork_applet` with `ls` -- the same shape the production startup
// self-check uses (`src/platform/forkd/self_check.rs:5,165-168`). If it
// crashes, this boot is classed "Wall 1 at first fork": the generation
// loop still runs and its results are recorded as evidence, but the
// top-level verdict is withheld (the orchestrator takes one more clean
// boot, max 2).
//
// Triggered by the sentinel file `/data/psshd/forkd-init-shape` (same
// mechanism as the applet-selftest). The lifecycle is `main.rs` ->
// `run_init_shape_selftest_if_requested()`, which returns `true` after
// writing results so the caller `exit`s without serving.

/// Trigger: present the sentinel to run the init-shape probe and exit.
pub fn run_init_shape_selftest_if_requested() -> bool {
    #[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
    {
        if std::path::Path::new("/data/psshd/forkd-init-shape").exists() {
            run_init_shape_selftest();
            return true;
        }
    }
    false
}

/// How many generations of A to run. Row 66.11 names 10.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const INIT_SHAPE_GENERATIONS: usize = 10;

/// How many applet forks per generation. Row 66.11 names 50.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const INIT_SHAPE_APPLETS_PER_GEN: usize = 50;

/// Soft cap on how long init waits for A to finish writing a
/// generation's per-gen `.out` file before SIGKILLing. 50 applet forks
/// take ~10 s in the applet-selftest (`timing forked ls: ~30 ms` fresh,
/// ~190 ms when the applet is Crashed under Syscore reap in 66.5 Phase B);
/// 60 s covers every observed shape with head room.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
const INIT_SHAPE_A_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Row 66.11 probe body. Writes one-line records to
/// `/data/psshd/forkd-init-shape.txt`; A writes per-generation detail
/// to `/data/psshd/forkd-init-shape.gen-N.out`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn run_init_shape_selftest() {
    use std::io::Write as _;

    const OUT: &str = "/data/psshd/forkd-init-shape.txt";
    let mut log = match std::fs::File::create(OUT) {
        Ok(f) => f,
        Err(e) => {
            klog(&format!("forkd-init-shape: cannot create {OUT}: {e}"));
            // SAFETY: raw _exit, no std cleanup; the probe owns no
            // critical state at this point.
            unsafe { libc::_exit(2) };
        }
    };
    let _ = writeln!(
        log,
        "forkd-init-shape: start pid={}",
        unsafe { libc::getpid() },
    );

    // Parent state up front (same reference points the applet-selftest
    // uses) so A's per-gen data has a baseline.
    log_parent_state(&mut log);

    // Boot-class control (amendment B). One `fork_applet` with `ls`,
    // directly, same shape as the production self-check. The outcome
    // is logged regardless; a Crash triggers the "evidence-only" banner
    // but does not abort the loop (the orchestrator decides what to do
    // with the data).
    let boot_class = init_shape_score_boot_class(&mut log);
    let _ = writeln!(log, "boot-class: {boot_class:?}");
    let _ = log.flush();
    match boot_class {
        InitShapeBootClass::Crashed => {
            let _ = writeln!(
                log,
                "boot-class=crashed: Wall-1 at first fork; generation data below is EVIDENCE ONLY and MUST NOT score the init verdict (amendment B)",
            );
        }
        InitShapeBootClass::Clean => {
            let _ = writeln!(log, "boot-class=clean: generation data below scores the init verdict");
        }
        InitShapeBootClass::Error(ref label) => {
            let _ = writeln!(
                log,
                "boot-class=error({label}): the probe could not score this boot; generation data is evidence only",
            );
        }
    }
    let _ = log.flush();

    // 10 generations of A.
    for gen in 0..INIT_SHAPE_GENERATIONS {
        let res = init_shape_run_one_generation(gen, &mut log);
        let _ = writeln!(
            log,
            "gen {gen}: a_pid={} a_death={:?} applets_pass={} applets_crash={} applets_setup_err={}",
            res.a_pid,
            res.a_death,
            res.applets_pass,
            res.applets_crash,
            res.applets_setup_err,
        );
        let _ = log.flush();
    }

    let _ = writeln!(log, "forkd-init-shape: done pid={}", unsafe { libc::getpid() });
    let _ = log.flush();
}

/// Boot-class control outcome (amendment B). Deliberately not reusing
/// `self_check::SelfCheckOutcome` directly -- that type is in a crate
/// this file cannot depend on without a cycle.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
#[derive(Debug)]
enum InitShapeBootClass {
    Clean,
    Crashed,
    Error(String),
}

/// Drive ONE applet (`ls <bin_dir>`) via the production ForkApplet
/// primitive (`fork_applet`, called in-process), reap it, and classify.
/// Same shape as `self_check::probe` but adapted to run directly inside
/// this probe process rather than through the lifecycle's spawn-library
/// client.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn init_shape_score_boot_class(log: &mut std::fs::File) -> InitShapeBootClass {
    use std::io::Write as _;

    // Build a ValidatedRequest shaped like a production applet request.
    // `fork_applet` dup2s stdio[0..3] onto 0/1/2, so these pipe ends
    // must exist. The applet writes to its stdout pipe; this parent
    // drains it so the child never blocks.
    let bin_dir = std::path::Path::new("/data/psshd/bin");
    let ls_path = bin_dir.join("ls");
    let req = plan::ValidatedRequest {
        path: ls_path.clone(),
        argv: vec![
            std::ffi::CString::new("ls").unwrap(),
            std::ffi::CString::new("/data/psshd").unwrap(),
        ],
        env: vec![std::ffi::CString::new("PATH=/data/psshd/bin").unwrap()],
        cwd: None,
        extra_child_fds: Vec::new(),
    };

    // Make the four fds fork_applet expects: stdin r, stdout w, stderr w,
    // and a per-command socket. The socket is meaningless here (init
    // has no fork server); a `/dev/null`-style placeholder keeps the
    // close sweep happy. We use a socketpair's one end and drop the
    // other.
    let mut stdin_p = [-1i32; 2];
    if unsafe { libc::pipe(stdin_p.as_mut_ptr()) } != 0 {
        return InitShapeBootClass::Error(format!("stdin pipe: {}", errno_now()));
    }
    let mut stdout_p = [-1i32; 2];
    if unsafe { libc::pipe(stdout_p.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(stdin_p[0]);
            libc::close(stdin_p[1]);
        }
        return InitShapeBootClass::Error(format!("stdout pipe: {e}"));
    }
    let (sock_a, sock_b) = match proto::socketpair_stream() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(stdin_p[0]);
                libc::close(stdin_p[1]);
                libc::close(stdout_p[0]);
                libc::close(stdout_p[1]);
            }
            return InitShapeBootClass::Error(format!("socketpair: {e}"));
        }
    };

    // Child sees stdin EOF immediately: close our write end before
    // fork_applet consumes stdin_p[0].
    unsafe { libc::close(stdin_p[1]) };

    let fds = [stdin_p[0], stdout_p[1], stdout_p[1], sock_a];

    // Fork.
    let cmd = match fork_applet(&req, &fds) {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(stdin_p[0]);
                libc::close(stdout_p[0]);
                libc::close(stdout_p[1]);
                libc::close(sock_a);
                libc::close(sock_b);
            }
            return InitShapeBootClass::Error(format!("fork_applet: {e}"));
        }
    };
    // fork_applet already closed stdio[0..3] in the parent (see
    // `libc::close(stdio[0..3])` in `fork_applet`). stdout_p[1] is
    // among those; close only the one fd fork_applet does not touch.
    unsafe { libc::close(sock_b) };

    // Drain stdout to EOF. Non-blocking would be cleaner, but the child
    // output is small (a few hundred bytes); a blocking drain-until-
    // EOF is safe once waitpid has reaped.
    let mut status: libc::c_int = 0;
    // SAFETY: blocking waitpid on our forked child.
    let w = unsafe { libc::waitpid(cmd.pid, &mut status, 0) };
    // Drain the stdout pipe.
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(stdout_p[0], buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
    }
    unsafe { libc::close(stdout_p[0]) };

    if w != cmd.pid {
        let _ = writeln!(log, "boot-class: waitpid failed: {}", errno_now());
    }

    // Read the status byte (if any) and klog the rlim/fmem snapshots
    // for the record, same as `reap_and_report` does in production.
    if cmd.rlim_r >= 0 {
        klog_rlimits_from(cmd.rlim_r, cmd.pid);
    }
    if cmd.fmem_r >= 0 {
        klog_fmem_from(cmd.fmem_r, cmd.pid);
    }
    let byte = read_status_byte(cmd.status_r);
    unsafe {
        libc::close(cmd.sock);
        libc::close(cmd.status_r);
        if cmd.rlim_r >= 0 {
            libc::close(cmd.rlim_r);
        }
        if cmd.fmem_r >= 0 {
            libc::close(cmd.fmem_r);
        }
    }
    let b_str = match byte {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    klog(&format!(
        "forkd-init-shape: boot-class pid={} wait=0x{status:x} byte={b_str}",
        cmd.pid,
    ));

    // Decode: production applet crashes come back as (raw=0, byte=none).
    let exit = proto::decode_status(status, byte);
    match exit {
        process::ExitStatus::Exited(0) => InitShapeBootClass::Clean,
        process::ExitStatus::Crashed => InitShapeBootClass::Crashed,
        other => InitShapeBootClass::Error(format!("probe exit={other:?}")),
    }
}

/// How A finished. Amendment D's three categories plus the obligatory
/// "setup failed" (a `fork_command_inner` error before A ever ran).
///
/// `#[allow(dead_code)]` is on the payload of `SigOther` and `SetupError`:
/// the fields are read through `Debug` into the result log (`a_death=
/// {:?}`), but rustc's dead-code lint doesn't count a `Debug` read.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
#[derive(Debug)]
#[allow(dead_code)]
enum InitShapeADeath {
    /// A exited 0 after writing its per-gen file, and the file records
    /// at least one applet whose exit-byte was absent (applet crashed
    /// in A's reap). Amendment D category "applet crash".
    AppletCrash,
    /// A exited 0 with no crashed applets recorded. The clean path.
    CleanExit,
    /// A was reaped signalled with the 66.10 SIGSEGV shape
    /// (wait=0x8b00, 128+SIGSEGV). Amendment D category "A SIGSEGV".
    SigSegv,
    /// A was reaped signalled with a signal other than SIGSEGV. Recorded
    /// as a distinct category so we don't collapse unexpected shapes.
    SigOther(libc::c_int),
    /// A never finished within `INIT_SHAPE_A_TIMEOUT`; init sent SIGKILL
    /// and reaped. Amendment D category "clean kill by init".
    KillByInit,
    /// `fork_command_inner` returned an error; A was never forked.
    SetupError(String),
}

/// Per-generation summary.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
struct InitShapeGenResult {
    a_pid: libc::pid_t,
    a_death: InitShapeADeath,
    applets_pass: u32,
    applets_crash: u32,
    applets_setup_err: u32,
}

/// Fork A for this generation, wait for it, then read its per-gen
/// result file and classify A's death.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn init_shape_run_one_generation(
    gen: usize,
    log: &mut std::fs::File,
) -> InitShapeGenResult {
    use std::io::Write as _;

    // Build fds for `fork_command_inner`: stdin/stdout/stderr pipes we
    // immediately close on the parent side (A does not read stdin or
    // write stdout; it drives itself via the per-gen output file and
    // klog), plus a per-command socketpair kept open for the same
    // "close sweep is happy" reason as the boot-class path.
    let mut stdin_p = [-1i32; 2];
    if unsafe { libc::pipe(stdin_p.as_mut_ptr()) } != 0 {
        return InitShapeGenResult {
            a_pid: -1,
            a_death: InitShapeADeath::SetupError(format!("stdin pipe: {}", errno_now())),
            applets_pass: 0,
            applets_crash: 0,
            applets_setup_err: 0,
        };
    }
    let mut stdout_p = [-1i32; 2];
    if unsafe { libc::pipe(stdout_p.as_mut_ptr()) } != 0 {
        let e = errno_now();
        unsafe {
            libc::close(stdin_p[0]);
            libc::close(stdin_p[1]);
        }
        return InitShapeGenResult {
            a_pid: -1,
            a_death: InitShapeADeath::SetupError(format!("stdout pipe: {e}")),
            applets_pass: 0,
            applets_crash: 0,
            applets_setup_err: 0,
        };
    }
    let (sock_a, sock_b) = match proto::socketpair_stream() {
        Ok(p) => p,
        Err(e) => {
            unsafe {
                libc::close(stdin_p[0]);
                libc::close(stdin_p[1]);
                libc::close(stdout_p[0]);
                libc::close(stdout_p[1]);
            }
            return InitShapeGenResult {
                a_pid: -1,
                a_death: InitShapeADeath::SetupError(format!("socketpair: {e}")),
                applets_pass: 0,
                applets_crash: 0,
                applets_setup_err: 0,
            };
        }
    };

    // Close parent copies of child-side fds before fork_command_inner
    // sends them: child dup2s stdin from stdin_p[0] and stdout/stderr
    // from stdout_p[1]. Our writes/reads on these parent copies would
    // stall A, so we close ours after the fork.
    unsafe { libc::close(stdin_p[1]) };

    // Request: A ignores argv except for argv[1] (the generation
    // number, used to name its per-gen output file).
    let req = plan::ValidatedRequest {
        path: std::path::PathBuf::from("/data/psshd/bin/sh"),
        argv: vec![
            std::ffi::CString::new("init-shape-a").unwrap(),
            std::ffi::CString::new(gen.to_string()).unwrap(),
        ],
        env: vec![std::ffi::CString::new("PATH=/data/psshd/bin").unwrap()],
        cwd: None,
        extra_child_fds: Vec::new(),
    };

    let fds = [stdin_p[0], stdout_p[1], stdout_p[1], sock_a];
    let cmd = match fork_command_inner(&req, &fds, init_shape_a_server) {
        Ok(c) => c,
        Err(e) => {
            unsafe {
                libc::close(stdin_p[0]);
                libc::close(stdout_p[0]);
                libc::close(stdout_p[1]);
                libc::close(sock_a);
                libc::close(sock_b);
            }
            return InitShapeGenResult {
                a_pid: -1,
                a_death: InitShapeADeath::SetupError(format!("fork_command_inner: {e}")),
                applets_pass: 0,
                applets_crash: 0,
                applets_setup_err: 0,
            };
        }
    };
    // fork_command_inner already closed stdio[0..3] in the parent. Our
    // sock_b end of the socketpair is the only fd left for us to drop.
    // Also close stdout_p[0]: A writes nothing to stdout (its output is
    // the per-gen `.out` file + klog), so there is nothing to drain. A
    // detached drain thread here would turn init into a multi-threaded
    // parent before gen+1's `fork_command_inner` fork site, which the
    // function's SAFETY comment forbids (single-threaded fork only;
    // ITEM-065 D7 rayon bite). Pi review, this row.
    unsafe {
        libc::close(sock_b);
        libc::close(stdout_p[0]);
    }
    klog(&format!("forkd-init-shape: gen={gen} a_start pid={}", cmd.pid));
    let _ = writeln!(log, "gen {gen}: a_start pid={}", cmd.pid);
    let _ = log.flush();

    // Wait for A, with a timeout. `waitpid(WNOHANG)` in a loop with a
    // small sleep stays single-threaded-friendly.
    let a_pid = cmd.pid;
    let deadline = std::time::Instant::now() + INIT_SHAPE_A_TIMEOUT;
    let mut status: libc::c_int = 0;
    let (reaped, killed_on_timeout) = loop {
        let w = unsafe { libc::waitpid(a_pid, &mut status, libc::WNOHANG) };
        if w == a_pid {
            break (true, false);
        }
        if w < 0 {
            // ECHILD or another error. Report and stop.
            let _ = writeln!(log, "gen {gen}: waitpid error: {}", errno_now());
            break (false, false);
        }
        if std::time::Instant::now() >= deadline {
            klog(&format!(
                "forkd-init-shape: gen={gen} A timed out at {}s; sending SIGKILL",
                INIT_SHAPE_A_TIMEOUT.as_secs(),
            ));
            unsafe { libc::kill(a_pid, libc::SIGKILL) };
            // One more blocking waitpid to collect the kill.
            // SAFETY: plain syscall with a live out-param.
            let _ = unsafe { libc::waitpid(a_pid, &mut status, 0) };
            break (true, true);
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };

    // Read A's status byte BEFORE closing the pipe. A writes exactly one
    // byte (0 for clean _exit(0)) just before _exit; a Syscore reap of A
    // leaves the pipe empty and gives us `byte=None` + `status=0`, which
    // matches 66.10's applet crash shape propagated up one level (parent
    // observes exit 0 with no status byte). The byte is the ONLY way to
    // separate clean _exit(0) from Syscore reap: both show
    // `WIFEXITED(status) && WEXITSTATUS(status) == 0`.
    let byte = read_status_byte(cmd.status_r);

    // Close the per-cmd fds now that A is reaped and the byte is read.
    unsafe {
        libc::close(cmd.sock);
        libc::close(cmd.status_r);
        if cmd.ext_fd >= 0 {
            libc::close(cmd.ext_fd);
        }
        if cmd.rlim_r >= 0 {
            libc::close(cmd.rlim_r);
        }
        if cmd.fmem_r >= 0 {
            libc::close(cmd.fmem_r);
        }
    }

    let byte_str = match byte {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    klog(&format!(
        "forkd-init-shape: gen={gen} a_exit pid={a_pid} wait=0x{status:x} byte={byte_str} reaped={reaped} killed_on_timeout={killed_on_timeout}",
    ));

    // Read A's per-gen output file and tally.
    let gen_path = format!("/data/psshd/forkd-init-shape.gen-{gen}.out");
    let (pass, crash, setup_err, had_crash_line) = init_shape_tally_a_output(&gen_path);

    // Classify A's death per amendment D.
    //
    // FreeBSD wait-status decoding: `WIFEXITED(status) = (status & 0x7f)
    // == 0`, `WIFSIGNALED(status) = ((signed char)((status & 0x7f) + 1)
    // >> 1) > 0`, `WEXITSTATUS = (status >> 8) & 0xff`, `WTERMSIG =
    // status & 0x7f`. A Syscore-reaped child shows `status == 0`, which
    // is `WIFEXITED == true && WEXITSTATUS == 0` -- identical at the
    // wait level to `_exit(0)`. The status byte written by A before
    // `_exit(0)` is what splits them (Some(0) = clean, None = Syscore).
    //
    // The row prompt names "A SIGSEGV after peer closed mid-frame" with
    // `wait=0x8b00` (66.10 shape). That value is NOT WIFSIGNALED: it is
    // `WIFEXITED && WEXITSTATUS == 139`, because brush's launcher maps
    // `ExitStatus::Crashed` to `128 + SIGSEGV` and sh calls
    // `std::process::exit(code)` with that mapping. A does NOT run
    // brush, so A's own SIGSEGV would reach us either as the
    // Syscore-reap shape (status=0, byte=None) or as a conventional
    // WIFSIGNALED with WTERMSIG=SIGSEGV; the `0x8b00` shape is only
    // what sh's brush emits. Classify it explicitly as SigSegv so the
    // row's own named value matches a category.
    let a_death = if !reaped {
        InitShapeADeath::SetupError("waitpid did not reap A".to_string())
    } else if killed_on_timeout {
        InitShapeADeath::KillByInit
    } else if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        if code == 0 {
            match byte {
                Some(0) => {
                    if had_crash_line {
                        InitShapeADeath::AppletCrash
                    } else {
                        InitShapeADeath::CleanExit
                    }
                }
                _ => {
                    // raw=0, byte absent (or non-zero): Syscore reap of A
                    // itself -- A faulted before writing the status byte.
                    // Same shape as 66.10's applet crash, one level up.
                    InitShapeADeath::SigSegv
                }
            }
        } else if code == 128 + libc::SIGSEGV as libc::c_int {
            // The 66.10 brush-wrapped SIGSEGV code path. A does not run
            // brush but we keep the mapping for completeness.
            InitShapeADeath::SigSegv
        } else {
            InitShapeADeath::SetupError(format!("A exited {code}"))
        }
    } else if libc::WIFSIGNALED(status) {
        let sig = libc::WTERMSIG(status);
        if sig == libc::SIGSEGV {
            InitShapeADeath::SigSegv
        } else {
            InitShapeADeath::SigOther(sig)
        }
    } else {
        InitShapeADeath::SetupError(format!("A wait=0x{status:x}"))
    };

    InitShapeGenResult {
        a_pid,
        a_death,
        applets_pass: pass,
        applets_crash: crash,
        applets_setup_err: setup_err,
    }
}

/// Parse A's per-generation output file.
///
/// File format (one line per applet, written by `init_shape_a_server`):
/// ```
/// applet=<name> i=<idx> rc=<code> byte=<N|none> wait=0x<hex>
/// ```
/// Returns `(pass, crash, setup_err, had_any_crash)`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn init_shape_tally_a_output(path: &str) -> (u32, u32, u32, bool) {
    let content = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(_) => return (0, 0, 0, false),
    };
    let mut pass = 0u32;
    let mut crash = 0u32;
    let mut setup_err = 0u32;
    for line in content.lines() {
        // Each line starts with `applet=` or `setup-err=`.
        if line.starts_with("setup-err=") {
            setup_err += 1;
            continue;
        }
        if !line.starts_with("applet=") {
            continue;
        }
        // A crash is `byte=none wait=0x0` (Syscore reap of the applet).
        // Anything else (including `rc=0`) is a pass.
        if line.contains("byte=none") && line.contains("wait=0x0") {
            crash += 1;
        } else {
            pass += 1;
        }
    }
    (pass, crash, setup_err, crash > 0)
}

/// A's body. Runs as a `fork_command_inner` child, so it has the same
/// primitive setup brush would have in production. A does NOT build
/// brush: it stays single-threaded and runs a tight fork-applet loop.
///
/// Signature matches `ChildBody`.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn init_shape_a_server(
    req: &plan::ValidatedRequest,
    stdio: [c_int; 3],
    sw: c_int,
    ext_fd: c_int,
    dup2_steps: [(c_int, c_int); plan::MAX_DUP2_STEPS],
    dup2_len: usize,
) -> ! {
    use std::io::Write as _;

    // Same async-signal-safe preamble `child_main` has.
    if let Err(e) = budget::budget_set(0) {
        let byte = [e as u8];
        // SAFETY: one status byte to the still-open write end.
        unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
        // SAFETY: raw _exit, no atexit handlers, no std cleanup.
        unsafe { libc::_exit(STATUS_BUDGET_FAILED as c_int) };
    }

    // SAFETY: dup2 to fixed descriptors 0/1/2.
    unsafe {
        libc::dup2(stdio[0], 0);
        libc::dup2(stdio[1], 1);
        libc::dup2(stdio[2], 2);
    }

    // ITEM-105 #105.5: A's own `req.extra_child_fds` is always empty
    // (`init_shape_gen`'s request literal above), so this is a no-op in
    // practice -- kept for real for every `ChildBody` so this probe
    // cannot silently drift from `child_main`/`applet_child_main`'s
    // shape if a later row ever gives it extras.
    run_extra_dup2_plan(dup2_steps, dup2_len, sw);

    // Close everything 3.. except the status pipe and the extras just
    // placed. A does not use the external channel (it is not a brush
    // process serving spawn requests): close it explicitly so the fd
    // is gone before the sweep too.
    unsafe { libc::close(ext_fd) };
    for fd in 3..MAX_FD {
        if plan::child_should_close(fd, sw, &req.extra_child_fds) {
            // SAFETY: close() on a closed fd returns EBADF harmlessly.
            unsafe { libc::close(fd) };
        }
    }

    // Parse the generation number from argv[1]. On a parse failure
    // write a byte and _exit non-zero -- init sees the bad shape and
    // records it.
    let gen: usize = match req.argv.get(1).and_then(|c| c.to_str().ok()).and_then(|s| s.parse().ok()) {
        Some(g) => g,
        None => {
            let byte = [1u8];
            // SAFETY: one status byte.
            unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
            unsafe { libc::_exit(2) };
        }
    };

    // Per-gen output file.
    let out_path = format!("/data/psshd/forkd-init-shape.gen-{gen}.out");
    let mut out = match std::fs::File::create(&out_path) {
        Ok(f) => f,
        Err(_) => {
            let byte = [2u8];
            unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
            unsafe { libc::_exit(3) };
        }
    };
    let _ = writeln!(
        out,
        "a: start gen={gen} pid={}",
        unsafe { libc::getpid() },
    );
    let _ = out.flush();

    // Round-robin over the 11 fork-set applets.
    let bin_dir = std::path::Path::new("/data/psshd/bin");
    let applets = plan::FORK_SAFE_APPLETS_WIDE;
    for i in 0..INIT_SHAPE_APPLETS_PER_GEN {
        let applet = applets[i % applets.len()];
        let argv_for = init_shape_argv_for(applet);
        let path = bin_dir.join(applet);

        let a_req = plan::ValidatedRequest {
            path: path.clone(),
            argv: argv_for.iter().map(|s| std::ffi::CString::new(*s).unwrap()).collect(),
            env: vec![std::ffi::CString::new("PATH=/data/psshd/bin").unwrap()],
            cwd: None,
            extra_child_fds: Vec::new(),
        };

        // Make four fds for `fork_applet`: stdin r, stdout w, stderr w,
        // and a per-command socket (dummied as in the boot-class path).
        let mut sin = [-1i32; 2];
        if unsafe { libc::pipe(sin.as_mut_ptr()) } != 0 {
            let _ = writeln!(out, "setup-err=pipe applet={applet} i={i} errno={}", errno_now());
            let _ = out.flush();
            continue;
        }
        let mut sout = [-1i32; 2];
        if unsafe { libc::pipe(sout.as_mut_ptr()) } != 0 {
            let e = errno_now();
            unsafe {
                libc::close(sin[0]);
                libc::close(sin[1]);
            }
            let _ = writeln!(out, "setup-err=pipe applet={applet} i={i} errno={e}");
            let _ = out.flush();
            continue;
        }
        let (sa, sb) = match proto::socketpair_stream() {
            Ok(p) => p,
            Err(_) => {
                let e = errno_now();
                unsafe {
                    libc::close(sin[0]);
                    libc::close(sin[1]);
                    libc::close(sout[0]);
                    libc::close(sout[1]);
                }
                let _ = writeln!(out, "setup-err=socketpair applet={applet} i={i} errno={e}");
                let _ = out.flush();
                continue;
            }
        };
        unsafe { libc::close(sin[1]) };
        let fds = [sin[0], sout[1], sout[1], sa];
        let cmd = match fork_applet(&a_req, &fds) {
            Ok(c) => c,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                unsafe {
                    libc::close(sin[0]);
                    libc::close(sout[0]);
                    libc::close(sout[1]);
                    libc::close(sa);
                    libc::close(sb);
                }
                let _ = writeln!(out, "setup-err=fork_applet applet={applet} i={i} errno={errno}");
                let _ = out.flush();
                continue;
            }
        };
        // fork_applet already closed stdio[0..3] (sin[0], sout[1], sout[1])
        // in the parent; sb is our socketpair end to drop.
        unsafe { libc::close(sb) };

        // Blocking wait. Drain stdout after reap.
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid on our forked applet.
        let _ = unsafe { libc::waitpid(cmd.pid, &mut status, 0) };
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { libc::read(sout[0], buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 {
                break;
            }
        }
        unsafe { libc::close(sout[0]) };
        if cmd.rlim_r >= 0 {
            klog_rlimits_from(cmd.rlim_r, cmd.pid);
        }
        if cmd.fmem_r >= 0 {
            klog_fmem_from(cmd.fmem_r, cmd.pid);
        }
        let byte = read_status_byte(cmd.status_r);
        unsafe {
            libc::close(cmd.sock);
            libc::close(cmd.status_r);
            if cmd.rlim_r >= 0 {
                libc::close(cmd.rlim_r);
            }
            if cmd.fmem_r >= 0 {
                libc::close(cmd.fmem_r);
            }
        }
        let b_str = match byte {
            Some(v) => v.to_string(),
            None => "none".to_string(),
        };
        let rc = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status).to_string()
        } else {
            "signalled".to_string()
        };
        let _ = writeln!(
            out,
            "applet={applet} i={i} pid={} rc={rc} byte={b_str} wait=0x{status:x}",
            cmd.pid,
        );
        let _ = out.flush();
    }

    let _ = writeln!(out, "a: done gen={gen} pid={}", unsafe { libc::getpid() });
    let _ = out.flush();
    drop(out);

    // Write a status byte and _exit(0).
    let byte = [0u8];
    // SAFETY: one status byte to the still-open write end.
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    // SAFETY: raw _exit, no std cleanup.
    unsafe { libc::_exit(0) };
}

/// The argv each applet gets. Kept short and side-effect-free so A's
/// per-generation run leaves no filesystem residue. Pass arguments the
/// applet accepts without touching anything that matters.
///
/// The returned argv0 is always the applet's canonical name so the
/// `plan::external_route_with_fallback` routing stays identical to what
/// production sees (`argv0 basename == applet name`). An unknown applet
/// (never happens for `FORK_SAFE_APPLETS_WIDE` as of this writing, but
/// guards against later additions) falls back to a bare `<applet>` with
/// no args.
#[cfg(all(feature = "forkd-test", target_vendor = "sie"))]
fn init_shape_argv_for(applet: &'static str) -> Vec<&'static str> {
    match applet {
        "ls" => vec!["ls", "/data/psshd"],
        "wc" => vec!["wc", "-c", "/data/psshd/password"],
        "cat" => vec!["cat", "/dev/null"],
        "pwd" => vec!["pwd"],
        "head" => vec!["head", "-c", "0", "/data/psshd/password"],
        "uniq" => vec!["uniq", "/dev/null"],
        "mkdir" => vec!["mkdir", "-p", "/data/psshd/forkd-init-shape.scratch"],
        "rmdir" => vec!["rmdir", "/data/psshd/forkd-init-shape.scratch"],
        "rm" => vec!["rm", "-f", "/data/psshd/forkd-init-shape.nx"],
        "cp" => vec!["cp", "/data/psshd/password", "/data/psshd/forkd-init-shape.cp"],
        "mv" => vec!["mv", "/data/psshd/forkd-init-shape.cp", "/data/psshd/forkd-init-shape.mv"],
        _ => vec![applet],
    }
}
