// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! forkd-probe -- ITEM-064 probe 1 server (64.2): a single-threaded
//! AF_UNIX fork server that runs an applet per request in a forked
//! child. This is the go/no-go evidence for the fork-server design:
//! whether AF_UNIX on `/data` plus SCM_RIGHTS work, and whether brush
//! `sh -c` runs in a forked child on a current-thread runtime.
//!
//! The server process is deliberately single-threaded: no tokio, no
//! `std::thread`. It binds `SOCK_PATH`, then loops: accept one client,
//! recv one request (argv + three fds), log its own thread count, fork;
//! the child resets its budget, `dup2`s the three fds onto 0/1/2, closes
//! every other fd (listener, client, status-pipe read end included),
//! runs the applet in-process, writes its exit code as the status byte to
//! the status pipe, and `_exit`s. The parent sends `STARTED <pid>`, reaps
//! with `waitpid(WNOHANG)`, reads the status byte, and sends
//! `DONE ...`. One klog line per fork/exit/crash; results are read back
//! over zsshd (klog on 3232 is down, #62).

// Link the std runtime glue on the PS5 target (see Cargo.toml).
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

mod applets;
#[cfg(target_vendor = "sie")]
mod stubs;

use fork_probe::proto;
use std::ffi::c_int;
use std::io::Write as _;

/// Sony syscall number for `budget_set` (matches psshd's
/// `src/platform/budget.rs`; CLAUDE.md "Child-process scheme").
#[cfg(target_vendor = "sie")]
const SYS_BUDGET_SET: c_int = 0x23b;

/// Bounded reap: how long the parent waits for one child before it
/// declares a stall and SIGKILLs it.
const REAP_TIMEOUT_MS: u64 = 8000;
const REAP_POLL_MS: u64 = 10;

/// The highest fd the child closes in its "close everything except the
/// status pipe" sweep. The server holds only a handful (listener, client,
/// status pipe), so this is generous.
const MAX_FD: c_int = 1024;

#[cfg(target_vendor = "sie")]
fn klog(line: &str) {
    ps5::klog::log(line);
}

#[cfg(not(target_vendor = "sie"))]
fn klog(line: &str) {
    eprintln!("{line}");
}

/// Log to klog AND append to the server log file under /data/psshd (klog
/// on 3232 streams 0 bytes, #62 -- the file is the reliable channel).
#[cfg(target_vendor = "sie")]
fn server_log(line: &str) {
    klog(line);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(proto::SERVER_LOG)
    {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(not(target_vendor = "sie"))]
fn server_log(line: &str) {
    eprintln!("{line}");
}

#[cfg(target_vendor = "sie")]
fn main() {
    run();
}

#[cfg(not(target_vendor = "sie"))]
fn main() {
    eprintln!("forkd-probe: host build; no console available, exiting 0");
}

/// The number of pipes this payload can create-and-write-one-byte before
/// ENOMEM (docs/pipe-space.md section 6, the orphan ratchet). Each pipe
/// is charged its 16 KiB at `pipe()`, not on write, so the one-byte write
/// only proves the pipe is real. The read end of each is kept open (to
/// hold the charge) and everything is released before returning, so two
/// calls measure available space before/after a run.
#[cfg(target_vendor = "sie")]
fn count_pipes() -> i32 {
    // Raise the fd limit first (the count can exceed the default).
    let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
        rl.rlim_cur = rl.rlim_max;
        unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    }
    let mut n = 0i32;
    let mut keep: Vec<c_int> = Vec::new();
    loop {
        let mut p = [0i32; 2];
        if unsafe { libc::pipe(p.as_mut_ptr()) } != 0 {
            break;
        }
        let byte = [0x78u8; 1];
        // SAFETY: byte is live for the call.
        let w = unsafe { libc::write(p[1], byte.as_ptr() as *const _, 1) };
        if w != 1 {
            // A bufferless/dead pipe (prediction 1): stop here.
            unsafe {
                libc::close(p[0]);
                libc::close(p[1]);
            }
            break;
        }
        unsafe { libc::close(p[1]) };
        keep.push(p[0]);
        n += 1;
    }
    for r in &keep {
        unsafe { libc::close(*r) };
    }
    n
}

/// Run one forked applet and return (raw wait, status byte). Reuses the
/// child body the socket server uses.
#[cfg(target_vendor = "sie")]
fn run_one_fork(argv: &[String]) -> (c_int, Option<u8>) {
    let mut outp = [0i32; 2];
    let mut statp = [0i32; 2];
    if unsafe { libc::pipe(outp.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(statp.as_mut_ptr()) } != 0
    {
        return (0, None);
    }
    let (or_, ow) = (outp[0], outp[1]);
    let (sr, sw) = (statp[0], statp[1]);
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        child_main(argv, [0, ow, ow], sw);
    }
    if pid < 0 {
        unsafe {
            libc::close(or_);
            libc::close(ow);
            libc::close(sr);
            libc::close(sw);
        }
        return (0, None);
    }
    unsafe {
        libc::close(ow);
        libc::close(sw);
    }
    let (raw, _reaped) = wait_child_bounded(pid, REAP_TIMEOUT_MS);
    let byte = read_status_byte(sr);
    let _ = proto::read_all(or_);
    unsafe {
        libc::close(sr);
        libc::close(or_);
    }
    (raw, byte)
}

/// 64.4 (socketless): does a forked command leak pipe space? One payload
/// counts available pipes (N0), forks N `true` children, counts again
/// (N1), and writes the result. A fork inherits the initialized runtime
/// (no fresh crt `kernel_copyout` pipe), so N1 should equal N0 -- the
/// #41 leak is per loader-spawn, not per fork.
#[cfg(target_vendor = "sie")]
fn run_ratchet_selftest() -> i32 {
    const RATCHET_RESULT: &str = "/data/psshd/forkd-ratchet-result.txt";
    const N: usize = 200;
    let mut result = match std::fs::File::create(RATCHET_RESULT) {
        Ok(f) => f,
        Err(e) => {
            server_log(&format!("forkd-ratchet: cannot create {RATCHET_RESULT}: {e}"));
            return 1;
        }
    };
    let _ = writeln!(result, "forkd-ratchet: start pid={}", unsafe { libc::getpid() });
    let threads = self_thread_count();
    let _ = writeln!(result, "forkd-ratchet: server threads={threads}");

    let n0 = count_pipes();
    let _ = writeln!(result, "forkd-ratchet: N0={n0}");
    server_log(&format!("forkd-ratchet: N0={n0} threads={threads}"));

    let true_argv = vec!["true".to_string()];
    for i in 0..N {
        let (raw, byte) = run_one_fork(&true_argv);
        if i < 3 || i % 50 == 0 {
            let _ = writeln!(
                result,
                "forkd-ratchet: fork {i} wait=0x{raw:x} byte={}",
                byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
            );
        }
    }
    let _ = writeln!(result, "forkd-ratchet: forked {N} true commands");

    let n1 = count_pipes();
    let _ = writeln!(result, "forkd-ratchet: N1={n1} delta={}", n0 - n1);
    server_log(&format!("forkd-ratchet: N1={n1} delta={}", n0 - n1));
    let _ = result.flush();
    0
}

/// 64.5 (socketless): crash vs exit 0 under fork, and kill. Forks four
/// children in one payload: `true` (Exited(0), byte 0), `sh -c 'exit 7'`
/// (Exited(7), byte 7), `crash` (no byte, raw 0 -> Crashed), and `spin`
/// killed by SIGKILL from the parent (as psshd's client would).
#[cfg(target_vendor = "sie")]
fn run_crash_selftest() -> i32 {
    const CRASH_RESULT: &str = "/data/psshd/forkd-crash-result.txt";
    let mut result = match std::fs::File::create(CRASH_RESULT) {
        Ok(f) => f,
        Err(e) => {
            server_log(&format!("forkd-crash: cannot create {CRASH_RESULT}: {e}"));
            return 1;
        }
    };
    let _ = writeln!(result, "forkd-crash: start pid={}", unsafe { libc::getpid() });
    let threads = self_thread_count();
    let _ = writeln!(result, "forkd-crash: server threads={threads}");

    for argv in [
        vec!["true".to_string()],
        vec!["sh".to_string(), "-c".to_string(), "exit 7".to_string()],
    ] {
        let (raw, byte) = run_one_fork(&argv);
        let status = proto::decode_status(raw, byte);
        let _ = writeln!(
            result,
            "forkd-crash: {:?} wait=0x{raw:x} byte={} status={status}",
            argv,
            byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
        );
    }

    // crash: null write, no status byte, raw 0.
    let (raw, byte) = run_one_fork(&["crash".to_string()]);
    let status = proto::decode_status(raw, byte);
    let _ = writeln!(
        result,
        "forkd-crash: crash wait=0x{raw:x} byte={} status={status}",
        byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
    );

    // spin: busy loop, killed by SIGKILL from the parent (not the child's
    // parent waitpid -- the parent here, as psshd's client would kill it).
    let mut outp = [0i32; 2];
    let mut statp = [0i32; 2];
    unsafe {
        libc::pipe(outp.as_mut_ptr());
        libc::pipe(statp.as_mut_ptr());
    }
    let (or_, ow) = (outp[0], outp[1]);
    let (sr, sw) = (statp[0], statp[1]);
    let spin_pid = unsafe { libc::fork() };
    if spin_pid == 0 {
        child_main(&["spin".to_string()], [0, ow, ow], sw);
    }
    if spin_pid > 0 {
        unsafe {
            libc::close(ow);
            libc::close(sw);
        }
        // Give the child a beat, then SIGKILL it.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let k = unsafe { libc::kill(spin_pid, libc::SIGKILL) };
        let (raw, _reaped) = wait_child_bounded(spin_pid, REAP_TIMEOUT_MS);
        let byte = read_status_byte(sr);
        let _ = proto::read_all(or_);
        let status = proto::decode_status(raw, byte);
        let _ = writeln!(
            result,
            "forkd-crash: spin kill_rc={k} wait=0x{raw:x} byte={} status={status}",
            byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
        );
        unsafe {
            libc::close(sr);
            libc::close(or_);
        }
    }

    // The server still serves the next command after a crash and a kill.
    let (raw, byte) = run_one_fork(&["true".to_string()]);
    let status = proto::decode_status(raw, byte);
    let _ = writeln!(
        result,
        "forkd-crash: after true wait=0x{raw:x} byte={} status={status}",
        byte.map(|b| b.to_string()).unwrap_or_else(|| "none".to_string())
    );
    let _ = result.flush();
    0
}

/// The core go/no-go proof (orchestrator, 15:55 PST): one payload that is
/// both server and client, with no unix socket. It makes a pipe itself,
/// forks, the child dup2s the write end onto 1/2 and runs brush
/// `sh -c "echo hi"` on a current-thread runtime, the parent reads the
/// output and the status byte, and everything lands in a result file.
#[cfg(target_vendor = "sie")]
fn run_core_selftest() -> i32 {
    const CORE_RESULT: &str = "/data/psshd/forkd-core-result.txt";
    let mut result = match std::fs::File::create(CORE_RESULT) {
        Ok(f) => f,
        Err(e) => {
            server_log(&format!("forkd-core: cannot create {CORE_RESULT}: {e}"));
            return 1;
        }
    };
    let _ = writeln!(
        result,
        "forkd-core: start (server+client in one payload, pid {})",
        unsafe { libc::getpid() }
    );

    // stdout pipe (parent reads) + status pipe (child writes its exit code).
    let mut outp = [0i32; 2];
    let mut statp = [0i32; 2];
    if unsafe { libc::pipe(outp.as_mut_ptr()) } != 0
        || unsafe { libc::pipe(statp.as_mut_ptr()) } != 0
    {
        let _ = writeln!(
            result,
            "forkd-core: pipe failed: {}",
            std::io::Error::last_os_error()
        );
        return 1;
    }
    let (or_, ow) = (outp[0], outp[1]);
    let (sr, sw) = (statp[0], statp[1]);

    let argv = vec!["sh".to_string(), "-c".to_string(), "echo hi".to_string()];
    let threads = self_thread_count();
    let _ = writeln!(result, "forkd-core: fork for {argv:?} threads={threads}");
    server_log(&format!("forkd-core: fork for {argv:?} threads={threads}"));

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        let _ = writeln!(
            result,
            "forkd-core: fork failed: {}",
            std::io::Error::last_os_error()
        );
        return 1;
    }
    if pid == 0 {
        // CHILD: the same body the socket server uses, with the pipe
        // write end as stdout/stderr and fd 0 left as inherited.
        child_main(&argv, [0, ow, ow], sw);
    }

    // PARENT.
    unsafe {
        libc::close(ow);
        libc::close(sw);
    }
    let (raw, reaped) = wait_child_bounded(pid, REAP_TIMEOUT_MS);
    let byte = read_status_byte(sr);
    unsafe { libc::close(sr) };
    let out = proto::read_all(or_);
    unsafe { libc::close(or_) };
    let status = proto::decode_status(raw, byte);
    let b = match byte {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    let _ = writeln!(result, "forkd-core: reaped={reaped} wait=0x{raw:x} byte={b} status={status}");
    let _ = writeln!(result, "forkd-core: stdout={:?}", String::from_utf8_lossy(&out));

    // AF_UNIX support probe (D1): does the domain work at all (socketpair),
    // does socket() work, and does path bind work? Each is one syscall, so
    // it costs nothing and tells which fallback channel is viable.
    let mut sp = [0i32; 2];
    let spr = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sp.as_mut_ptr()) };
    let _ = writeln!(
        result,
        "forkd-core: socketpair(AF_UNIX,SOCK_STREAM) rc={spr} errno={:?}",
        (spr == 0).then_some(()).map(|_| None).unwrap_or_else(|| std::io::Error::last_os_error().raw_os_error())
    );
    if spr == 0 {
        unsafe {
            libc::close(sp[0]);
            libc::close(sp[1]);
        }
    }
    let sfd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    let _ = writeln!(
        result,
        "forkd-core: socket(AF_UNIX,SOCK_STREAM) rc={sfd} errno={:?}",
        (sfd >= 0).then_some(()).map(|_| None).unwrap_or_else(|| std::io::Error::last_os_error().raw_os_error())
    );
    if sfd >= 0 {
        let (addr, alen) = match proto::sockaddr_un(proto::SOCK_PATH) {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(result, "forkd-core: sockaddr_un failed: {e}");
                unsafe { libc::close(sfd) };
                let _ = result.flush();
                return 0;
            }
        };
        let b = unsafe { libc::bind(sfd, &addr as *const libc::sockaddr_un as *const libc::sockaddr, alen) };
        let _ = writeln!(
            result,
            "forkd-core: bind({}) rc={b} errno={:?}",
            proto::SOCK_PATH,
            (b == 0).then_some(()).map(|_| None).unwrap_or_else(|| std::io::Error::last_os_error().raw_os_error())
        );
        unsafe { libc::close(sfd) };
    }

    // SCM_RIGHTS-over-socketpair probe (D1 fd passing): does SCM_RIGHTS
    // deliver fds between two processes on the console? socketpair works
    // (above); this tests the fd-passing mechanism itself, which is the
    // crux of 64.3's handoff.
    probe_scm_rights(&mut result);

    let _ = result.flush();
    server_log(&format!("forkd-core: done status={status} out={:?}", String::from_utf8_lossy(&out)));
    0
}

#[cfg(target_vendor = "sie")]
fn run() {
    // Socketless self-test modes (no client, no socket): each forks its
    // own children and writes a result file. The `core` proof answered
    // the go/no-go (16:00); `ratchet` (64.4) and `crash` (64.5) follow.
    let mode = std::fs::read_to_string(proto::MODE_PATH).unwrap_or_default();
    let mode = mode.split_whitespace().next().unwrap_or("");
    match mode {
        "core" => std::process::exit(run_core_selftest()),
        "ratchet" => std::process::exit(run_ratchet_selftest()),
        "crash" => std::process::exit(run_crash_selftest()),
        _ => {}
    }

    server_log(&format!("forkd-probe: start (single-threaded server, sock {})", proto::SOCK_PATH));
    let listener = match proto::bind_listen(proto::SOCK_PATH) {
        Ok(fd) => fd,
        Err(e) => {
            server_log(&format!("forkd-probe: cannot bind {}: {e}", proto::SOCK_PATH));
            server_log(&format!(
                "forkd-probe: bind debug errno={:?}",
                std::io::Error::last_os_error().raw_os_error()
            ));
            std::process::exit(1);
        }
    };
    server_log(&format!("forkd-probe: listening on {} (fd {})", proto::SOCK_PATH, listener));

    // Write our pid so the live runner can kill us at cleanup (we loop
    // forever).
    if let Ok(mut f) = std::fs::File::create(proto::PID_PATH) {
        let _ = writeln!(f, "{}", unsafe { libc::getpid() });
    }

    loop {
        // SAFETY: null addr/len accept an unnamed peer.
        let client = unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
        if client < 0 {
            let e = std::io::Error::last_os_error();
            klog(&format!("forkd-probe: accept failed: {e}"));
            continue;
        }
        serve_client(client);
    }
}

#[cfg(target_vendor = "sie")]
fn serve_client(client: c_int) {
    let (argv, fds) = match proto::recv_request(client) {
        Ok(x) => x,
        Err(e) => {
            klog(&format!("forkd-probe: recv failed: {e}"));
            unsafe { libc::close(client) };
            return;
        }
    };

    let threads = self_thread_count();
    server_log(&format!(
        "forkd-probe: fork for {:?} threads={}",
        argv, threads
    ));

    // Status pipe: the child writes one byte (its exit code) immediately
    // before _exit; the parent reads it after the reap. A crash/kill
    // leaves it unwritten, so the read is EOF (0 bytes).
    let mut sp = [0i32; 2];
    if unsafe { libc::pipe(sp.as_mut_ptr()) } != 0 {
        klog(&format!("forkd-probe: pipe failed: {}", std::io::Error::last_os_error()));
        for f in fds {
            unsafe { libc::close(f) };
        }
        unsafe { libc::close(client) };
        return;
    }
    let (sr, sw) = (sp[0], sp[1]);

    // SAFETY: fork() in a single-threaded process (the whole point of this
    // probe); the child returns 0, the parent the child's pid.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        klog(&format!("forkd-probe: fork failed: {}", std::io::Error::last_os_error()));
        unsafe {
            libc::close(sr);
            libc::close(sw);
        }
        for f in fds {
            unsafe { libc::close(f) };
        }
        unsafe { libc::close(client) };
        return;
    }

    if pid == 0 {
        // CHILD: never returns.
        child_main(&argv, fds, sw);
    }

    // PARENT.
    unsafe { libc::close(sw) }; // the parent never writes the status pipe
    for f in fds {
        unsafe { libc::close(f) }; // the child dup2'd them; parent drops them
    }
    proto::write_line(client, &format!("STARTED {pid}"));

    let (raw, reaped) = wait_child_bounded(pid, REAP_TIMEOUT_MS);
    let byte = read_status_byte(sr);
    unsafe { libc::close(sr) };

    let status = proto::decode_status(raw, byte);
    let b = match byte {
        Some(v) => v.to_string(),
        None => "none".to_string(),
    };
    let line = format!("DONE pid={pid} wait=0x{raw:x} byte={b} status={status}");
    server_log(&format!(
        "forkd-probe: reaped pid={pid} reaped={reaped} wait=0x{raw:x} byte={b} status={status}"
    ));
    proto::write_line(client, &line);
    unsafe { libc::close(client) };
}

/// The forked child: budget reset, dup2 the three fds onto 0/1/2, close
/// every other fd, run the applet, write the status byte, `_exit`.
#[cfg(target_vendor = "sie")]
fn child_main(argv: &[String], fds: [c_int; 3], sw: c_int) -> ! {
    // SAFETY: raw syscall with one integer argument; async-signal-safe.
    unsafe { libc::syscall(SYS_BUDGET_SET, 0i64) };

    // SAFETY: dup2 to fixed descriptors 0/1/2.
    unsafe {
        libc::dup2(fds[0], 0);
        libc::dup2(fds[1], 1);
        libc::dup2(fds[2], 2);
    }

    // Close everything from 3 up except the status-pipe write end. This
    // drops the listener, the client connection, the status-pipe read end
    // and the original (pre-dup2) copies of the three fds.
    for fd in 3..MAX_FD {
        if fd != sw {
            // SAFETY: close() on a closed fd returns EBADF harmlessly.
            unsafe { libc::close(fd) };
        }
    }

    let code = applets::dispatch(argv);

    // Flush std before the status byte, so buffered output reaches the
    // pipe before the child exits.
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    // SAFETY: the status byte is one byte; async-signal-safe.
    let byte = [code as u8];
    unsafe { libc::write(sw, byte.as_ptr() as *const _, 1) };
    // SAFETY: raw _exit, no atexit handlers, no std cleanup in the child.
    unsafe { libc::_exit(code) };
}

/// Bounded reap: poll `waitpid(WNOHANG)` until the child is reaped or the
/// timeout expires. Returns (raw_status, reaped_bool).
#[cfg(target_vendor = "sie")]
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
        std::thread::sleep(std::time::Duration::from_millis(REAP_POLL_MS));
    }
}

/// Read the status byte from the status-pipe read end after the child is
/// reaped: one byte if the child wrote it, EOF (None) if it crashed or
/// was killed first.
#[cfg(target_vendor = "sie")]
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

/// Does SCM_RIGHTS deliver an fd from one process to another over a
/// socketpair on the console? The parent makes a socketpair + a pipe,
/// forks; the parent sends the pipe write end to the child by SCM_RIGHTS
/// over one socketpair end, the child receives it, dup2s it onto fd 1,
/// and writes a marker the parent reads from the pipe read end.
#[cfg(target_vendor = "sie")]
fn probe_scm_rights(result: &mut std::fs::File) {
    let mut ab = [0i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, ab.as_mut_ptr()) } != 0 {
        let _ = writeln!(
            result,
            "forkd-core: scm socketpair failed: {}",
            std::io::Error::last_os_error()
        );
        return;
    }
    let (a, b) = (ab[0], ab[1]);
    let mut prw = [0i32; 2];
    if unsafe { libc::pipe(prw.as_mut_ptr()) } != 0 {
        let _ = writeln!(
            result,
            "forkd-core: scm pipe failed: {}",
            std::io::Error::last_os_error()
        );
        unsafe {
            libc::close(a);
            libc::close(b);
        }
        return;
    }
    let (pr, pw) = (prw[0], prw[1]);

    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // CHILD: drop the parent's ends, receive the fds, dup2 fds[0]
        // onto 1, write a marker, _exit.
        unsafe {
            libc::close(a);
            libc::close(pr);
            libc::close(pw); // the inherited write end; the received fd replaces it
        }
        match proto::recv_request(b) {
            Ok((_, fds)) => {
                unsafe {
                    libc::dup2(fds[0], 1);
                    libc::close(fds[1]);
                    libc::close(fds[2]);
                }
                let m = b"SCM-RIGHTS-OK\n";
                unsafe { libc::write(1, m.as_ptr() as *const _, m.len()) };
                unsafe { libc::_exit(0) };
            }
            Err(e) => {
                let m = format!("SCM-RIGHTS-FAIL {e}\n");
                unsafe { libc::write(2, m.as_ptr() as *const _, m.len()) };
                unsafe { libc::_exit(1) };
            }
        }
    } else if pid > 0 {
        // PARENT: close the child's socketpair end, send the pipe write
        // end by SCM_RIGHTS, close our write end, read the marker back.
        unsafe { libc::close(b) };
        let sent = proto::send_request(a, &["x".to_string()], [pw, pw, pw]);
        let _ = writeln!(result, "forkd-core: scm send={}", sent.is_ok());
        unsafe { libc::close(pw) };
        let out = proto::read_all(pr);
        let _ = writeln!(result, "forkd-core: scm out={:?}", String::from_utf8_lossy(&out));
        let mut status: c_int = 0;
        let _ = unsafe { libc::waitpid(pid, &mut status, 0) };
        let _ = writeln!(result, "forkd-core: scm child wait=0x{status:x}");
        unsafe {
            libc::close(a);
            libc::close(pr);
        }
    }
}

/// The server's own thread count, read from the FreeBSD 11 `kinfo_proc`
/// table via `__sysctl` (the same mechanism psshd's `ps` builtin uses,
/// live-tested): `ki_numthreads` at offset 596.
#[cfg(target_vendor = "sie")]
fn self_thread_count() -> i32 {
    /// SDK `sys/syscall.h` `SYS___sysctl`.
    const SYS___SYSCTL: c_int = 202;
    const CTL_KERN: c_int = 1;
    const KERN_PROC: c_int = 14;
    /// `KERN_PROC_PROC` (the psshd `ps` builtin path; `KERN_PROC_PID`
    /// returned an error live 2026-11-21, so use the all-processes table
    /// and scan for our pid).
    const KERN_PROC_PROC: c_int = 8;
    /// `offsetof(struct kinfo_proc, ki_structsize)`.
    const OFF_STRUCTSIZE: usize = 0;
    /// `offsetof(struct kinfo_proc, ki_pid)`, FreeBSD 11 amd64.
    const OFF_PID: usize = 72;
    /// `offsetof(struct kinfo_proc, ki_numthreads)`, FreeBSD 11 amd64
    /// (computed 2026-11-21 with `clang -target x86_64-pc-freebsd11`).
    const OFF_NUMTHREADS: usize = 596;
    const KINFO_PROC_SIZE: usize = 1088;
    const MAX_PROCS: usize = 256;

    let pid = unsafe { libc::getpid() };
    let mib = [CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0];

    // First call: how many bytes the whole table is.
    let mut need = 0usize;
    // SAFETY: mib is live for 4 ints; old is null; len is a live usize.
    let r0 = unsafe {
        libc::syscall(
            SYS___SYSCTL,
            mib.as_ptr(),
            4u32,
            std::ptr::null_mut::<u8>(),
            &mut need as *mut usize,
            std::ptr::null::<u8>(),
            0usize,
        )
    };
    if r0 != 0 {
        return -1;
    }
    let cap = need.clamp(KINFO_PROC_SIZE, MAX_PROCS * KINFO_PROC_SIZE);
    let mut buf = vec![0u8; cap];
    let mut got = buf.len();
    // SAFETY: buf is writable for `got` bytes; got is a live usize.
    let r = unsafe {
        libc::syscall(
            SYS___SYSCTL,
            mib.as_ptr(),
            4u32,
            buf.as_mut_ptr(),
            &mut got as *mut usize,
            std::ptr::null::<u8>(),
            0usize,
        )
    };
    if r != 0 {
        return -1;
    }
    let data = &buf[..got.min(buf.len())];
    let mut off = 0usize;
    while off + KINFO_PROC_SIZE <= data.len() {
        let rec_size = read_i32(data, off + OFF_STRUCTSIZE) as usize;
        let step = if rec_size >= KINFO_PROC_SIZE { rec_size } else { KINFO_PROC_SIZE };
        if off + step > data.len() {
            break;
        }
        if read_i32(data, off + OFF_PID) == pid {
            return read_i32(data, off + OFF_NUMTHREADS);
        }
        off += step;
    }
    -1
}

fn read_i32(b: &[u8], off: usize) -> i32 {
    let s = match b.get(off..off + 4) {
        Some(s) => s,
        None => return 0,
    };
    i32::from_ne_bytes([s[0], s[1], s[2], s[3]])
}
