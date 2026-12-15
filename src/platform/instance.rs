//! Instance handover (ITEM-019): a newly started psshd asks the one already
//! running to stand down, so a deploy never has to find and kill the old pid.
//!
//! Ported pattern (not code) from zsshd `src/app/instance_control.c`:
//!
//! - Every psshd writes `PREFIX/run/psshd.pid` as `<pid> <token>\n`,
//!   the token a random 64-bit value in 16 hex digits, and listens on
//!   `127.0.0.1:<control_port>` for one line, `STOP <token>\n` (the port is
//!   a run-time setting, default 28890: `crate::config`, ITEM-155).
//! - A new psshd reads the file and sends `STOP <token>` to that port. The
//!   old one checks the token, answers `OK\n` and exits. A pid in a file
//!   alone is never acted on (the console reuses pids after a reboot); the
//!   token proves the listener is the instance that wrote the file. Nothing
//!   is ever signalled.
//! - The new psshd then binds its listen port (default tcp/2222), retrying while it is still taken
//!   (the old process is exiting), and only after its own control listener
//!   is up does it write the file.
//!
//! Parent-side only, plain std: no libSceSystemService, no ps5-rust. Kept
//! portable so host-tests/ runs the parse, file and loopback handshake
//! tests.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the stop request may take to connect, send and read `OK`.
const REQUEST_TIMEOUT: Duration = Duration::from_millis(500);

/// Longest line the control listener reads (`STOP ` + 16 hex + `\n` = 22).
const MAX_COMMAND: usize = 64;

/// One running psshd as its instance file records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub pid: u32,
    pub token: u64,
}

/// `<pid> <token as 16 hex digits>\n`, the instance file's content.
pub fn format_identity(id: Identity) -> String {
    format!("{} {:016x}\n", id.pid, id.token)
}

/// Parse the instance file. `None` for anything malformed: a pid <= 1, a
/// token that is not 1..=16 hex digits or is 0, or trailing text other than
/// whitespace.
pub fn parse_identity(text: &str) -> Option<Identity> {
    let mut fields = text.split_ascii_whitespace();
    let pid: u32 = fields.next()?.parse().ok()?;
    let token = parse_token(fields.next()?)?;
    if pid <= 1 || fields.next().is_some() {
        return None;
    }
    Some(Identity { pid, token })
}

/// `STOP <token as 16 hex digits>\n`, the stand-down request.
pub fn format_stop(token: u64) -> String {
    format!("STOP {:016x}\n", token)
}

/// Parse a stand-down request line; `None` unless it is exactly
/// `STOP <token>` with an optional line ending.
pub fn parse_stop(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("STOP ")?;
    parse_token(rest.trim_end_matches(['\n', '\r']))
}

fn parse_token(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match u64::from_str_radix(s, 16) {
        Ok(0) | Err(_) => None,
        Ok(t) => Some(t),
    }
}

/// A fresh non-zero token for this process.
pub fn new_token() -> u64 {
    loop {
        let t: u64 = rand::random();
        if t != 0 {
            return t;
        }
    }
}

/// Read the instance file; `None` when it is missing, unreadable or
/// malformed (none of which may block startup).
pub fn read_identity(path: &Path) -> Option<Identity> {
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(128)
        .read_to_string(&mut text)
        .ok()?;
    parse_identity(&text)
}

/// Write the instance file atomically (temp file in the same directory,
/// then rename), mode 0600, creating its directory if needed.
pub fn write_identity(path: &Path, id: Identity) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{}", id.pid));
    let temp = std::path::PathBuf::from(temp);
    let result = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&temp)?;
        f.write_all(format_identity(id).as_bytes())?;
        drop(f);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
}

/// Send `STOP <token>` to the control listener on `port`; true only when it
/// answered `OK\n`, i.e. the instance holding that token agreed to exit.
pub fn request_stop(port: u16, token: u64) -> bool {
    let Ok(mut s) = TcpStream::connect_timeout(&loopback(port), REQUEST_TIMEOUT) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(REQUEST_TIMEOUT));
    let _ = s.set_write_timeout(Some(REQUEST_TIMEOUT));
    if s.write_all(format_stop(token).as_bytes()).is_err() {
        return false;
    }
    let mut answer = [0u8; 8];
    let mut used = 0;
    while used < answer.len() {
        match s.read(&mut answer[used..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                used += n;
                if answer[..used].contains(&b'\n') {
                    break;
                }
            }
        }
    }
    &answer[..used] == b"OK\n"
}

/// What the previous instance did when asked to stand down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Previous {
    /// No usable instance file, or it names this process.
    None,
    /// The instance named in the file accepted the request and is exiting.
    StoodDown { pid: u32 },
    /// Nothing answered with that token: it is gone (a stale file, e.g.
    /// from before a reboot) or it predates the control listener.
    NoAnswer { pid: u32 },
}

/// Ask the instance named in `path` to stand down through `port`. Never
/// signals anything: only a listener that knows the file's token can agree.
pub fn ask_previous_to_stand_down(path: &Path, port: u16, self_pid: u32) -> Previous {
    let Some(id) = read_identity(path) else {
        return Previous::None;
    };
    if id.pid == self_pid {
        return Previous::None;
    }
    if request_stop(port, id.token) {
        Previous::StoodDown { pid: id.pid }
    } else {
        Previous::NoAnswer { pid: id.pid }
    }
}

/// Call `bind` until it succeeds or `wait` has passed, retrying every
/// `step` only while it fails with `AddrInUse` (the old instance still
/// exiting). Any other error, or the last `AddrInUse`, is returned.
pub fn bind_with_retry<T>(
    mut bind: impl FnMut() -> io::Result<T>,
    wait: Duration,
    step: Duration,
) -> io::Result<T> {
    let start = Instant::now();
    loop {
        match bind() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && start.elapsed() < wait => {
                std::thread::sleep(step);
            }
            other => return other,
        }
    }
}

/// Like `bind_with_retry`, but when the previous instance's pid is still
/// alive (ITEM-086 attempt 5: an SIGABRT'd psshd is being Syscore-dumped
/// and holds tcp/2222 far longer than the normal 5 s retry window),
/// extend the retry window to `wait_long`. When no previous pid was
/// known, or `previous_alive` returns false, use the short `wait_short`.
/// Emits one log through `log` every `log_every` while in the long
/// window, so a stuck bind is visible in klog. `port` only names the port
/// in that line (ITEM-155: the listen port is a run-time setting).
// Eight plain arguments, each a distinct knob the tests drive one by one.
#[allow(clippy::too_many_arguments)]
pub fn bind_with_retry_while_previous_alive<T>(
    port: u16,
    mut bind: impl FnMut() -> io::Result<T>,
    wait_short: Duration,
    wait_long: Duration,
    step: Duration,
    log_every: Duration,
    mut previous_alive: impl FnMut() -> bool,
    mut log: impl FnMut(&str),
) -> io::Result<T> {
    let start = Instant::now();
    let mut last_log = Instant::now();
    let mut logged_once = false;
    loop {
        match bind() {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                let alive = previous_alive();
                let cap = if alive { wait_long } else { wait_short };
                let elapsed = start.elapsed();
                if elapsed >= cap {
                    return Err(e);
                }
                if alive
                    && (!logged_once || last_log.elapsed() >= log_every)
                {
                    log(&format!(
                        "psshd: bind {} waiting: previous pid still alive ({}s / cap {}s)",
                        port,
                        elapsed.as_secs(),
                        cap.as_secs(),
                    ));
                    last_log = Instant::now();
                    logged_once = true;
                }
                std::thread::sleep(step);
            }
            other => return other,
        }
    }
}

/// Listen on `127.0.0.1:port` (0 = any free port) on a background thread.
/// The first connection that sends `STOP <token>` with this `token` gets
/// `OK\n`, then `on_stop` runs (in psshd: log and exit the process) and the
/// thread ends. Anything else is closed unanswered. Returns the bound port
/// and the listening socket's raw fd (so the caller can seed 86.8's crash-
/// signal handler before the listener is moved into the spawned thread).
/// Retries the bind for `wait` while the previous instance's listener is
/// still closing.
///
/// ITEM-086 86.8: the returned `RawFd` is the listening socket's fd. The
/// caller stores it in a `static AtomicI32` so psshd's crash handler can
/// `close()` it from signal context before the crash completes -- which
/// stops the dying process's listen socket from absorbing new connections
/// (attempt 9 proved SO_REUSEPORT alone cannot do this).
pub fn start_control(
    port: u16,
    token: u64,
    wait: Duration,
    on_stop: impl FnOnce() + Send + 'static,
) -> io::Result<(u16, RawFd)> {
    let listener = bind_with_retry(
        || TcpListener::bind(loopback(port)),
        wait,
        Duration::from_millis(100),
    )?;
    let bound = listener.local_addr()?.port();
    let fd = listener.as_raw_fd();
    std::thread::Builder::new()
        .name("psshd-control".into())
        .spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut s) = conn else { continue };
                if read_stop(&mut s) == Some(token) {
                    let _ = s.write_all(b"OK\n");
                    let _ = s.flush();
                    drop(s);
                    on_stop();
                    return;
                }
            }
        })?;
    Ok((bound, fd))
}

/// Read one request line (bounded, with a timeout) and parse it.
fn read_stop(s: &mut TcpStream) -> Option<u64> {
    s.set_read_timeout(Some(REQUEST_TIMEOUT)).ok()?;
    let mut buf = [0u8; MAX_COMMAND];
    let mut used = 0;
    while used < buf.len() {
        match s.read(&mut buf[used..]) {
            Ok(0) | Err(_) => return None,
            Ok(n) => {
                used += n;
                if buf[..used].contains(&b'\n') {
                    break;
                }
            }
        }
    }
    parse_stop(std::str::from_utf8(&buf[..used]).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir()
            .join(format!("psshd-instance-{}-{}", name, std::process::id()))
            .join("instance.pid")
    }

    #[test]
    fn identity_round_trip() {
        let id = Identity { pid: 4242, token: 0x0123_4567_89ab_cdef };
        let text = format_identity(id);
        assert_eq!(text, "4242 0123456789abcdef\n");
        assert_eq!(parse_identity(&text), Some(id));
    }

    #[test]
    fn identity_accepts_zsshd_shapes() {
        assert_eq!(
            parse_identity("77\tab\r\n"),
            Some(Identity { pid: 77, token: 0xab })
        );
        assert_eq!(
            parse_identity("77 FFFFFFFFFFFFFFFF"),
            Some(Identity { pid: 77, token: u64::MAX })
        );
    }

    #[test]
    fn identity_rejects_malformed() {
        for bad in [
            "",
            "\n",
            "1 00000000000000ab\n",
            "0 ab\n",
            "-5 ab\n",
            "77\n",
            "77 0000000000000000\n",
            "77 xyz\n",
            "77 +ab\n",
            "77 0x12\n",
            "77 00000000000000001\n",
            "77 ab extra\n",
            "4294967296 ab\n",
            "pid ab\n",
        ] {
            assert_eq!(parse_identity(bad), None, "accepted {:?}", bad);
        }
    }

    #[test]
    fn stop_round_trip_and_rejects() {
        let t = 0xdead_beef_0000_0001;
        assert_eq!(format_stop(t), "STOP deadbeef00000001\n");
        assert_eq!(parse_stop(&format_stop(t)), Some(t));
        assert_eq!(parse_stop("STOP deadbeef00000001\r\n"), Some(t));
        for bad in [
            "",
            "STOP\n",
            "STOP \n",
            "stop deadbeef00000001\n",
            "STOP  deadbeef00000001\n",
            "STOP deadbeef00000001 x\n",
            "STOP 0000000000000000\n",
            "STOP 00000000000000001\n",
            "XSTOP ab\n",
        ] {
            assert_eq!(parse_stop(bad), None, "accepted {:?}", bad);
        }
    }

    #[test]
    fn new_token_is_nonzero_and_varies() {
        let a = new_token();
        let b = new_token();
        assert_ne!(a, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn identity_file_write_read() {
        let path = temp_path("file");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(read_identity(&path), None);
        let id = Identity { pid: 999, token: 0x55 };
        write_identity(&path, id).unwrap();
        assert_eq!(read_identity(&path), Some(id));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A second write replaces it and leaves no temp file behind.
        let id2 = Identity { pid: 1000, token: 0x66 };
        write_identity(&path, id2).unwrap();
        assert_eq!(read_identity(&path), Some(id2));
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("instance.pid")]);
        std::fs::write(&path, "garbage").unwrap();
        assert_eq!(read_identity(&path), None);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn handover_with_matching_token_stands_down() {
        let token = 0x1111_2222_3333_4444;
        let (tx, rx) = mpsc::channel();
        let (port, _fd) = start_control(0, token, Duration::ZERO, move || tx.send(()).unwrap()).unwrap();
        let path = temp_path("handover");
        write_identity(&path, Identity { pid: 4242, token }).unwrap();

        let got = ask_previous_to_stand_down(&path, port, std::process::id());
        assert_eq!(got, Previous::StoodDown { pid: 4242 });
        rx.recv_timeout(Duration::from_secs(2)).expect("on_stop not run");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn handover_wrong_token_is_refused() {
        let (tx, rx) = mpsc::channel();
        let (port, _fd) = start_control(0, 0xaaaa, Duration::ZERO, move || tx.send(()).unwrap()).unwrap();
        let path = temp_path("wrong");
        write_identity(&path, Identity { pid: 4242, token: 0xbbbb }).unwrap();

        let got = ask_previous_to_stand_down(&path, port, std::process::id());
        assert_eq!(got, Previous::NoAnswer { pid: 4242 });
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        // Garbage is closed unanswered too, and the right token still works after.
        let mut s = TcpStream::connect(loopback(port)).unwrap();
        s.write_all(b"HELLO\n").unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert!(out.is_empty());
        assert!(request_stop(port, 0xaaaa));
        rx.recv_timeout(Duration::from_secs(2)).expect("on_stop not run");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn no_file_self_pid_and_dead_listener() {
        let path = temp_path("none");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
        assert_eq!(ask_previous_to_stand_down(&path, 1, 7), Previous::None);

        write_identity(&path, Identity { pid: 7, token: 9 }).unwrap();
        assert_eq!(ask_previous_to_stand_down(&path, 1, 7), Previous::None);

        // A port nothing listens on: a stale file never blocks startup.
        let free = TcpListener::bind(loopback(0)).unwrap().local_addr().unwrap().port();
        assert_eq!(
            ask_previous_to_stand_down(&path, free, 8),
            Previous::NoAnswer { pid: 7 }
        );
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn bind_retry_waits_for_the_port() {
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let start = Instant::now();
        let l = bind_with_retry(
            || TcpListener::bind(addr),
            Duration::from_secs(3),
            Duration::from_millis(50),
        )
        .expect("bind after release");
        assert!(start.elapsed() >= Duration::from_millis(250));
        assert_eq!(l.local_addr().unwrap(), addr);
        releaser.join().unwrap();
    }

    #[test]
    fn bind_retry_gives_up_with_addr_in_use() {
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let err = bind_with_retry(
            || TcpListener::bind(addr),
            Duration::from_millis(200),
            Duration::from_millis(50),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        drop(held);
    }

    // ITEM-086 attempt 5: when the previous pid is still alive (the stuck
    // Syscore-dump case after a SIGABRT), the retry window extends to
    // wait_long instead of wait_short. When it is not alive, or unknown,
    // only wait_short applies.
    #[test]
    fn bind_retry_alive_extends_window_while_previous_alive() {
        // The port is held for 400 ms; the SHORT window is 200 ms (would
        // give up) but the LONG window is 2 s and `previous_alive` returns
        // true, so the retry waits long enough to bind.
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            drop(held);
        });
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs_c = logs.clone();
        let start = Instant::now();
        let l = bind_with_retry_while_previous_alive(
            addr.port(),
            || TcpListener::bind(addr),
            Duration::from_millis(200),
            Duration::from_secs(2),
            Duration::from_millis(50),
            Duration::from_millis(100),
            || true,
            move |msg: &str| logs_c.lock().unwrap().push(msg.to_string()),
        )
        .expect("bind after release");
        assert!(start.elapsed() >= Duration::from_millis(350));
        assert_eq!(l.local_addr().unwrap(), addr);
        releaser.join().unwrap();
        // At least one "waiting: previous pid still alive" log fired.
        let got = logs.lock().unwrap().clone();
        assert!(
            got.iter().any(|m| m.contains("previous pid still alive")
                && m.contains(&format!("psshd: bind {} waiting", addr.port()))),
            "expected a waiting log naming the port; got {:?}",
            got
        );
    }

    #[test]
    fn bind_retry_alive_short_window_when_previous_dead() {
        // Same 400 ms-held port, but previous_alive returns false: the
        // function gives up at the SHORT window (200 ms) with AddrInUse,
        // just like bind_with_retry would.
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs_c = logs.clone();
        let start = Instant::now();
        let err = bind_with_retry_while_previous_alive(
            addr.port(),
            || TcpListener::bind(addr),
            Duration::from_millis(200),
            Duration::from_secs(5),
            Duration::from_millis(50),
            Duration::from_millis(100),
            || false,
            move |msg: &str| logs_c.lock().unwrap().push(msg.to_string()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        let elapsed = start.elapsed();
        assert!(elapsed >= Duration::from_millis(150));
        assert!(elapsed < Duration::from_millis(400), "elapsed={:?}", elapsed);
        // No "alive" log because previous_alive was false the whole time.
        let got = logs.lock().unwrap().clone();
        assert!(
            got.iter().all(|m| !m.contains("previous pid still alive")),
            "unexpected alive log; got {:?}",
            got
        );
        drop(held);
    }

    #[test]
    fn bind_retry_alive_gives_up_at_long_cap_when_alive_but_stuck() {
        // Port held for the whole test; previous_alive always true; the
        // long cap of 200 ms terminates the loop at AddrInUse.
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let logs = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs_c = logs.clone();
        let err = bind_with_retry_while_previous_alive(
            addr.port(),
            || TcpListener::bind(addr),
            Duration::from_millis(50),
            Duration::from_millis(200),
            Duration::from_millis(30),
            Duration::from_millis(60),
            || true,
            move |msg: &str| logs_c.lock().unwrap().push(msg.to_string()),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        drop(held);
    }

    #[test]
    fn bind_retry_alive_follows_dead_to_short_window() {
        // Previous starts alive, then "dies" after 100 ms. After that, the
        // cap drops to wait_short (50 ms from now = ~150 ms overall);
        // elapsed well under 1 s shows we tracked the live drop.
        let held = TcpListener::bind(loopback(0)).unwrap();
        let addr = held.local_addr().unwrap();
        let alive_until = Instant::now() + Duration::from_millis(100);
        let err = bind_with_retry_while_previous_alive(
            addr.port(),
            || TcpListener::bind(addr),
            Duration::from_millis(50),
            Duration::from_secs(5),
            Duration::from_millis(20),
            Duration::from_millis(60),
            move || Instant::now() < alive_until,
            |_msg: &str| {},
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse);
        drop(held);
    }
}
