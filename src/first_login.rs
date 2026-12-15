//! Show the first-login password on the console until the first login
//! (ITEM-257 #257.6).
//!
//! When psshd generated its password at this start (#257.5,
//! `platform::load_or_generate_credentials` -> `generated: true`), or a
//! marker file beside the password file says an earlier start did and no
//! login has happened since, a plain std thread sends a console notification
//! (#257.4, `platform::notify::send`) with four lines:
//!
//! ```text
//! psshd first login
//! user: psbsd
//! password: <password>
//! <console IP>:<port>
//! ```
//!
//! every `FAST_INTERVAL` for the first `FAST_PHASE` after start, then every
//! `SLOW_INTERVAL` (`interval_after`; the numbers are #257.3's, record
//! `docs/records/installer-257.md` "257.3"), until the first accepted login
//! (`FirstLogin::login_accepted`, called from main.rs's `auth_password` /
//! `auth_publickey`), which removes the marker and stops the thread.
//!
//! The marker (`MARKER_NAME`, mode 0600) is made when the password is
//! generated, so a restart before the first login resumes the repeat with the
//! password read from the file.
//!
//! The password never reaches a log line: every `log` call here names the
//! user, the port, the IP or an error, never the message text. Each message
//! buffer is overwritten with zeros after its send, and the thread's own copy
//! of the password when the thread ends.
//!
//! Portable: no PS5 call is made here. The caller passes the send function,
//! the IP lookup, the schedule and the log sink, so host tests run the whole
//! repeat with a short schedule and a captured log.

use std::fmt::Display;
use std::fs;
use std::io;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// The marker's file name, beside the password file.
pub const MARKER_NAME: &str = "first-login-pending";

/// Re-send interval in the first phase: one toast follows the last with no
/// gap (#257.3: ps5-remoteplay-get-pin's 5,750 ms, rounded up).
pub const FAST_INTERVAL: Duration = Duration::from_secs(6);

/// How long after start the fast interval applies.
pub const FAST_PHASE: Duration = Duration::from_secs(5 * 60);

/// Re-send interval after the first phase.
pub const SLOW_INTERVAL: Duration = Duration::from_secs(60);

/// The schedule: how long to wait after a send made `elapsed` after the
/// repeat started. `FAST_INTERVAL` before `FAST_PHASE`, `SLOW_INTERVAL`
/// from then on.
pub fn interval_after(elapsed: Duration) -> Duration {
    if elapsed < FAST_PHASE {
        FAST_INTERVAL
    } else {
        SLOW_INTERVAL
    }
}

/// The marker path for the password file at `password_path`.
pub fn marker_path(password_path: &Path) -> PathBuf {
    password_path.with_file_name(MARKER_NAME)
}

/// Why the repeat runs at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Show {
    /// No: the password was not generated and no marker stands.
    No,
    /// This start generated the password; the marker was made (or its
    /// creation failed and was logged: the repeat still runs this start).
    Generated,
    /// An earlier start generated it and no login has happened since.
    Resumed,
}

/// Decide whether to show the password, making the marker when `generated`.
/// Logs only the marker path and an error, never the password.
pub fn decide(generated: bool, marker: &Path, log: impl Fn(&str)) -> Show {
    if generated {
        let made = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(marker);
        if let Err(e) = made {
            log(&format!(
                "psshd: first-login marker {} create failed: {}",
                marker.display(),
                e
            ));
        }
        Show::Generated
    } else if fs::symlink_metadata(marker).is_ok() {
        Show::Resumed
    } else {
        Show::No
    }
}

/// The console's LAN IPv4 address, best effort, as zsshd finds it
/// (`~/code/zsshd` `src/app/ssh_server.c` `local_ip`): connect a UDP socket
/// toward 8.8.8.8:53 so the kernel picks the outbound interface, then read
/// the socket's own address back. `connect` on a UDP socket sends no packet.
/// Both addresses are `SocketAddr`s, never strings, so nothing resolves
/// (a string goes through getaddrinfo, which adds a libSceNet NEEDED entry,
/// main.rs `bind_addr`). `None` with no route, or for an unspecified or
/// loopback answer.
pub fn lan_ipv4() -> Option<Ipv4Addr> {
    let any = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
    let s = UdpSocket::bind(any).ok()?;
    s.connect(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)))
        .ok()?;
    match s.local_addr().ok()? {
        SocketAddr::V4(a) if !a.ip().is_unspecified() && !a.ip().is_loopback() => Some(*a.ip()),
        _ => None,
    }
}

/// The notification text (#257.3 "Message layout"), in a buffer the caller
/// wipes after the send. With no IP the last line names the port only.
pub fn message(user: &str, password: &[u8], ip: Option<Ipv4Addr>, port: u16) -> Vec<u8> {
    // Sized up front so the buffer never reallocates (a reallocation would
    // leave an unwiped copy of the password behind).
    let mut m = Vec::with_capacity(96 + user.len() + password.len());
    let _ = write!(m, "psshd first login\nuser: {}\npassword: ", user);
    m.extend_from_slice(password);
    let _ = match ip {
        Some(ip) => write!(m, "\n{}:{}", ip, port),
        None => write!(m, "\nport {} (console IP not found)", port),
    };
    m
}

/// Overwrite `buf` with zeros in a way the compiler keeps.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, exclusive reference to one byte.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// The running repeat. `login_accepted` stops it.
pub struct FirstLogin {
    marker: PathBuf,
    accepted: AtomicBool,
    stopped: Mutex<bool>,
    wake: Condvar,
}

impl FirstLogin {
    /// The first accepted login: remove the marker and stop the repeat.
    /// Later calls do nothing (one atomic load). Returns whether this call
    /// was the first.
    pub fn login_accepted(&self, log: impl Fn(&str)) -> bool {
        if self.accepted.swap(true, Ordering::SeqCst) {
            return false;
        }
        match fs::remove_file(&self.marker) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => log(&format!(
                "psshd: first-login marker {} remove failed: {}",
                self.marker.display(),
                e
            )),
        }
        self.stop();
        log("psshd: first login accepted, password notification off");
        true
    }

    /// Stop the repeat without touching the marker.
    pub fn stop(&self) {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.wake.notify_all();
    }

    /// True once stopped.
    pub fn is_stopped(&self) -> bool {
        *self.stopped.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What the repeat thread needs.
pub struct Repeat<S, I, L> {
    pub marker: PathBuf,
    pub user: String,
    /// The thread's own copy; wiped when the thread ends.
    pub password: Vec<u8>,
    pub port: u16,
    /// The IP lookup, run before every send (the address may arrive after
    /// psshd starts); `lan_ipv4` on the console.
    pub ip: I,
    /// `interval_after` on the console; tests pass a short one.
    pub schedule: fn(Duration) -> Duration,
    pub send: S,
    pub log: L,
}

/// Start the repeat on its own std thread. The first send happens at once.
/// `None` (logged) when the thread cannot be started.
pub fn start<S, E, I, L>(r: Repeat<S, I, L>) -> Option<Arc<FirstLogin>>
where
    S: Fn(&str) -> Result<(), E> + Send + 'static,
    E: Display,
    I: Fn() -> Option<Ipv4Addr> + Send + 'static,
    L: Fn(&str) + Send + Clone + 'static,
{
    let state = Arc::new(FirstLogin {
        marker: r.marker.clone(),
        accepted: AtomicBool::new(false),
        stopped: Mutex::new(false),
        wake: Condvar::new(),
    });
    let shared = Arc::clone(&state);
    let log = r.log.clone();
    let spawned = std::thread::Builder::new()
        .name("first-login".to_string())
        .spawn(move || run(shared, r));
    match spawned {
        Ok(_) => Some(state),
        Err(e) => {
            log(&format!("psshd: first-login notification thread failed: {}", e));
            None
        }
    }
}

fn run<S, E, I, L>(state: Arc<FirstLogin>, r: Repeat<S, I, L>)
where
    S: Fn(&str) -> Result<(), E>,
    E: Display,
    I: Fn() -> Option<Ipv4Addr>,
    L: Fn(&str),
{
    let Repeat { user, mut password, port, ip, schedule, send, log, .. } = r;
    let t0 = Instant::now();
    let mut failed = false;
    loop {
        if state.is_stopped() {
            break;
        }
        let mut m = message(&user, &password, ip(), port);
        let sent = send(std::str::from_utf8(&m).unwrap_or(""));
        wipe(&mut m);
        match sent {
            // The error names a kind and a return code, never the text.
            Err(e) if !failed => {
                log(&format!("psshd: first-login notification failed: {}", e));
                failed = true;
            }
            _ => {}
        }
        let wait = schedule(t0.elapsed());
        let g = state.stopped.lock().unwrap_or_else(|e| e.into_inner());
        let (g, _) = state
            .wake
            .wait_timeout_while(g, wait, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        if *g {
            break;
        }
    }
    wipe(&mut password);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("psshd-first-login-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn fast(_: Duration) -> Duration {
        Duration::from_millis(5)
    }

    type Log = Arc<StdMutex<Vec<String>>>;
    type Sent = Arc<StdMutex<Vec<String>>>;

    fn sink(log: &Log) -> impl Fn(&str) + Send + Clone + 'static {
        let log = Arc::clone(log);
        move |l: &str| log.lock().unwrap().push(l.to_string())
    }

    fn wait_for(cond: impl Fn() -> bool) {
        let t = Instant::now();
        while !cond() {
            assert!(t.elapsed() < Duration::from_secs(10), "timed out");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// The test repeat: `send` boxed and `ip` a plain fn, so only `log` stays generic (#257.19,
    /// clippy `type_complexity`).
    type TestRepeat<L> = Repeat<Box<dyn Fn(&str) -> Result<(), String> + Send>, fn() -> Option<Ipv4Addr>, L>;

    fn test_ip() -> Option<Ipv4Addr> {
        Some(Ipv4Addr::new(192, 0, 2, 11))
    }

    fn repeat(marker: PathBuf, password: &str, sent: &Sent, log: &Log) -> TestRepeat<impl Fn(&str) + Send + Clone + 'static> {
        let s = Arc::clone(sent);
        Repeat {
            marker,
            user: "psbsd".to_string(),
            password: password.as_bytes().to_vec(),
            port: 2222,
            ip: test_ip,
            schedule: fast,
            send: Box::new(move |m: &str| {
                s.lock().unwrap().push(m.to_string());
                Ok(())
            }),
            log: sink(log),
        }
    }

    #[test]
    fn schedule_is_6s_for_5_min_then_60s() {
        assert_eq!(interval_after(Duration::ZERO), Duration::from_secs(6));
        assert_eq!(interval_after(Duration::from_millis(299_999)), Duration::from_secs(6));
        assert_eq!(interval_after(Duration::from_secs(300)), Duration::from_secs(60));
        assert_eq!(interval_after(Duration::from_secs(3600)), Duration::from_secs(60));
        // Walk the schedule for 10 minutes: sends at 0, 6, ..., 294 (50
        // before the 5-minute mark), one at 300, then every 60 s.
        let mut t = Duration::ZERO;
        let mut sends = Vec::new();
        while t <= Duration::from_secs(600) {
            sends.push(t.as_secs());
            t += interval_after(t);
        }
        assert_eq!(sends.iter().filter(|&&s| s < 300).count(), 50);
        assert_eq!(&sends[48..], &[288, 294, 300, 360, 420, 480, 540, 600]);
    }

    #[test]
    fn message_has_the_four_lines() {
        let m = message("psbsd", b"k7mq3-x9tfa", Some(Ipv4Addr::new(192, 0, 2, 11)), 2222);
        assert_eq!(m, b"psshd first login\nuser: psbsd\npassword: k7mq3-x9tfa\n192.0.2.11:2222");
        let m = message("psbsd", b"k7mq3-x9tfa", None, 22);
        assert_eq!(m, b"psshd first login\nuser: psbsd\npassword: k7mq3-x9tfa\nport 22 (console IP not found)");
        assert!(m.capacity() >= m.len());
    }

    #[test]
    fn wipe_zeroes() {
        let mut b = b"secret".to_vec();
        wipe(&mut b);
        assert_eq!(b, [0u8; 6]);
    }

    #[test]
    fn decide_makes_marker_0600_and_resumes() {
        use std::os::unix::fs::PermissionsExt;
        let d = temp_dir("decide");
        let marker = marker_path(&d.join("password"));
        assert_eq!(marker, d.join(MARKER_NAME));
        let log: Log = Default::default();
        assert_eq!(decide(false, &marker, sink(&log)), Show::No);
        assert_eq!(decide(true, &marker, sink(&log)), Show::Generated);
        assert_eq!(fs::metadata(&marker).unwrap().permissions().mode() & 0o7777, 0o600);
        // The next start (not generated) resumes while the marker stands.
        assert_eq!(decide(false, &marker, sink(&log)), Show::Resumed);
        assert!(log.lock().unwrap().is_empty());
        // A marker that cannot be made is logged; the repeat still runs.
        let bad = d.join("no-such-dir").join(MARKER_NAME);
        assert_eq!(decide(true, &bad, sink(&log)), Show::Generated);
        assert!(log.lock().unwrap()[0].contains("create failed"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn repeat_stops_on_login_and_marker_is_removed() {
        let d = temp_dir("stop");
        let marker = marker_path(&d.join("password"));
        let (sent, log): (Sent, Log) = Default::default();
        assert_eq!(decide(true, &marker, sink(&log)), Show::Generated);
        let fl = start(repeat(marker.clone(), "k7mq3-x9tfa", &sent, &log)).unwrap();
        wait_for(|| sent.lock().unwrap().len() >= 3);
        assert_eq!(sent.lock().unwrap()[0], "psshd first login\nuser: psbsd\npassword: k7mq3-x9tfa\n192.0.2.11:2222");
        assert!(fl.login_accepted(sink(&log)));
        assert!(!marker.exists());
        assert!(fl.is_stopped());
        // Allow one send already in flight, then no more.
        std::thread::sleep(Duration::from_millis(30));
        let n = sent.lock().unwrap().len();
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(sent.lock().unwrap().len(), n);
        // A second login does nothing.
        assert!(!fl.login_accepted(sink(&log)));
        // The next start neither generates nor finds a marker: no repeat.
        assert_eq!(decide(false, &marker, sink(&log)), Show::No);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn marker_resumes_the_repeat_after_a_restart() {
        let d = temp_dir("resume");
        let marker = marker_path(&d.join("password"));
        let (sent, log): (Sent, Log) = Default::default();
        // First start generates, sends, and "dies" before any login.
        assert_eq!(decide(true, &marker, sink(&log)), Show::Generated);
        let first = start(repeat(marker.clone(), "abcde-fghjk", &sent, &log)).unwrap();
        wait_for(|| !sent.lock().unwrap().is_empty());
        first.stop();
        assert!(marker.exists());
        // The restart (password loaded from the file, not generated) resumes.
        sent.lock().unwrap().clear();
        assert_eq!(decide(false, &marker, sink(&log)), Show::Resumed);
        let second = start(repeat(marker.clone(), "abcde-fghjk", &sent, &log)).unwrap();
        wait_for(|| sent.lock().unwrap().len() >= 2);
        assert!(sent.lock().unwrap()[0].contains("password: abcde-fghjk"));
        assert!(second.login_accepted(sink(&log)));
        assert!(!marker.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn password_never_reaches_the_log() {
        // A whole host run of the module: marker create failure, the start,
        // sends (each failing, so the failure line is logged), the login,
        // a marker remove failure; every log line is captured and searched.
        let d = temp_dir("nolog");
        let pw = "zq7k2-m4xwp";
        let log: Log = Default::default();
        let bad_marker = d.join("no-such-dir").join(MARKER_NAME);
        assert_eq!(decide(true, &bad_marker, sink(&log)), Show::Generated);
        let sent: Sent = Default::default();
        let s = Arc::clone(&sent);
        let fl = start(Repeat {
            marker: d.clone(), // a directory: remove_file fails and is logged
            user: "psbsd".to_string(),
            password: pw.as_bytes().to_vec(),
            port: 2222,
            ip: lan_ipv4,
            schedule: fast,
            send: move |m: &str| -> Result<(), String> {
                s.lock().unwrap().push(m.to_string());
                Err("notification: kernel request failed (-1)".to_string())
            },
            log: sink(&log),
        })
        .unwrap();
        wait_for(|| sent.lock().unwrap().len() >= 3);
        assert!(fl.login_accepted(sink(&log)));
        let lines = log.lock().unwrap().clone();
        assert!(lines.iter().any(|l| l.contains("create failed")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("notification failed")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("remove failed")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("notification off")), "{lines:?}");
        // The failure is logged once, not per send.
        assert_eq!(lines.iter().filter(|l| l.contains("notification failed")).count(), 1);
        for l in &lines {
            assert!(!l.contains(pw), "password in log line: {l}");
        }
        // The password did reach the sends (so the search above is not vacuous).
        assert!(sent.lock().unwrap().iter().all(|m| m.contains(pw)));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn lan_ipv4_is_never_loopback() {
        // Best effort on the host: no route is None, which is fine.
        if let Some(ip) = lan_ipv4() {
            assert!(!ip.is_loopback() && !ip.is_unspecified(), "{ip}");
        }
    }
}
