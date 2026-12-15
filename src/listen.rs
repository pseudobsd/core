//! psshd's accept loop with a listener that rebuilds itself (ITEM-160).
//!
//! Rest mode can leave the tcp/2222 listener dead while psshd lives on:
//! after a wake the old socket no longer takes connections (zsshd #241 saw
//! it on port 22). russh's `run_on_socket` returns on the first accept
//! error (psshd then exited) and never notices a listener that fails
//! silently. `serve` replaces it: it drops the listener and binds a new one,
//! in this same process (host key, credentials and the stand-down control
//! port stay as they are), whenever
//!
//! - `accept` fails with anything but a transient error, or
//! - a periodic self-check connect to the listener's own port is refused,
//!   or is not seen by `accept` within `Timing::probe_deadline` (covers a
//!   listener that fails silently).
//!
//! A rebind that fails is retried every `Timing::rebind_pause` until it
//! succeeds. The behaviour follows zsshd's `ssh_server.c` accept loop
//! (close, pause, bind again); the code is psshd's own.
//!
//! Portable: std + tokio only, no platform calls. The caller passes the
//! klog writer, the bind function (which also seeds the crash handler's fd)
//! and what to do with each accepted connection. Host tests:
//! host-tests/src/lib.rs includes this file.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep_until, timeout, Instant};

/// How often the self-check runs while the listener is idle, how long the
/// probe connection has to show up at `accept`, and how long to pause
/// before each rebind attempt.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    pub probe_interval: Duration,
    pub probe_deadline: Duration,
    pub rebind_pause: Duration,
}

/// psshd's values: zsshd's (10 s, 3 s, 3 s).
pub const TIMING: Timing = Timing {
    probe_interval: Duration::from_secs(10),
    probe_deadline: Duration::from_secs(3),
    rebind_pause: Duration::from_secs(3),
};

/// Why `serve` dropped a listener.
#[derive(Debug)]
pub enum Dead {
    AcceptFailed(io::Error),
    ProbeRefused,
    ProbeNotAccepted,
}

impl std::fmt::Display for Dead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Dead::AcceptFailed(e) => write!(f, "accept failed: {}", e),
            Dead::ProbeRefused => write!(f, "self-check connect refused"),
            Dead::ProbeNotAccepted => write!(f, "self-check connect not accepted"),
        }
    }
}

/// An `accept` error that says nothing about the listener itself: retry
/// at once. See `exhausted` for running out of descriptors or memory;
/// anything else (EINVAL, EBADF, ENOTSOCK, ...) drops the listener.
pub fn transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

/// An `accept` error from running out of descriptors or memory (EMFILE,
/// ENFILE, ENOBUFS, ENOMEM): the listener is fine and a new one would fail
/// the same way, so keep it and retry after `Timing::rebind_pause`.
pub fn exhausted(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
    )
}

/// The address the self-check connects to for a listener bound at `local`:
/// loopback for a wildcard bind, else the bound address itself.
pub fn probe_addr(local: SocketAddr) -> SocketAddr {
    let ip = match local.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        // Same family as the listener: a v4 probe to a v6 wildcard would
        // arrive v4-mapped and never match the probe's own address.
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, local.port())
}

/// A probe connection in flight: its stream (held open until `accept`
/// sees it), the local address `accept` will report as the peer, and when
/// it was sent.
struct Probe {
    _stream: TcpStream,
    local: SocketAddr,
    sent: Instant,
}

/// The most a rebuild's pause grows to after repeated deaths: `rebind_pause`
/// times this (3 s -> 48 s for psshd).
pub const MAX_BACKOFF: u32 = 16;
/// A failing rebind logs its first failure and then every this many.
pub const REBIND_LOG_EVERY: u32 = 10;

/// The pause before rebuild number `streak` (1 = the first since the
/// listener last proved healthy): `rebind_pause` doubled per repeat, at most
/// `MAX_BACKOFF` times it. Repeated deaths (e.g. a check that keeps failing
/// while the console rests) then cost a klog line pair and a closed port
/// less and less often.
pub fn rebuild_pause(timing: &Timing, streak: u32) -> Duration {
    let factor = 1u32 << streak.saturating_sub(1).min(MAX_BACKOFF.trailing_zeros());
    timing.rebind_pause * factor
}

/// Serve `listener` forever: each accepted connection goes to `on_conn`,
/// the self-check runs once the listener has accepted nothing for
/// `timing.probe_interval` (connecting to `probe_to(<the listener's own
/// address>)`; psshd passes `probe_addr`, the host tests a target `serve`
/// does not accept on), and a dead listener is dropped (`closed` runs
/// first, so the caller can forget its fd before it is closed) and replaced
/// by `bind()`, after `rebuild_pause` and then every `timing.rebind_pause`
/// until a bind works. Every state change is one line to `log`. Never
/// returns.
pub async fn serve<B, C, F, P>(
    mut listener: TcpListener,
    mut bind: B,
    mut closed: F,
    mut on_conn: C,
    mut probe_to: P,
    timing: Timing,
    log: fn(&str),
) -> !
where
    B: FnMut() -> io::Result<TcpListener>,
    F: FnMut(),
    C: FnMut(TcpStream, SocketAddr),
    P: FnMut(SocketAddr) -> SocketAddr,
{
    let mut probe: Option<Probe> = None;
    let mut next_probe = Instant::now() + timing.probe_interval;
    // Rebuilds since the listener last proved healthy (accepted anything).
    let mut streak = 0u32;
    loop {
        let wake = match &probe {
            Some(p) => p.sent + timing.probe_deadline,
            None => next_probe,
        };
        let dead = tokio::select! {
            // Accept first: after a stall of this thread past the deadline,
            // a probe already waiting in the backlog is taken, not mistaken
            // for a dead listener.
            biased;
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    streak = 0;
                    if probe.as_ref().is_some_and(|p| p.local == peer) {
                        // The listener took our own self-check: healthy.
                        probe = None;
                    } else {
                        on_conn(stream, peer);
                    }
                    // Any accept proves the listener; the next check waits
                    // a full interval from here (read only with no probe
                    // in flight).
                    next_probe = Instant::now() + timing.probe_interval;
                    None
                }
                Err(e) if transient(&e) => None,
                Err(e) if exhausted(&e) => {
                    log(&format!("psshd: accept: {}; pausing", e));
                    tokio::time::sleep(timing.rebind_pause).await;
                    None
                }
                Err(e) => Some(Dead::AcceptFailed(e)),
            },
            _ = sleep_until(wake) => {
                if probe.is_some() {
                    Some(Dead::ProbeNotAccepted)
                } else {
                    match send_probe(&listener, &mut probe_to, timing.probe_deadline).await {
                        Ok(p) => {
                            probe = p;
                            if probe.is_none() {
                                next_probe = Instant::now() + timing.probe_interval;
                            }
                            None
                        }
                        Err(d) => Some(d),
                    }
                }
            }
        };
        let Some(why) = dead else { continue };

        streak = streak.saturating_add(1);
        let pause = rebuild_pause(&timing, streak);
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        log(&format!(
            "psshd: listener on port {} is dead ({}); re-creating in {} ms (rebuild {} in a row)",
            port,
            why,
            pause.as_millis(),
            streak
        ));
        probe = None;
        closed();
        drop(listener);
        tokio::time::sleep(pause).await;
        let mut failures = 0u32;
        listener = loop {
            match bind() {
                Ok(l) => break l,
                Err(e) => {
                    if failures.is_multiple_of(REBIND_LOG_EVERY) {
                        log(&format!(
                            "psshd: re-bind of port {} failed ({} so far): {}; retrying",
                            port,
                            failures + 1,
                            e
                        ));
                    }
                    failures = failures.saturating_add(1);
                }
            }
            tokio::time::sleep(timing.rebind_pause).await;
        };
        log(&format!("psshd: listening on port {} again", port));
        next_probe = Instant::now() + timing.probe_interval;
    }
}

/// Start one self-check: connect to the listener's probe address within
/// `deadline`. `Ok(Some)`: in flight, `accept` should see it. `Ok(None)`: a
/// local failure that says nothing about the listener (no socket to
/// spare, no local address); skip this round. `Err`: the listener is dead
/// (refused, or the connect itself did not finish in time).
async fn send_probe<P: FnMut(SocketAddr) -> SocketAddr>(
    listener: &TcpListener,
    probe_to: &mut P,
    deadline: Duration,
) -> Result<Option<Probe>, Dead> {
    // A listener that cannot name its own address is no longer a bound
    // socket.
    let addr = match listener.local_addr() {
        Ok(a) => probe_to(a),
        Err(e) => return Err(Dead::AcceptFailed(e)),
    };
    let sent = Instant::now();
    match timeout(deadline, TcpStream::connect(addr)).await {
        Err(_) => Err(Dead::ProbeNotAccepted),
        Ok(Err(e)) if e.kind() == io::ErrorKind::ConnectionRefused => Err(Dead::ProbeRefused),
        Ok(Err(_)) => Ok(None),
        Ok(Ok(stream)) => match stream.local_addr() {
            Ok(local) => Ok(Some(Probe {
                _stream: stream,
                local,
                sent,
            })),
            Err(_) => Ok(None),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;

    fn quiet(_: &str) {}

    fn fast() -> Timing {
        Timing {
            probe_interval: Duration::from_millis(100),
            probe_deadline: Duration::from_millis(150),
            rebind_pause: Duration::from_millis(50),
        }
    }

    fn std_bind(addr: SocketAddr) -> io::Result<TcpListener> {
        let l = std::net::TcpListener::bind(addr)?;
        l.set_nonblocking(true)?;
        TcpListener::from_std(l)
    }

    // The probe target for a test: `bad` for the first probe only (a
    // listener rebuilt for it would otherwise be rebuilt again every
    // round), the listener's own address after that.
    fn once(bad: Option<SocketAddr>) -> impl FnMut(SocketAddr) -> SocketAddr {
        let mut bad = bad;
        move |own| bad.take().unwrap_or_else(|| probe_addr(own))
    }

    // A tiny server: every accepted connection gets "hi\n" and is closed.
    // Returns the port, the bind counter and the closed counter.
    fn start(
        bad_probe: Option<SocketAddr>,
        first_fd: Option<Arc<Mutex<i32>>>,
    ) -> (u16, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let first = std_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = first.local_addr().unwrap().port();
        if let Some(slot) = first_fd {
            use std::os::fd::AsRawFd;
            *slot.lock().unwrap() = first.as_raw_fd();
        }
        let binds = Arc::new(AtomicUsize::new(0));
        let closes = Arc::new(AtomicUsize::new(0));
        let (b, c) = (binds.clone(), closes.clone());
        tokio::spawn(serve(
            first,
            move || {
                b.fetch_add(1, Ordering::SeqCst);
                std_bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
            },
            move || {
                c.fetch_add(1, Ordering::SeqCst);
            },
            |mut s: TcpStream, _| {
                tokio::spawn(async move {
                    let _ = s.write_all(b"hi\n").await;
                });
            },
            once(bad_probe),
            fast(),
            quiet,
        ));
        (port, binds, closes)
    }

    // Poll `cond` every 20 ms for up to 5 s (no fixed sleeps: a loaded
    // host must not turn a slow rebuild into a failure).
    async fn eventually(cond: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if cond() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        cond()
    }

    async fn says_hi(port: u16) -> bool {
        let Ok(Ok(mut s)) = timeout(
            Duration::from_secs(2),
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)),
        )
        .await
        else {
            return false;
        };
        let mut buf = [0u8; 3];
        matches!(
            timeout(Duration::from_secs(2), s.read_exact(&mut buf)).await,
            Ok(Ok(_))
        ) && &buf == b"hi\n"
    }

    #[test]
    fn transient_errors_keep_the_listener() {
        for k in [
            io::ErrorKind::Interrupted,
            io::ErrorKind::WouldBlock,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
        ] {
            assert!(transient(&io::Error::from(k)), "{:?}", k);
        }
        for raw in [libc::EINVAL, libc::EBADF, libc::ENOTSOCK, libc::EMFILE] {
            assert!(!transient(&io::Error::from_raw_os_error(raw)), "errno {}", raw);
        }
        for raw in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(exhausted(&io::Error::from_raw_os_error(raw)), "errno {}", raw);
        }
        for raw in [libc::EINVAL, libc::EBADF, libc::ENOTSOCK, libc::EINTR] {
            assert!(!exhausted(&io::Error::from_raw_os_error(raw)), "errno {}", raw);
        }
    }

    #[test]
    fn probe_goes_to_loopback_for_a_wildcard_bind() {
        let p = |s: &str| probe_addr(s.parse().unwrap());
        assert_eq!(p("0.0.0.0:2222"), "127.0.0.1:2222".parse().unwrap());
        assert_eq!(p("[::]:2222"), "[::1]:2222".parse().unwrap());
        assert_eq!(p("192.0.2.11:2222"), "192.0.2.11:2222".parse().unwrap());
    }

    // A healthy listener: clients are served, the self-check is accepted
    // and never reaches on_conn, and nothing is rebuilt over several rounds.
    #[tokio::test(flavor = "current_thread")]
    async fn healthy_listener_is_kept() {
        let (port, binds, closes) = start(None, None);
        assert!(says_hi(port).await);
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(says_hi(port).await);
        assert_eq!(binds.load(Ordering::SeqCst), 0);
        assert_eq!(closes.load(Ordering::SeqCst), 0);
    }

    // The silent case: the probe connects (to a socket whose backlog takes
    // it) but `serve`'s accept never sees it, so the listener is rebuilt,
    // and clients are still served afterwards.
    #[tokio::test(flavor = "current_thread")]
    async fn probe_not_accepted_rebuilds() {
        let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (port, binds, closes) = start(Some(elsewhere.local_addr().unwrap()), None);
        assert!(eventually(|| binds.load(Ordering::SeqCst) >= 1).await);
        assert!(says_hi(port).await);
        // Only the first probe was misdirected: one rebuild, one close.
        assert_eq!(binds.load(Ordering::SeqCst), 1);
        assert_eq!(closes.load(Ordering::SeqCst), 1);
    }

    // The probe is refused (nothing listens at the target): rebuilt.
    #[tokio::test(flavor = "current_thread")]
    async fn probe_refused_rebuilds() {
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = gone.local_addr().unwrap();
        drop(gone);
        let (port, binds, _) = start(Some(addr), None);
        assert!(eventually(|| binds.load(Ordering::SeqCst) >= 1).await);
        assert!(says_hi(port).await);
        assert_eq!(binds.load(Ordering::SeqCst), 1);
    }

    // The listening socket goes away under `serve` while psshd lives on
    // (as a wake from rest can leave it): its fd now names /dev/null, so
    // accept never fires and the port refuses. The self-check sees it and a
    // new listener on the same port serves clients again.
    #[tokio::test(flavor = "current_thread")]
    async fn dead_socket_recovers() {
        let fd = Arc::new(Mutex::new(-1));
        let (port, binds, _) = start(None, Some(fd.clone()));
        assert!(says_hi(port).await);
        let raw = *fd.lock().unwrap();
        assert!(raw >= 0);
        let null = std::fs::File::open("/dev/null").unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: `raw` is the listener's open fd, owned by `serve`; dup2
        // closes the socket and leaves `raw` open (on /dev/null) for
        // `serve` to close when it drops the listener.
        assert_eq!(unsafe { libc::dup2(null.as_raw_fd(), raw) }, raw);
        assert!(
            eventually(|| binds.load(Ordering::SeqCst) >= 1).await,
            "listener was not rebuilt"
        );
        assert!(says_hi(port).await);
    }

    #[test]
    fn rebuild_pause_doubles_up_to_the_cap() {
        let t = TIMING;
        let secs: Vec<u64> = (1..=7).map(|n| rebuild_pause(&t, n).as_secs()).collect();
        assert_eq!(secs, vec![3, 6, 12, 24, 48, 48, 48]);
        assert_eq!(rebuild_pause(&t, 0).as_secs(), 3);
        assert_eq!(rebuild_pause(&t, u32::MAX).as_secs(), 48);
    }

    // A rebind that fails is retried until it works.
    #[tokio::test(flavor = "current_thread")]
    async fn failed_rebind_is_retried() {
        let first = std_bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = first.local_addr().unwrap().port();
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = gone.local_addr().unwrap();
        drop(gone);
        let tries = Arc::new(AtomicUsize::new(0));
        let t = tries.clone();
        tokio::spawn(serve(
            first,
            move || {
                if t.fetch_add(1, Ordering::SeqCst) < 2 {
                    Err(io::Error::from(io::ErrorKind::AddrInUse))
                } else {
                    std_bind(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port))
                }
            },
            || {},
            |mut s: TcpStream, _| {
                tokio::spawn(async move {
                    let _ = s.write_all(b"hi\n").await;
                });
            },
            once(Some(addr)),
            fast(),
            quiet,
        ));
        assert!(eventually(|| tries.load(Ordering::SeqCst) >= 3).await);
        assert!(says_hi(port).await);
    }
}
