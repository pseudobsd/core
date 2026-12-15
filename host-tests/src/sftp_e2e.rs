//! Host-side end-to-end of the SFTP subsystem (ITEM-025 #25.4).
//!
//! A real russh client opens a session channel on a real russh server over
//! loopback and asks for the `sftp` subsystem; the server's handler does
//! what psshd's `subsystem_request` does (channel success, then
//! `sftp::serve_channel` on the kept `Channel<Msg>` in its own task). A
//! russh-sftp client then puts and gets files larger than the 2 MiB channel
//! window both ways, on tokio's current_thread runtime like psshd, so a
//! window stall (docs/sftp.md "The window rule") fails the test by
//! timeout instead of passing. psshd's own handler lives in src/main.rs
//! (PS5-only), so it is mirrored here, not included.

#![cfg(test)]

use std::sync::Arc;
use std::time::Duration;

use russh::client;
use russh::keys::{Algorithm, PrivateKey};
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session};
use russh::{Channel, ChannelId, ChannelMsg};
use russh_sftp::client::SftpSession;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::sftp::{serve_channel, Served};

struct Srv {
    home: std::path::PathBuf,
    pending: Option<Channel<Msg>>,
    served: Option<oneshot::Sender<Served>>,
}

impl server::Handler for Srv {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending = Some(channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let kept = self.pending.take().filter(|c| c.id() == channel);
        match (name, kept) {
            ("sftp", Some(ch)) => {
                session.channel_success(channel)?;
                let home = self.home.clone();
                let tx = self.served.take();
                tokio::spawn(async move {
                    let served = serve_channel(ch, home).await;
                    if let Some(tx) = tx {
                        let _ = tx.send(served);
                    }
                });
                Ok(())
            }
            _ => session.channel_failure(channel),
        }
    }
}

struct Cli;

impl client::Handler for Cli {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

// Concurrent reads in the pipelined phase, and the size of each.
const PIPELINED: usize = 128;
const CHUNK: usize = 32 * 1024;

fn sha(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

// The channel messages the client saw besides data, in order.
#[derive(Debug, PartialEq, Eq)]
enum Seen {
    Success,
    Failure,
    ExitStatus(u32),
    Eof,
    Close,
}

#[tokio::test]
async fn sftp_subsystem_over_loopback() {
    let home = std::env::temp_dir().join(format!("psshd-sftp-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let home = std::fs::canonicalize(&home).unwrap();

    let r = tokio::time::timeout(Duration::from_secs(120), run(home.clone())).await;
    let _ = std::fs::remove_dir_all(&home);
    r.expect("sftp e2e timed out (window stall?)");
}

async fn run(home: std::path::PathBuf) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    // psshd's ServerConfig keeps russh's default window (2 MiB) and
    // channel queue (100); the transfers below are bigger than the window.
    assert_eq!(srv_config.window_size, 2 * 1024 * 1024);
    let (served_tx, served_rx) = oneshot::channel();
    let srv_home = home.clone();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let handler = Srv {
            home: srv_home,
            pending: None,
            served: Some(served_tx),
        };
        if let Ok(running) = server::run_stream(srv_config, sock, handler).await {
            let _ = running.await;
        }
    });

    let mut handle = client::connect(Arc::new(client::Config::default()), addr, Cli)
        .await
        .unwrap();
    assert!(handle
        .authenticate_password("psshd-test", "x")
        .await
        .unwrap()
        .success());

    // A refused name first, on its own channel.
    let mut other = handle.channel_open_session().await.unwrap();
    other.request_subsystem(true, "nope").await.unwrap();
    loop {
        match other.wait().await {
            Some(ChannelMsg::Failure) => break,
            Some(ChannelMsg::Success) => panic!("unknown subsystem accepted"),
            Some(_) => {}
            None => panic!("channel ended before the subsystem reply"),
        }
    }
    drop(other);

    let channel = handle.channel_open_session().await.unwrap();
    channel.request_subsystem(true, "sftp").await.unwrap();
    let (mut read_half, write_half) = channel.split();

    // Client-side bridge: channel data into an in-memory pipe the SFTP
    // client reads; everything else recorded.
    let (mut to_client, client_in) = tokio::io::duplex(8 * 1024 * 1024);
    let reader = tokio::spawn(async move {
        let mut seen = Vec::new();
        while let Some(msg) = read_half.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    let _ = to_client.write_all(&data).await;
                }
                ChannelMsg::Success => seen.push(Seen::Success),
                ChannelMsg::Failure => seen.push(Seen::Failure),
                ChannelMsg::ExitStatus { exit_status } => seen.push(Seen::ExitStatus(exit_status)),
                ChannelMsg::Eof => seen.push(Seen::Eof),
                ChannelMsg::Close => {
                    seen.push(Seen::Close);
                    break;
                }
                _ => {}
            }
        }
        seen
    });
    let stream = tokio::io::join(client_in, Box::pin(write_half.make_writer()));
    let sftp = Arc::new(SftpSession::new(stream).await.unwrap());

    // 6 MiB + 13 bytes: three times the window, both directions.
    let data: Vec<u8> = (0..(6 * 1024 * 1024 + 13) as u64)
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
        .collect();

    // Relative path: resolves against the backend's home.
    let mut f = sftp.create("big.bin").await.unwrap();
    f.write_all(&data).await.unwrap();
    f.shutdown().await.unwrap();
    drop(f);
    assert_eq!(sha(&std::fs::read(home.join("big.bin")).unwrap()), sha(&data));

    let mut got = Vec::new();
    let mut f = sftp.open("big.bin").await.unwrap();
    f.read_to_end(&mut got).await.unwrap();
    drop(f);
    assert_eq!(got.len(), data.len());
    assert_eq!(sha(&got), sha(&data));

    // The stall case (docs/sftp.md "The window rule"): many read
    // requests in flight at once, their replies (4 MiB) twice the window,
    // more requests (PIPELINED) than russh's 100-deep channel queue. A
    // bridge that reads the channel only between replies stops here.
    let mut reads = tokio::task::JoinSet::new();
    for i in 0..PIPELINED {
        let sftp = Arc::clone(&sftp);
        reads.spawn(async move {
            let mut f = sftp.open("big.bin").await.unwrap();
            f.seek(std::io::SeekFrom::Start((i * CHUNK) as u64)).await.unwrap();
            let mut buf = vec![0u8; CHUNK];
            f.read_exact(&mut buf).await.unwrap();
            (i, buf)
        });
    }
    while let Some(r) = reads.join_next().await {
        let (i, buf) = r.unwrap();
        assert_eq!(buf, data[i * CHUNK..(i + 1) * CHUNK], "chunk {i}");
    }

    let names: Vec<String> = sftp
        .read_dir(home.to_string_lossy().into_owned())
        .await
        .unwrap()
        .map(|e| e.file_name())
        .collect();
    assert_eq!(names, vec!["big.bin".to_string()]);

    // Client EOF ends the session: exit status 0, EOF, close, in that order.
    drop(Arc::try_unwrap(sftp).ok().expect("no sftp clones left"));
    write_half.eof().await.unwrap();
    let seen = reader.await.unwrap();
    assert_eq!(
        seen,
        vec![Seen::Success, Seen::ExitStatus(0), Seen::Eof, Seen::Close]
    );

    let served = served_rx.await.unwrap();
    assert!(served.bytes_in > data.len() as u64, "{served:?}");
    assert!(served.bytes_out > data.len() as u64, "{served:?}");

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    drop(handle);
    srv.abort();
}

// OpenSSH-shaped probes (#53.2): simulate what OpenSSH's sftp client sends
// between CHANNEL_OPEN and SSH_FXP_INIT -- env requests from SendEnv
// (want_reply=false, per sftp-client.c's channel_request_start calls), a
// subsystem request for "sftp" with want_reply=true, and the 9-byte
// SSH_FXP_INIT v3 pipelined right behind without awaiting CHANNEL_SUCCESS.
// Case (b) additionally sends EOF right behind the INIT.
//
// Both run on a current_thread runtime (like psshd on the console) and
// log every ChannelMsg the client sees, so a failure records which
// server-side message landed first (or the absence of VERSION entirely).
// If either host Srv path hangs, it is this file's local #53 repro; if
// both pass, the hang is on MyHandler (src/main.rs) or the console, which
// 53.3/53.4 then investigate.

const SSH_FXP_INIT_V3: [u8; 9] = [
    // length = 5 (type + version)
    0, 0, 0, 5,
    // type = SSH_FXP_INIT (1)
    1,
    // version = 3
    0, 0, 0, 3,
];

const SSH_FXP_VERSION: u8 = 2;

// What each ChannelMsg the client saw became in the log, for assertions
// and for a readable "no VERSION" record.
#[derive(Debug, PartialEq, Eq)]
enum Logged {
    Data(usize),
    Success,
    Failure,
    ExitStatus(u32),
    Eof,
    Close,
    Other,
}

// Spawn a loopback russh server whose handler matches the main e2e test's
// (Srv -> serve_channel). Returns the bound address and the server task.
async fn start_srv(home: std::path::PathBuf) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let handler = Srv {
            home,
            pending: None,
            served: None,
        };
        if let Ok(running) = server::run_stream(srv_config, sock, handler).await {
            let _ = running.await;
        }
    });
    (addr, srv)
}

// One probe. Sends OpenSSH's env + subsystem + INIT (+ optional EOF) order
// and watches the channel for the SSH_FXP_VERSION reply. Returns the
// ChannelMsg log and the VERSION bytes (if any arrived).
async fn openssh_shaped_probe(send_eof: bool) -> (Vec<Logged>, Option<Vec<u8>>) {
    let tag = if send_eof { "b" } else { "a" };
    let home = std::env::temp_dir().join(format!(
        "psshd-sftp-53-{}-{}",
        std::process::id(),
        tag
    ));
    std::fs::create_dir_all(&home).unwrap();
    let home = std::fs::canonicalize(&home).unwrap();
    let (addr, srv) = start_srv(home.clone()).await;

    let mut handle = client::connect(Arc::new(client::Config::default()), addr, Cli)
        .await
        .unwrap();
    assert!(handle
        .authenticate_password("psshd-test", "x")
        .await
        .unwrap()
        .success());

    let ch = handle.channel_open_session().await.unwrap();
    // OpenSSH's default SendEnv is empty; SendEnv LANG LC_* is a common
    // user setting (sshd_config / ssh_config). sftp-client.c sends each as
    // CHANNEL_REQUEST "env" with want_reply=0, so no Success/Failure comes
    // back for them. Five entries is enough to exceed the host Srv's
    // typical pre-subsystem message count without approaching russh's
    // CHANNEL_QUEUE (100) or psshd's PENDING_MSGS_MAX (25).
    for (k, v) in [
        ("LANG", "en_US.UTF-8"),
        ("LC_CTYPE", "en_US.UTF-8"),
        ("LC_MESSAGES", "en_US.UTF-8"),
        ("LC_ALL", "en_US.UTF-8"),
        ("LC_COLLATE", "en_US.UTF-8"),
    ] {
        ch.set_env(false, k, v).await.unwrap();
    }
    // subsystem request with want_reply=true (what OpenSSH sends: see
    // openbsd-compat usage in sftp.c), then SSH_FXP_INIT right behind
    // without awaiting CHANNEL_SUCCESS. request_subsystem/data_bytes each
    // only enqueue a ChannelMsg into the client's write half; the write
    // order to the socket is the receive order on the server, so the
    // server sees CHANNEL_REQUEST subsystem sftp, then CHANNEL_DATA.
    ch.request_subsystem(true, "sftp").await.unwrap();
    ch.data_bytes(SSH_FXP_INIT_V3.to_vec()).await.unwrap();
    if send_eof {
        ch.eof().await.unwrap();
    }

    let (mut read_half, _write_half) = ch.split();
    let mut log = Vec::new();
    let mut version: Option<Vec<u8>> = None;
    let deadline = Duration::from_secs(15);
    let read = async {
        while let Some(msg) = read_half.wait().await {
            match msg {
                ChannelMsg::Data { data } => {
                    log.push(Logged::Data(data.len()));
                    // VERSION v3 reply: 4-byte length=5, type=2, 4-byte version=3.
                    if version.is_none()
                        && data.len() >= 9
                        && data[0..4] == [0, 0, 0, 5]
                        && data[4] == SSH_FXP_VERSION
                    {
                        version = Some(data.to_vec());
                        break;
                    }
                }
                ChannelMsg::Success => log.push(Logged::Success),
                ChannelMsg::Failure => log.push(Logged::Failure),
                ChannelMsg::ExitStatus { exit_status } => log.push(Logged::ExitStatus(exit_status)),
                ChannelMsg::Eof => {
                    log.push(Logged::Eof);
                    // Server-side EOF: if VERSION hasn't come yet, it never will.
                    if version.is_none() {
                        break;
                    }
                }
                ChannelMsg::Close => {
                    log.push(Logged::Close);
                    break;
                }
                _ => log.push(Logged::Other),
            }
        }
    };
    let _ = tokio::time::timeout(deadline, read).await;

    let _ = handle
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;
    drop(handle);
    srv.abort();
    let _ = std::fs::remove_dir_all(&home);
    (log, version)
}

// Case (a): env + subsystem (want_reply=true) + INIT, no EOF.
// Observes whether the host Srv path returns a VERSION reply within 15 s
// under OpenSSH's pipelining shape.
#[tokio::test(flavor = "current_thread")]
async fn openssh_shaped_env_then_subsystem_then_init_no_eof() {
    let (log, version) = openssh_shaped_probe(false).await;
    assert!(
        version.is_some(),
        "no SSH_FXP_VERSION reply within 15 s; ChannelMsg log = {:?}",
        log
    );
    let v = version.unwrap();
    assert_eq!(&v[0..5], &[0, 0, 0, 5, SSH_FXP_VERSION]);
    assert_eq!(&v[5..9], &[0, 0, 0, 3]);
}

// Case (b): same, plus client EOF right behind the INIT. If the server's
// serve_channel drain loop sees ChannelMsg::Eof before the pipelined
// ChannelMsg::Data (ITEM-053 hypothesis H2), the SFTP side's input is
// closed before INIT reaches it and no VERSION is sent -- matching the
// console klog (eof chan=N, sftp close bytes_in=0 bytes_out=0).
#[tokio::test(flavor = "current_thread")]
async fn openssh_shaped_env_then_subsystem_then_init_then_eof() {
    let (log, version) = openssh_shaped_probe(true).await;
    assert!(
        version.is_some(),
        "no SSH_FXP_VERSION reply with EOF behind INIT; ChannelMsg log = {:?}",
        log
    );
}

// #54: does the SFTP task end when the connection drops while a reply waits
// for channel window? The client sends INIT, an OPEN and 128 pipelined 32 KiB
// READs as raw packets and then never reads the channel: its channel queue
// fills, its session loop blocks, no WINDOW_ADJUST goes out, and the server's
// replies (4 MiB) stall on the 2 MiB window inside russh's ChannelTx. Then the
// TCP connection (a proxy hop we can cut) drops, and the server's `Served`
// result must arrive within a bound.

fn sftp_pkt(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&((body.len() + 1) as u32).to_be_bytes());
    p.push(ty);
    p.extend_from_slice(body);
    p
}

fn sftp_str(s: &[u8]) -> Vec<u8> {
    let mut v = (s.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(s);
    v
}

#[tokio::test(flavor = "current_thread")]
async fn connection_drop_mid_download_ends_the_sftp_task() {
    // The whole case is bounded, so a hang anywhere fails the test.
    tokio::time::timeout(Duration::from_secs(60), connection_drop_case())
        .await
        .expect("#54 test stalled for 60 s before reaching its verdict");
}

async fn connection_drop_case() {
    let home = std::env::temp_dir().join(format!("psshd-sftp-54-{}", std::process::id()));
    std::fs::create_dir_all(&home).unwrap();
    let home = std::fs::canonicalize(&home).unwrap();
    std::fs::write(home.join("big.bin"), vec![7u8; CHUNK]).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_config = Arc::new(server::Config {
        keys: vec![PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });
    let (served_tx, served_rx) = oneshot::channel();
    let srv_home = home.clone();
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let handler = Srv {
            home: srv_home,
            pending: None,
            served: Some(served_tx),
        };
        if let Ok(running) = server::run_stream(srv_config, sock, handler).await {
            let _ = running.await;
        }
    });

    // A cuttable hop: aborting the proxy task drops both TCP sockets.
    let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        let (mut a, _) = proxy_listener.accept().await.unwrap();
        let mut b = tokio::net::TcpStream::connect(srv_addr).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    });

    let mut handle = client::connect(Arc::new(client::Config::default()), proxy_addr, Cli)
        .await
        .unwrap();
    assert!(handle
        .authenticate_password("psshd-test", "x")
        .await
        .unwrap()
        .success());
    let ch = handle.channel_open_session().await.unwrap();
    ch.request_subsystem(true, "sftp").await.unwrap();
    // Keep the read half unread. The sends run in their own task: once the
    // client's channel queue fills, its session loop blocks, and a send
    // awaited inline would block with it.
    let (read_half, write_half) = ch.split();
    let sender = tokio::spawn(async move {
        write_half.data(&sftp_pkt(1, &3u32.to_be_bytes())[..]).await.unwrap();
        let mut open = 1u32.to_be_bytes().to_vec();
        open.extend(sftp_str(b"big.bin"));
        open.extend(1u32.to_be_bytes()); // SSH_FXF_READ
        open.extend(0u32.to_be_bytes()); // attrs: no flags
        write_half.data(&sftp_pkt(3, &open)[..]).await.unwrap();
        // The backend's first handle is "1" (SftpBackend::add_handle).
        for id in 0..PIPELINED as u32 {
            let mut rd = (100 + id).to_be_bytes().to_vec();
            rd.extend(sftp_str(b"1"));
            rd.extend(0u64.to_be_bytes());
            rd.extend((CHUNK as u32).to_be_bytes());
            if write_half.data(&sftp_pkt(5, &rd)[..]).await.is_err() {
                break;
            }
        }
        write_half
    });

    // Let the replies run into the window; the client never reads `ch`.
    tokio::time::sleep(Duration::from_secs(2)).await;
    eprintln!("#54: cutting the connection");
    proxy.abort();
    sender.abort();

    let r = tokio::time::timeout(Duration::from_secs(10), served_rx).await;
    let _ = std::fs::remove_dir_all(&home);
    srv.abort();
    drop(read_half);
    drop(handle);
    let served = r
        .expect("serve_channel did not end within 10 s of the connection dropping (#54: leaked task)")
        .expect("served sender dropped without a result");
    assert!(served.bytes_out > 0, "{served:?}");
}
