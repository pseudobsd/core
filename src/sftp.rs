//! Portable SFTP backend (ITEM-025 #25.2): a `russh_sftp::server::Handler`
//! over `std::fs`, serving SFTP v3 as chosen in docs/sftp.md
//! ("Request set", "Path root", "Permission model").
//!
//! Nothing here is PS5-specific (std + russh-sftp), so the module is
//! `#[path]`-included in host-tests and tested over an in-memory stream.
//! It does not log: byte counts and klog lines belong to the caller.
//!
//! `serve_channel` (#25.4) is the channel bridge: it serves one russh session
//! channel that asked for the `sftp` subsystem, per docs/sftp.md
//! "The window rule".
//!
//! Blocking I/O: psshd runs tokio `current_thread`, so each `std::fs` call
//! blocks every session while it runs. Every call is one bounded operation
//! (at most `MAX_READ_LEN` bytes, or one `READDIR_BATCH`-entry batch), so the
//! backend calls `std::fs` directly (no `spawn_blocking`).

use std::collections::HashMap;
use std::future::Future;
use std::fs::{self, DirBuilder, File, FileTimes, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use russh::{Channel, ChannelId, ChannelMsg};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

use russh_sftp::protocol::{
    Attrs, Data, File as SftpFile, FileAttributes, Handle, Name, OpenFlags, Status, StatusCode,
    Version,
};
use russh_sftp::server::{Handler, StatusReply};

/// Largest read reply, OpenSSH's own cap (SFTP_MAX_MSG_LENGTH - 1024).
pub const MAX_READ_LEN: u32 = 261_120;

/// Directory entries per `readdir` reply (keeps a reply far under 256 KiB).
pub const READDIR_BATCH: usize = 128;

/// Open handles (files and directories) per session.
pub const MAX_HANDLES: usize = 256;

/// Create mode for a file opened with CREATE and no permissions attribute.
const DEFAULT_FILE_MODE: u32 = 0o644;

/// Create mode for a directory made with no permissions attribute.
const DEFAULT_DIR_MODE: u32 = 0o755;

enum Entry {
    File(File),
    Dir(fs::ReadDir),
}

/// One SFTP session's state: the home directory (base for relative paths and
/// the client's `realpath(".")`) and the open handles.
pub struct SftpBackend {
    home: PathBuf,
    handles: HashMap<String, Entry>,
    next_handle: u64,
}

impl SftpBackend {
    /// `home`: the directory relative paths resolve against (psshd passes
    /// `exec::CHILD_HOME`; tests pass a temp dir).
    pub fn new(home: impl Into<PathBuf>) -> Self {
        SftpBackend {
            home: home.into(),
            handles: HashMap::new(),
            next_handle: 0,
        }
    }

    /// Absolute paths are used as given; relative ones resolve against home.
    fn resolve(&self, path: &str) -> PathBuf {
        if path.is_empty() {
            return self.home.clone();
        }
        let p = Path::new(path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.home.join(p)
        }
    }

    fn add_handle(&mut self, entry: Entry) -> Result<String, StatusReply> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(StatusCode::Failure.with_message("too many open handles"));
        }
        self.next_handle += 1;
        let name = self.next_handle.to_string();
        self.handles.insert(name.clone(), entry);
        Ok(name)
    }

    fn file(&self, handle: &str) -> Result<&File, StatusReply> {
        match self.handles.get(handle) {
            Some(Entry::File(f)) => Ok(f),
            _ => Err(StatusCode::Failure.with_message("bad handle")),
        }
    }
}

/// Map an I/O error to an SFTP status (docs/sftp.md "Error mapping").
pub fn map_io_error(e: &io::Error) -> StatusReply {
    match e.kind() {
        io::ErrorKind::NotFound => StatusCode::NoSuchFile.with_message(e.to_string()),
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied.with_message(e.to_string()),
        _ => StatusCode::Failure.with_message(e.to_string()),
    }
}

fn ok(id: u32) -> Status {
    Status {
        id,
        status_code: StatusCode::Ok,
        error_message: "Ok".to_string(),
        language_tag: "en-US".to_string(),
    }
}

/// Apply the size / permissions / times of `attrs` to an open file. uid and
/// gid are ignored (no chown).
fn apply_to_file(f: &File, attrs: &FileAttributes) -> io::Result<()> {
    if let Some(size) = attrs.size {
        f.set_len(size)?;
    }
    if let Some(mode) = attrs.permissions {
        f.set_permissions(fs::Permissions::from_mode(mode & 0o7777))?;
    }
    if attrs.atime.is_some() || attrs.mtime.is_some() {
        let mut times = FileTimes::new();
        if let Some(a) = attrs.atime {
            times = times.set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(a)));
        }
        if let Some(m) = attrs.mtime {
            times = times.set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(m)));
        }
        f.set_times(times)?;
    }
    Ok(())
}

impl Handler for SftpBackend {
    type Error = StatusReply;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported.into()
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        // Version 3, no extensions (OpenSSH stays at 32 KiB transfers).
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let path = self.resolve(&filename);
        let mut opts: OpenOptions = pflags.into();
        opts.mode(attrs.permissions.map_or(DEFAULT_FILE_MODE, |m| m & 0o7777));
        let file = opts.open(&path).map_err(|e| map_io_error(&e))?;
        let handle = self.add_handle(Entry::File(file))?;
        Ok(Handle { id, handle })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        match self.handles.remove(&handle) {
            Some(_) => Ok(ok(id)),
            None => Err(StatusCode::Failure.with_message("bad handle")),
        }
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let f = self.file(&handle)?;
        let mut buf = vec![0u8; len.min(MAX_READ_LEN) as usize];
        let mut got = 0;
        while got < buf.len() {
            match f.read_at(&mut buf[got..], offset + got as u64) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(map_io_error(&e)),
            }
        }
        if got == 0 && !buf.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        buf.truncate(got);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let f = self.file(&handle)?;
        f.write_all_at(&data, offset).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn lstat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let md = fs::symlink_metadata(self.resolve(&path)).map_err(|e| map_io_error(&e))?;
        Ok(Attrs { id, attrs: FileAttributes::from(&md) })
    }

    async fn fstat(&mut self, id: u32, handle: String) -> Result<Attrs, Self::Error> {
        let md = self.file(&handle)?.metadata().map_err(|e| map_io_error(&e))?;
        Ok(Attrs { id, attrs: FileAttributes::from(&md) })
    }

    async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Self::Error> {
        let md = fs::metadata(self.resolve(&path)).map_err(|e| map_io_error(&e))?;
        Ok(Attrs { id, attrs: FileAttributes::from(&md) })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let path = self.resolve(&path);
        // A plain read-only open serves permissions and times (owner) and
        // works on directories; set_len needs write access.
        let f = match attrs.size {
            Some(_) => OpenOptions::new().write(true).open(&path),
            None => File::open(&path),
        }
        .map_err(|e| map_io_error(&e))?;
        apply_to_file(&f, &attrs).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let f = self.file(&handle)?;
        apply_to_file(f, &attrs).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        let rd = fs::read_dir(self.resolve(&path)).map_err(|e| map_io_error(&e))?;
        let handle = self.add_handle(Entry::Dir(rd))?;
        Ok(Handle { id, handle })
    }

    async fn readdir(&mut self, id: u32, handle: String) -> Result<Name, Self::Error> {
        let rd = match self.handles.get_mut(&handle) {
            Some(Entry::Dir(rd)) => rd,
            _ => return Err(StatusCode::Failure.with_message("bad handle")),
        };
        let mut files = Vec::new();
        while files.len() < READDIR_BATCH {
            let Some(next) = rd.next() else { break };
            let Ok(ent) = next else { continue };
            // DirEntry::metadata does not follow symlinks.
            let Ok(md) = ent.metadata() else { continue };
            files.push(SftpFile::new(
                ent.file_name().to_string_lossy().into_owned(),
                FileAttributes::from(&md),
            ));
        }
        if files.is_empty() {
            return Err(StatusCode::Eof.into());
        }
        Ok(Name { id, files })
    }

    async fn remove(&mut self, id: u32, filename: String) -> Result<Status, Self::Error> {
        fs::remove_file(self.resolve(&filename)).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        DirBuilder::new()
            .mode(attrs.permissions.map_or(DEFAULT_DIR_MODE, |m| m & 0o7777))
            .create(self.resolve(&path))
            .map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn rmdir(&mut self, id: u32, path: String) -> Result<Status, Self::Error> {
        fs::remove_dir(self.resolve(&path)).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let real = fs::canonicalize(self.resolve(&path)).map_err(|e| map_io_error(&e))?;
        let name = real.to_string_lossy().into_owned();
        Ok(Name { id, files: vec![SftpFile::dummy(name)] })
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: String,
        newpath: String,
    ) -> Result<Status, Self::Error> {
        let (old, new) = (self.resolve(&oldpath), self.resolve(&newpath));
        // SFTP v3 rename does not overwrite (OpenSSH's server refuses too).
        if fs::symlink_metadata(&new).is_ok() {
            return Err(StatusCode::Failure.with_message("destination exists"));
        }
        fs::rename(&old, &new).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    // The two wire strings arrive in OpenSSH's order, the reverse of the
    // draft's: target first, then the link to create (OpenSSH PROTOCOL
    // section 4.1; `sftp` 10.3 checked 2026-12-08, #171). russh-sftp names
    // them in the draft's order, so its `linkpath` is our target.
    async fn symlink(
        &mut self,
        id: u32,
        linkpath: String,
        targetpath: String,
    ) -> Result<Status, Self::Error> {
        let (target, link) = (linkpath, targetpath);
        // The target is stored as sent: a relative one stays relative to the
        // link's own directory, so it must not go through `resolve`.
        std::os::unix::fs::symlink(&target, self.resolve(&link)).map_err(|e| map_io_error(&e))?;
        Ok(ok(id))
    }

    // readlink and extended stay at the trait default: OpUnsupported.
}

/// Buffer between the channel reader and the SFTP loop (docs/sftp.md
/// "The window rule" step 1): far above the about 2 MiB of write requests
/// OpenSSH keeps in flight, so the reader never waits on it in practice.
pub const CHANNEL_BUFFER: usize = 8 * 1024 * 1024;

/// What one served SFTP channel moved, for the caller's klog close line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Served {
    /// SFTP bytes the client sent (channel data received).
    pub bytes_in: u64,
    /// SFTP bytes sent to the client (channel data written).
    pub bytes_out: u64,
}

/// The SFTP loop's write side: the channel's window-aware writer, counting
/// the bytes written and firing `done` when dropped (the SFTP loop drops
/// its stream once it has answered everything and read EOF).
struct CountingWriter {
    inner: Pin<Box<dyn AsyncWrite + Send>>,
    count: Arc<AtomicU64>,
    done: Option<oneshot::Sender<()>>,
    /// Resolves when the connection is gone (#54): russh's `ChannelTx` waits
    /// for window with nothing to wake it once the session is dropped, so
    /// a pending write or shutdown ends with BrokenPipe on this instead.
    gone: Pin<Box<dyn Future<Output = ()> + Send>>,
    /// Set once `gone` resolved; a finished future is never polled again.
    gone_seen: bool,
}

impl CountingWriter {
    fn is_gone(&mut self, cx: &mut Context<'_>) -> bool {
        if !self.gone_seen && self.gone.as_mut().poll(cx).is_ready() {
            self.gone_seen = true;
        }
        self.gone_seen
    }
}

fn broken() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "connection gone")
}

impl AsyncWrite for CountingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let r = self.inner.as_mut().poll_write(cx, buf);
        match &r {
            Poll::Ready(Ok(n)) => {
                self.count.fetch_add(*n as u64, AtomicOrdering::Relaxed);
            }
            Poll::Pending => {
                if self.is_gone(cx) {
                    return Poll::Ready(Err(broken()));
                }
            }
            _ => {}
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let r = self.inner.as_mut().poll_shutdown(cx);
        if r.is_pending() && self.is_gone(cx) {
            return Poll::Ready(Err(broken()));
        }
        r
    }
}

impl Drop for CountingWriter {
    fn drop(&mut self) {
        if let Some(done) = self.done.take() {
            let _ = done.send(());
        }
    }
}

/// Serve SFTP on `channel` until the client's EOF or close (or the
/// connection drops), then end the channel: exit status 0, EOF, close.
/// Returns the byte counts. The caller has already answered the subsystem
/// request with success and runs this in its own task.
///
/// docs/sftp.md "The window rule": this task owns `channel` and
/// drains every message from it at once, writing the data into a
/// `CHANNEL_BUFFER`-byte in-memory pipe the SFTP loop reads, so russh's
/// per-channel queue never fills and its session loop always gets to the
/// client's WINDOW_ADJUST. Replies go out through `Channel::make_writer`,
/// which waits only for the client's window. Not `into_stream`: that reads
/// the channel only when the SFTP loop reads, i.e. between replies.
pub async fn serve_channel<S>(channel: Channel<S>, home: impl Into<PathBuf>) -> Served
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
{
    serve_channel_traced(channel, home, |_| {}).await
}

/// `serve_channel` with a trace hook: `trace` gets one short line when the
/// task starts, for each of the first `TRACE_MSGS` channel messages (kind and
/// length), and when the drain loop ends (why). psshd passes klog (#53).
pub async fn serve_channel_traced<S, T>(
    mut channel: Channel<S>,
    home: impl Into<PathBuf>,
    trace: T,
) -> Served
where
    S: From<(ChannelId, ChannelMsg)> + Send + Sync + 'static,
    T: Fn(&str) + Send + 'static,
{
    trace("task start");
    let (mut to_sftp, sftp_in) = tokio::io::duplex(CHANNEL_BUFFER);
    let bytes_out = Arc::new(AtomicU64::new(0));
    let (done_tx, done_rx) = oneshot::channel::<()>();
    let (gone_tx, mut gone_rx) = tokio::sync::watch::channel(false);
    let writer = CountingWriter {
        gone: Box::pin(async move {
            let _ = gone_rx.wait_for(|g| *g).await;
        }),
        gone_seen: false,
        inner: Box::pin(channel.make_writer()),
        count: Arc::clone(&bytes_out),
        done: Some(done_tx),
    };
    // Spawns the SFTP loop and returns at once.
    russh_sftp::server::run(tokio::io::join(sftp_in, writer), SftpBackend::new(home)).await;

    trace("loop spawned");
    let mut bytes_in: u64 = 0;
    let mut seen: u32 = 0;
    let end = loop {
        let Some(msg) = channel.wait().await else {
            break "queue closed";
        };
        if seen < TRACE_MSGS {
            seen += 1;
            let len = match &msg {
                ChannelMsg::Data { data } => data.len(),
                _ => 0,
            };
            trace(&format!("msg {} {} len={}", seen, msg_kind(&msg), len));
        }
        match msg {
            ChannelMsg::Data { data } => {
                bytes_in += data.len() as u64;
                if to_sftp.write_all(&data).await.is_err() {
                    // The SFTP loop is gone; nothing left to feed.
                    break "sftp loop gone";
                }
            }
            ChannelMsg::Eof => break "eof",
            ChannelMsg::Close => break "close",
            _ => {}
        }
    };
    trace(&format!("drain end: {} bytes_in={}", end, bytes_in));
    // EOF to the SFTP loop: it answers what is already queued, reads EOF,
    // ends and drops its stream, which fires `done`.
    drop(to_sftp);
    let mut done_rx = done_rx;
    let mut done = false;
    if end != "queue closed" {
        // After an EOF or close the loop still answers what is queued, so
        // the window may open for it; but if the connection drops first
        // (the queue closes) while a reply waits for window, nothing else
        // would end that wait (#54), so keep watching the channel.
        loop {
            tokio::select! {
                _ = &mut done_rx => {
                    done = true;
                    break;
                }
                m = channel.wait() => {
                    if m.is_none() {
                        break;
                    }
                }
            }
        }
    }
    if !done {
        // The connection is gone: a reply waiting for window that will
        // never open fails with BrokenPipe, so the SFTP loop can finish.
        let _ = gone_tx.send(true);
        let _ = done_rx.await;
    }
    // zsshd's order (docs/sftp.md "End of session"). After a
    // client close or a dropped connection these fail; nothing to do then.
    let _ = channel.exit_status(0).await;
    let _ = channel.eof().await;
    let _ = channel.close().await;
    Served {
        bytes_in,
        bytes_out: bytes_out.load(AtomicOrdering::Relaxed),
    }
}

/// How many channel messages `serve_channel_traced` reports one by one.
/// ITEM-053 row 53.3 bounds the WHOLE per-channel trace at 8 lines: "task
/// start" + "loop spawned" + "drain end" are 3 fixed lines, so this stays at
/// 5 (orchestrator, 2026-12-02 10:39 PST -- 8 would total 11).
const TRACE_MSGS: u32 = 5;

/// A short name for a channel message, for the trace.
fn msg_kind(msg: &ChannelMsg) -> &'static str {
    match msg {
        ChannelMsg::Data { .. } => "data",
        ChannelMsg::ExtendedData { .. } => "extended-data",
        ChannelMsg::Eof => "eof",
        ChannelMsg::Close => "close",
        ChannelMsg::RequestSubsystem { .. } => "subsystem",
        ChannelMsg::WindowAdjusted { .. } => "window-adjusted",
        ChannelMsg::Success => "success",
        ChannelMsg::Failure => "failure",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh_sftp::client::error::Error as ClientError;
    use russh_sftp::client::SftpSession;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};

    static N: AtomicU32 = AtomicU32::new(0);

    /// A fresh temp directory, removed on drop.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new() -> Tmp {
            let p = std::env::temp_dir().join(format!(
                "psshd-sftp-test-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            fs::create_dir_all(&p).unwrap();
            // Canonical, so realpath comparisons survive a symlinked temp root.
            Tmp(fs::canonicalize(&p).unwrap())
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Backend on one end of an in-memory stream, client on the other.
    async fn session(home: &Path) -> SftpSession {
        let (server_end, client_end) = duplex(64 * 1024);
        russh_sftp::server::run(server_end, SftpBackend::new(home)).await;
        SftpSession::new(client_end).await.unwrap()
    }

    fn sha(data: &[u8]) -> Vec<u8> {
        Sha256::digest(data).to_vec()
    }

    /// Create (or truncate) `path` and write `data` through the client.
    async fn put(sftp: &SftpSession, path: impl Into<String>, data: &[u8]) {
        let mut f = sftp.create(path).await.unwrap();
        f.write_all(data).await.unwrap();
        f.shutdown().await.unwrap();
    }

    fn status_of(e: ClientError) -> StatusCode {
        match e {
            ClientError::Status(s) => s.status_code,
            other => panic!("expected a status error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn large_file_put_and_get_match_sha256() {
        let tmp = Tmp::new();
        let sftp = session(&tmp.0).await;
        // 1.5 MiB + 7 bytes of a non-repeating-looking pattern.
        let data: Vec<u8> = (0..(3 * 512 * 1024 + 7) as u64)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let path = tmp.0.join("big.bin").to_string_lossy().into_owned();

        let mut f = sftp.create(path.clone()).await.unwrap();
        f.write_all(&data).await.unwrap();
        f.shutdown().await.unwrap();
        drop(f);

        // The bytes on disk are the bytes sent.
        assert_eq!(sha(&fs::read(&path).unwrap()), sha(&data));

        // And the bytes read back through the protocol are the bytes on disk.
        let mut got = Vec::new();
        let mut f = sftp.open(path.clone()).await.unwrap();
        f.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), data.len());
        assert_eq!(sha(&got), sha(&data));

        assert_eq!(sftp.metadata(path).await.unwrap().len(), data.len() as u64);
    }

    #[tokio::test]
    async fn list_mkdir_rename_remove_rmdir_stat() {
        let tmp = Tmp::new();
        let sftp = session(&tmp.0).await;
        let p = |s: &str| tmp.0.join(s).to_string_lossy().into_owned();

        sftp.create_dir(p("d")).await.unwrap();
        assert!(fs::metadata(p("d")).unwrap().is_dir());
        assert!(sftp.metadata(p("d")).await.unwrap().is_dir());

        put(&sftp, p("d/a.txt"), b"hello").await;
        put(&sftp, p("d/b.txt"), b"x").await;
        let mut names: Vec<String> = sftp
            .read_dir(p("d"))
            .await
            .unwrap()
            .map(|e| e.file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["a.txt", "b.txt"]);

        let md = sftp.metadata(p("d/a.txt")).await.unwrap();
        assert_eq!(md.len(), 5);
        assert!(!md.is_dir());

        sftp.rename(p("d/a.txt"), p("d/c.txt")).await.unwrap();
        assert!(!Path::new(&p("d/a.txt")).exists());
        assert_eq!(fs::read(p("d/c.txt")).unwrap(), b"hello");

        // Rename does not overwrite an existing destination.
        let e = sftp.rename(p("d/c.txt"), p("d/b.txt")).await.unwrap_err();
        assert_eq!(status_of(e), StatusCode::Failure);
        assert_eq!(fs::read(p("d/b.txt")).unwrap(), b"x");

        // rmdir of a non-empty directory fails; remove then rmdir succeeds.
        assert!(sftp.remove_dir(p("d")).await.is_err());
        sftp.remove_file(p("d/b.txt")).await.unwrap();
        sftp.remove_file(p("d/c.txt")).await.unwrap();
        sftp.remove_dir(p("d")).await.unwrap();
        assert!(!Path::new(&p("d")).exists());
    }

    #[tokio::test]
    async fn missing_path_is_no_such_file() {
        let tmp = Tmp::new();
        let sftp = session(&tmp.0).await;
        let missing = tmp.0.join("nope").to_string_lossy().into_owned();
        assert_eq!(
            status_of(sftp.metadata(missing.clone()).await.unwrap_err()),
            StatusCode::NoSuchFile
        );
        assert_eq!(
            status_of(sftp.open(missing.clone()).await.err().unwrap()),
            StatusCode::NoSuchFile
        );
        assert_eq!(
            status_of(sftp.remove_file(missing.clone()).await.unwrap_err()),
            StatusCode::NoSuchFile
        );
        assert_eq!(
            status_of(sftp.canonicalize(missing).await.unwrap_err()),
            StatusCode::NoSuchFile
        );
    }

    #[tokio::test]
    async fn relative_paths_resolve_against_home() {
        let tmp = Tmp::new();
        let sftp = session(&tmp.0).await;
        assert_eq!(
            sftp.canonicalize(".").await.unwrap(),
            tmp.0.to_string_lossy()
        );
        put(&sftp, "rel.txt", b"abc").await;
        assert_eq!(fs::read(tmp.0.join("rel.txt")).unwrap(), b"abc");
    }

    #[tokio::test]
    async fn readdir_batches_and_unsupported_requests() {
        let tmp = Tmp::new();
        let sftp = session(&tmp.0).await;
        let n = READDIR_BATCH * 2 + 5;
        for i in 0..n {
            fs::write(tmp.0.join(format!("f{i}")), b"").unwrap();
        }
        let entries = sftp.read_dir(tmp.0.to_string_lossy().into_owned()).await.unwrap();
        assert_eq!(entries.count(), n);

        // OpenSSH's wire order: the target first (see `symlink`).
        let link = tmp.0.join("l").to_string_lossy().into_owned();
        sftp.symlink("f0".to_string(), link.clone()).await.unwrap();
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("f0"));
        // An existing name is refused, not replaced.
        assert_eq!(
            status_of(sftp.symlink("f1".to_string(), link.clone()).await.unwrap_err()),
            StatusCode::Failure
        );
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("f0"));
        assert_eq!(
            status_of(sftp.read_link(link).await.unwrap_err()),
            StatusCode::OpUnsupported
        );
    }

    #[tokio::test]
    async fn handle_limit_and_bad_handle() {
        let tmp = Tmp::new();
        fs::write(tmp.0.join("f"), b"x").unwrap();
        let mut be = SftpBackend::new(&tmp.0);
        for _ in 0..MAX_HANDLES {
            be.open(1, "f".into(), OpenFlags::READ, FileAttributes::empty())
                .await
                .unwrap();
        }
        let e = be
            .open(1, "f".into(), OpenFlags::READ, FileAttributes::empty())
            .await
            .unwrap_err();
        assert_eq!(e.status_code, StatusCode::Failure);
        let e = be.close(2, "no-such".into()).await.unwrap_err();
        assert_eq!(e.status_code, StatusCode::Failure);
    }
}
