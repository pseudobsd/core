// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The probe wire format, shared by `forkd-probe` and `forkd-client`.
//!
//! Client -> server, one request per connection:
//!   `sendmsg` with a byte payload (argv serialized as a u32 count then
//!   per-arg u32 length + bytes) and exactly three fds in an SCM_RIGHTS
//!   control message, in order: stdin (read end), stdout (write end),
//!   stderr (write end).
//!
//! Server -> client, two newline-terminated text lines:
//!   `STARTED <pid>`        sent right after the fork (the client kills a
//!                          `spin` child by this pid).
//!   `DONE pid=<pid> wait=0x<hex> byte=<none|N>`   sent after reap + the
//!                          status pipe is read; `byte=none` means the
//!                          child died without writing its status byte
//!                          (crash or kill).
//!
//! The status byte is the applet's exit code written by the child to a
//! status pipe the server made before the fork, immediately before
//! `_exit`. A forked SIGSEGV reaps as raw `0x0` with no byte (probe 1),
//! which is exactly the crash-vs-exit-0 distinction 64.5 verifies.
//!
//! The paths are the console paths (the host build never touches them).

use std::ffi::c_int;
use std::io;

/// The AF_UNIX path socket the probe server binds and the client dials.
pub const SOCK_PATH: &str = "/data/psshd/forkd-probe.sock";
/// The probe result file, written by `forkd-client`, read back over zsshd.
pub const RESULT_PATH: &str = "/data/psshd/forkd-probe-result.txt";
/// The client's mode file (`handoff`, `ratchet N`, `crash`).
pub const MODE_PATH: &str = "/data/psshd/forkd-probe.mode";
/// The server's pid file, written at startup so the live runner can kill
/// the (forever-looping) server at cleanup time.
pub const PID_PATH: &str = "/data/psshd/forkd-probe.pid";
/// The server's startup/file log (klog on 3232 streams 0 bytes, #62): one
/// line per startup step, bind error, and fork thread count, read back
/// over zsshd.
pub const SERVER_LOG: &str = "/data/psshd/forkd-probe-server.log";

/// A decoded command status, mirroring the shape of
/// `psshd::platform::process::ExitStatus` closely enough for the probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Exited(u8),
    Signaled(i32),
    Crashed,
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Status::Exited(n) => write!(f, "Exited({n})"),
            Status::Signaled(s) => write!(f, "Signaled({s})"),
            Status::Crashed => write!(f, "Crashed"),
        }
    }
}

/// Decode a raw `waitpid` status plus the status byte into a `Status`.
/// The status byte is authoritative when present; its absence means the
/// child did not reach the byte write (crash or kill), so the raw wait
/// status tells the rest, with the console's raw-0 crash quirk folded in.
pub fn decode_status(raw: c_int, byte: Option<u8>) -> Status {
    if let Some(b) = byte {
        return Status::Exited(b);
    }
    if raw == 0 {
        // Uncaught SIGSEGV reaps as raw 0 (probe 1): the Syscore
        // coredump-and-reap shape.
        return Status::Crashed;
    }
    let low = raw & 0x7f;
    if low == 0 {
        // WIFEXITED with a non-zero code, but no status byte: report the
        // code rather than lie.
        return Status::Exited(((raw >> 8) & 0xff) as u8);
    }
    if low != 0x7f {
        return Status::Signaled(low);
    }
    Status::Crashed
}

/// Serialize argv as a u32 count then per-arg u32 length + bytes.
pub fn serialize_argv(argv: &[String]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&(argv.len() as u32).to_le_bytes());
    for a in argv {
        let b = a.as_bytes();
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    }
    out
}

/// Inverse of [`serialize_argv`]. Errors on a truncated or overlong frame.
// The only failure is "malformed frame", so there is no payload for an error type to carry.
#[allow(clippy::result_unit_err)]
pub fn deserialize_argv(mut buf: &[u8]) -> Result<Vec<String>, ()> {
    let count = read_u32(&mut buf)? as usize;
    if count > 256 {
        return Err(());
    }
    let mut v = Vec::with_capacity(count);
    for _ in 0..count {
        let n = read_u32(&mut buf)? as usize;
        let b = buf.get(..n).ok_or(())?;
        buf = &buf[n..];
        v.push(String::from_utf8_lossy(b).into_owned());
    }
    if !buf.is_empty() {
        return Err(());
    }
    Ok(v)
}

fn read_u32(buf: &mut &[u8]) -> Result<u32, ()> {
    let b = buf.get(..4).ok_or(())?;
    *buf = &buf[4..];
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// How many control bytes one cmsg header occupies (aligned).
fn cmsg_header_len() -> usize {
    unsafe { libc::CMSG_LEN(0) as usize }
}

/// Send `argv` plus `fds` (three of them) over `fd` by SCM_RIGHTS.
pub fn send_request(fd: c_int, argv: &[String], fds: [c_int; 3]) -> io::Result<()> {
    let payload = serialize_argv(argv);
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut std::ffi::c_void,
        iov_len: payload.len(),
    };

    let cspace = unsafe { libc::CMSG_SPACE((3 * std::mem::size_of::<c_int>()) as libc::c_uint) }
        as usize;
    let mut cbuf = vec![0u8; cspace];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut std::ffi::c_void;
    msg.msg_controllen = cspace as libc::socklen_t;

    // SAFETY: CMSG_FIRSTHDR reads msg_control/msg_controllen, which we
    // just set to a live buffer of cspace bytes.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if cmsg.is_null() {
        return Err(io::Error::other("CMSG_FIRSTHDR: no space"));
    }
    // SAFETY: cmsg points into cbuf (cspace bytes, at least one header).
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len =
            libc::CMSG_LEN((3 * std::mem::size_of::<c_int>()) as libc::c_uint) as libc::socklen_t;
        let data = libc::CMSG_DATA(cmsg) as *mut c_int;
        std::ptr::copy_nonoverlapping(fds.as_ptr(), data, 3);
        msg.msg_controllen = (*cmsg).cmsg_len;
    }

    // SAFETY: iov/cbuf are live through the call; msg is fully populated.
    let n = unsafe { libc::sendmsg(fd, &msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receive argv plus three fds over `fd`. Errors if fewer than three fds
/// arrive (the one thing 64.3 records if SCM_RIGHTS does not work).
pub fn recv_request(fd: c_int) -> io::Result<(Vec<String>, [c_int; 3])> {
    let mut payload = [0u8; 8192];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr() as *mut std::ffi::c_void,
        iov_len: payload.len(),
    };

    let cspace = unsafe { libc::CMSG_SPACE((3 * std::mem::size_of::<c_int>()) as libc::c_uint) }
        as usize;
    let mut cbuf = vec![0u8; cspace];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut std::ffi::c_void;
    msg.msg_controllen = cspace as libc::socklen_t;

    // SAFETY: msg is fully populated; iov/cbuf are live through the call.
    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let argv = deserialize_argv(&payload[..n as usize])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad argv frame"))?;

    let mut fds = [-1i32; 3];
    let mut got = 0usize;
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    while !cmsg.is_null() {
        // SAFETY: cmsg walks msg_control/msg_controllen within cbuf.
        let (level, ctype, clen) = unsafe { ((*cmsg).cmsg_level, (*cmsg).cmsg_type, (*cmsg).cmsg_len) };
        if level == libc::SOL_SOCKET && ctype == libc::SCM_RIGHTS {
            let ndata = clen as usize - cmsg_header_len();
            let nfds = ndata / std::mem::size_of::<c_int>();
            let data = unsafe { libc::CMSG_DATA(cmsg) as *const c_int };
            for (i, slot) in fds.iter_mut().enumerate().take(nfds.min(3)) {
                *slot = unsafe { *data.add(i) };
            }
            got = nfds;
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(&msg, cmsg) };
    }
    if got < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 3 fds by SCM_RIGHTS, got {got}"),
        ));
    }
    Ok((argv, fds))
}

/// Build a `sockaddr_un` for `path`, mirroring Rust std's own
/// `sockaddr_un` (sun_family + path bytes, `sun_len` left zeroed so the
/// kernel uses the passed length). The returned length includes the NUL.
pub fn sockaddr_un(path: &str) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in socket path"));
    }
    if bytes.len() >= addr.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "socket path too long"));
    }
    // SAFETY: bytes fits in sun_path (checked above); zeroed buffer is
    // already NUL-terminated.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), addr.sun_path.as_mut_ptr() as *mut u8, bytes.len());
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    Ok((addr, len as libc::socklen_t))
}

/// Bind an AF_UNIX stream listener at `path`, removing a stale socket
/// first, then listen. Returns the raw fd.
pub fn bind_listen(path: &str) -> io::Result<c_int> {
    let (addr, alen) = sockaddr_un(path)?;
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _ = std::fs::remove_file(path);
    let r = unsafe { libc::bind(fd, &addr as *const libc::sockaddr_un as *const libc::sockaddr, alen) };
    if r < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    if unsafe { libc::listen(fd, 16) } < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

/// Connect an AF_UNIX stream socket to `path`. Returns the raw fd.
pub fn connect_sock(path: &str) -> io::Result<c_int> {
    let (addr, alen) = sockaddr_un(path)?;
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let r = unsafe { libc::connect(fd, &addr as *const libc::sockaddr_un as *const libc::sockaddr, alen) };
    if r < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

/// Write a line (payload + `\n`) to `fd`.
pub fn write_line(fd: c_int, line: &str) {
    let mut buf = line.as_bytes().to_vec();
    buf.push(b'\n');
    // SAFETY: buf is live for the call.
    let _ = unsafe { libc::write(fd, buf.as_ptr() as *const _, buf.len()) };
}

/// Read one newline-terminated line from `fd` (best-effort; the probe's
/// messages are short). Returns the line without the newline, or what was
/// read if the peer closed first.
pub fn read_line(fd: c_int) -> String {
    let mut out = Vec::new();
    let mut one = [0u8; 1];
    loop {
        // SAFETY: one is live for the call.
        let n = unsafe { libc::read(fd, one.as_mut_ptr() as *mut _, 1) };
        if n <= 0 {
            break;
        }
        if one[0] == b'\n' {
            break;
        }
        out.push(one[0]);
        if out.len() >= 4096 {
            break;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Read `fd` to EOF into a byte string (the client drains the stdout and
/// stderr pipes this way).
pub fn read_all(fd: c_int) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: buf is live for the call.
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn argv_round_trips() {
        let argv = vec!["sh".to_string(), "-c".to_string(), "echo hi".to_string()];
        let enc = serialize_argv(&argv);
        assert_eq!(deserialize_argv(&enc).unwrap(), argv);
        let empty: Vec<String> = vec![];
        assert_eq!(deserialize_argv(&serialize_argv(&empty)).unwrap(), empty);
    }

    #[test]
    fn argv_rejects_truncation() {
        let enc = serialize_argv(&["a".to_string(), "bb".to_string()]);
        assert!(deserialize_argv(&enc[..enc.len() - 1]).is_err());
        assert!(deserialize_argv(&[]).is_err());
    }

    #[test]
    fn status_byte_wins_when_present() {
        assert_eq!(decode_status(0x80, Some(0)), Status::Exited(0));
        assert_eq!(decode_status(0x780, Some(7)), Status::Exited(7));
        assert_eq!(decode_status(0, Some(0)), Status::Exited(0));
    }

    #[test]
    fn no_byte_crash_and_kill() {
        assert_eq!(decode_status(0, None), Status::Crashed);
        assert_eq!(decode_status(9, None), Status::Signaled(9));
        assert_eq!(decode_status(0x100, None), Status::Exited(1));
    }
}
