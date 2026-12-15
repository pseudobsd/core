// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! PTY runtime shim, `ioctl` half (slave side) -- #132.2.
//!
//! **Written from behaviour / observed API contract** (the #125 relicense
//! cut-out, `docs/planning/todo/ITEM-125.md` Context, same basis
//! `super`'s own module doc states for the termios half): nothing here
//! is ported from `ps5-std-rt` or the pinned SDK's own libc sources,
//! both GPL. Sources for this module's shape: `docs/terminal.md`
//! "Emulated PTY (#107)" design (e) (the shim's `ioctl` symbol set: own
//! definition, special-case `TIOCGWINSZ`/`TIOCSWINSZ` plus the
//! `TIOCGPGRP` job-control class, forward everything else via the raw
//! syscall) and (f) (resize delivery: `SIGWINCH` to the child, and this
//! shim's own `TIOCGWINSZ` doing "a non-blocking drain of any pending
//! resize messages on the control descriptor immediately before
//! answering"); `src/ptyctl.rs` (#107.5) for the `WinsizeGet`/
//! `WinsizeReply`/`WinsizeSet`/`ResizeNotify` wire shapes; `super`
//! (#132.1) for the shared control-descriptor connection and its
//! request/reply plumbing, reused here rather than duplicated.
//!
//! **Shares one control descriptor with `super`** (`super::ffi::control`,
//! made `pub(crate)` by this row): termios and winsize requests are two
//! kinds of traffic on the SAME bidirectional descriptor (`docs/
//! terminal.md` design (a)/(b)), one conversation at a time under that
//! module's own `Mutex`, not a second connection.
//!
//! **Split, same shape as `super`.** The pure core below
//! ([`decide`]/[`classify`]'s terminal-fd-and-request decision,
//! [`core_get_winsize`]'s request/drain logic, [`core_set_winsize`]'s
//! round trip) is generic over `Read + Write` (or, for [`decide`], not
//! even that -- plain integers), so `host-tests/src/lib.rs` exercises it
//! against a real `UnixStream::pair()` loopback with no PS5 target and
//! no real SDK `libc` in the loop. The `ffi` submodule (gated
//! `target_vendor = "sie"`, same reasoning `super`'s module doc gives)
//! holds the actual `#[no_mangle] extern "C" fn ioctl` and the real
//! `libc::winsize`/ioctl-constant plumbing.
//!
//! **`TIOCGWINSZ` freshness without a background thread (design (f)).**
//! This process caches the last window size it knows ([`WINSIZE`] in the
//! `ffi` submodule, `Mutex<Option<(u32, u32)>>`). The very first call in
//! a session has nothing to drain yet (no `window-change` could have
//! happened before this process even started asking), so it sends one
//! blocking [`Message::WinsizeGet`] request -- the only time this shim
//! asks explicitly. Every call after that is answered from the cache,
//! refreshed first by a non-blocking read of whatever the real
//! `ioctl(TIOCGWINSZ)` wrapper already found waiting on the fd
//! (`ffi::nonblocking_prefill`) and decoded for any queued
//! [`Message::ResizeNotify`] pushes ([`core_get_winsize`]'s own loop).
//! No polling thread, no cache-invalidation timer: this repo's own rule
//! against spinning up a thread/runtime inside a process that may be a
//! forked child (`CLAUDE.md` "Child-process scheme", #65 D7) is exactly
//! why design (f) picked a lazy per-call drain over a background
//! updater.
//!
//! **Notifies ahead of a reply.** [`core_set_winsize`] reuses
//! [`super::control_request`] for the `TIOCSWINSZ` round trip, as `super`'s
//! termios round trips do. A `ResizeNotify` queued ahead of the reply is set
//! aside by `control_request` and left at the front of `recv_buf`, so it is
//! never misread as the reply and the next [`core_get_winsize`] still
//! applies it. [`core_get_winsize`] has its own loop for its first-ever
//! `WinsizeGet`. Not a narrow race: without #151 the app gets no SIGWINCH,
//! never asks for the size, and the notify waits on the fd until the next
//! request (live #146.3 run 2, 2026-12-07: vi's exit `tcsetattr` failed
//! `unexpected reply ResizeNotify` before this was fixed).
//!
//! **`ioctl`'s signature: fixed three arguments, not C-variadic.** The
//! real `ioctl(2)` is variadic (`libc::ioctl(fd: c_int, request: c_ulong,
//! ...) -> c_int`, confirmed in the pinned `libc` crate's
//! `unix/bsd/mod.rs`); stable Rust cannot *define* a C-variadic
//! `extern "C" fn` (only the unstable `c_variadic` feature can, which
//! the `c-scape` crate uses for its own libc-replacing `ioctl` --
//! **Checked**, a web search 2026-12-04 turned up its
//! `#![feature(c_variadic)]` crate-root gate). This crate enables no
//! unstable language feature today (**Checked**, grep of `src/lib.rs`/
//! `src/main.rs` for `feature(`), and adding one just for this row's
//! third argument is more than this `S`-sized row needs: every real
//! call site in this tree and in crossterm/termion (`docs/records/
//! emulated-pty-107.md`'s call table) passes exactly one pointer
//! argument, and on the System V x86-64 calling convention this target
//! uses, a variadic call site's fixed integer/pointer arguments land in
//! the same registers a fixed-arity callee reads them from -- the
//! variadic/non-variadic distinction only matters to a callee that
//! itself walks a C `va_list`, which this function never does.
//! **Inferred** from the SysV x86-64 ABI (stable, decades-old, not
//! something that could have shifted since training cutoff), confirmed
//! generically by a 2026-12-04 web search; **Not checked** against a
//! real call with a third argument on the actual console until #133.

use std::io::{self, Read, Write};

use crate::ptyctl::{self, Decoded, Message};

// ---------------------------------------------------------------------
// Pure core: request/reply plumbing, no libc, no I/O beyond `Read +
// Write`. Testable on the host with a real `UnixStream::pair()`.
// ---------------------------------------------------------------------

/// The shim's `ioctl(TIOCSWINSZ)`: push a new size to psshd and wait for
/// the ack, over the SAME control descriptor and request/reply helper
/// `super::core_tcsetattr` uses ([`super::control_request`]).
pub fn core_set_winsize<S: Read + Write>(
    stream: &mut S,
    recv_buf: &mut Vec<u8>,
    cols: u32,
    rows: u32,
) -> io::Result<()> {
    match super::control_request(stream, recv_buf, Message::WinsizeSet { cols, rows })? {
        Message::Ack => {
            // a notify kept ahead of this Ack is older than the size just
            // set; replaying it on the next TIOCGWINSZ would undo the set
            super::drop_leading_resize_notifies(recv_buf);
            Ok(())
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tiocswinsz: unexpected reply {other:?}"),
        )),
    }
}

/// The shim's `ioctl(TIOCGWINSZ)`: answer from `*cached` once it is
/// known, refreshing it first from whatever [`Message::ResizeNotify`]
/// pushes are already sitting in `recv_buf` (module doc: design (f)'s
/// "non-blocking drain... before answering" -- the actual non-blocking
/// read that fills `recv_buf` with those bytes is the FFI caller's own
/// job, not this function's; see `ffi::nonblocking_prefill` below).
///
/// `*cached` starts `None` (nothing has ever answered a winsize question
/// in this process). The very first call sends one blocking
/// [`Message::WinsizeGet`] request and loops reading `stream` until the
/// matching [`Message::WinsizeReply`] arrives -- a `ResizeNotify`
/// decoded while that request is still outstanding is a legitimate async
/// push (module doc's "Notifies ahead of a reply" paragraph), not the awaited reply:
/// it updates `*cached` and the loop keeps waiting for the real answer.
/// Every later call (`*cached` already `Some`) sends nothing and only
/// decodes whatever is already in `recv_buf`, returning as soon as there
/// is nothing left to decode -- this is the part that never blocks.
pub fn core_get_winsize<S: Read + Write>(
    stream: &mut S,
    recv_buf: &mut Vec<u8>,
    cached: &mut Option<(u32, u32)>,
) -> io::Result<(u32, u32)> {
    let mut waiting_for_reply = cached.is_none();
    if waiting_for_reply {
        let mut out = Vec::new();
        ptyctl::encode(Message::WinsizeGet, &mut out);
        stream.write_all(&out)?;
    }
    loop {
        match ptyctl::decode(recv_buf) {
            Decoded::Message(Message::ResizeNotify { cols, rows }, consumed) => {
                recv_buf.drain(..consumed);
                *cached = Some((cols, rows));
            }
            Decoded::Message(Message::WinsizeReply { cols, rows }, consumed) => {
                recv_buf.drain(..consumed);
                *cached = Some((cols, rows));
                waiting_for_reply = false;
            }
            Decoded::Incomplete => {
                if !waiting_for_reply {
                    // Nothing more to decode right now, and no request
                    // of our own is outstanding: this is the
                    // non-blocking case (`ffi::nonblocking_prefill`
                    // already fed in whatever was available), so stop
                    // here rather than reading for more.
                    return Ok(cached.expect("waiting_for_reply false implies cached is Some"));
                }
                let mut chunk = [0u8; 256];
                let n = stream.read(&mut chunk)?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "control descriptor closed mid-reply",
                    ));
                }
                recv_buf.extend_from_slice(&chunk[..n]);
            }
            Decoded::Message(other, consumed) => {
                recv_buf.drain(..consumed);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("tiocgwinsz: unexpected message {other:?}"),
                ));
            }
            Decoded::Error(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("garbled control-descriptor message: {e:?}"),
                ));
            }
        }
    }
}

/// What [`decide`] says to do with one `ioctl` call on a terminal fd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoctlAction {
    /// `TIOCGWINSZ`: answer from this process's cached window size.
    GetWinsize,
    /// `TIOCSWINSZ`: push a new window size to psshd.
    SetWinsize,
    /// The `TIOCGPGRP` class (`TIOCGPGRP`/`TIOCSPGRP`/`TIOCGSID`): no job
    /// control over this pipe-based transport, the same precedent
    /// `super`'s own `tcgetpgrp`/`tcsetpgrp`/`tcgetsid`/`tcsetsid` follow
    /// (design (e): "matching zarvox.org `ptyd`'s own precedent").
    NoJobControl,
    /// Everything else, on any fd: forwarded to the real kernel
    /// unchanged (design (e)/(d): "every other request, and every
    /// non-terminal fd").
    Forward,
}

/// `request`'s classification on a fd this shim already knows is a
/// terminal -- the raw FreeBSD ioctl request numbers, hardcoded rather
/// than read from `libc::TIOC*`: this function has to give the same
/// answer on the host (where `libc`'s constants are the host's own OS,
/// not FreeBSD/BSD) as on the PS5 target, which is exactly why `super`'s
/// own pure core never touches `libc` either. Values confirmed against
/// the `libc` crate (0.2.191)'s own `src/unix/bsd/freebsdlike/mod.rs`,
/// 2026-12-04: `TIOCGWINSZ = 0x40087468`, `TIOCSWINSZ = 0x80087467`,
/// `TIOCGPGRP = 0x40047477`, `TIOCSPGRP = 0x80047476`,
/// `TIOCGSID = 0x40047463`.
pub fn classify(request: u64) -> IoctlAction {
    const TIOCGWINSZ: u64 = 0x4008_7468;
    const TIOCSWINSZ: u64 = 0x8008_7467;
    const TIOCGPGRP: u64 = 0x4004_7477;
    const TIOCSPGRP: u64 = 0x8004_7476;
    const TIOCGSID: u64 = 0x4004_7463;
    match request {
        TIOCGWINSZ => IoctlAction::GetWinsize,
        TIOCSWINSZ => IoctlAction::SetWinsize,
        TIOCGPGRP | TIOCSPGRP | TIOCGSID => IoctlAction::NoJobControl,
        _ => IoctlAction::Forward,
    }
}

/// The shim's full `ioctl` decision for `fd`/`request`, given whether
/// this process has a terminal at all (`control_fd`, the same shape
/// [`super::is_terminal_fd`] takes: `None` when [`super::PTY_FD_ENV`]
/// was absent/unparsable, `Some` otherwise -- the actual fd number
/// inside `Some` does not matter to that function and does not matter
/// here either). Only a terminal fd's request is ever classified; every
/// other fd is unconditionally [`IoctlAction::Forward`] regardless of
/// `request` (design (e)/(d)'s "every other request, and every
/// non-terminal fd... forwarded unchanged" -- the row text this sub-item
/// quotes almost verbatim).
pub fn decide(fd: i32, control_fd: Option<i32>, request: u64) -> IoctlAction {
    if super::is_terminal_fd(fd, control_fd) {
        classify(request)
    } else {
        IoctlAction::Forward
    }
}

// ---------------------------------------------------------------------
// FFI: the actual `#[no_mangle] extern "C" fn ioctl`, gated to the PS5
// target for the same reason `super`'s own `ffi` submodule is -- the
// host build must not interpose its own libc's `ioctl` with this
// definition, and the host's `libc::winsize`/`TIOC*` shapes are its own
// OS's, not FreeBSD's.
// ---------------------------------------------------------------------

#[cfg(target_vendor = "sie")]
mod ffi {
    use super::{core_get_winsize, core_set_winsize, decide, IoctlAction};
    use crate::platform::pty::ffi::{control, log_control_error};
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::sync::{Mutex, OnceLock};

    /// FreeBSD's raw `ioctl` syscall number. **Checked** 2026-12-04
    /// against the pinned `PS5_PAYLOAD_SDK` v0.45's own
    /// `target/include/sys/syscall.h:62` (`#define SYS_ioctl 54`),
    /// per this item's own instruction to confirm this before writing
    /// the fallback (`docs/terminal.md` design (e)). The `libc` crate
    /// (0.2.191) defines no `SYS_*` constants for FreeBSD at all
    /// (**Checked**, grep of its own `freebsdlike/freebsd/mod.rs`,
    /// unlike its Linux module), so there is no named constant to reuse
    /// here -- same reasoning `src/platform/budget.rs`/`rdup.rs` already
    /// give for their own hardcoded Sony syscall numbers.
    const SYS_IOCTL: libc::c_int = 54;

    /// This process's cached window size (module doc: "`TIOCGWINSZ`
    /// freshness without a background thread"). `None` until the first
    /// `ioctl(TIOCGWINSZ)` call asks psshd directly; from then on,
    /// refreshed lazily from `ResizeNotify` pushes only.
    static WINSIZE: OnceLock<Mutex<Option<(u32, u32)>>> = OnceLock::new();

    fn cached_winsize() -> &'static Mutex<Option<(u32, u32)>> {
        WINSIZE.get_or_init(|| Mutex::new(None))
    }

    /// Read whatever is already waiting on `file` into `buf`, without
    /// blocking if nothing is ready -- design (f)'s "non-blocking drain
    /// ... immediately before answering." `poll` with a zero timeout
    /// decides readiness; the `read` that follows is then guaranteed not
    /// to block, so this needs no change to `file`'s own blocking mode
    /// (`super::ffi::control`'s `File` is shared with `tcgetattr`/
    /// `tcsetattr`'s blocking round trips, which must keep blocking).
    fn nonblocking_prefill(file: &mut std::fs::File, buf: &mut Vec<u8>) {
        loop {
            let mut pfd = libc::pollfd {
                fd: file.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one stack-local pollfd, one entry, zero timeout --
            // this call cannot block.
            let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
            if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
                return;
            }
            let mut chunk = [0u8; 256];
            // `poll` just confirmed data is ready on this fd, so this
            // read cannot block either.
            match file.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// Replaces the dynamic `ioctl` import (design (e): "a static
    /// `ioctl` definition fully replaces the dynamic import under that
    /// name; there is no second symbol named `ioctl` left to call
    /// through to for a request the shim does not want to
    /// special-case"). See the module doc's "`ioctl`'s signature" note
    /// for why this is three fixed arguments, not the real `ioctl(2)`'s
    /// C-variadic shape.
    ///
    /// # Safety
    /// FFI entry point called by linked C/Rust code with an arbitrary
    /// `fd`, `request` and `arg`. `arg`'s validity (null, or a valid
    /// pointer of the shape `request` implies) is the caller's own
    /// contract, same as the real `ioctl(2)`; this function dereferences
    /// it only for the two requests it special-cases (`TIOCGWINSZ`/
    /// `TIOCSWINSZ`), each time as the exact `libc::winsize` shape every
    /// caller in this tree and in crossterm/termion already builds for
    /// those two requests (`docs/records/emulated-pty-107.md`'s call
    /// table).
    #[no_mangle]
    pub unsafe extern "C" fn ioctl(fd: libc::c_int, request: libc::c_ulong, arg: *mut libc::c_void) -> libc::c_int {
        let control_fd = if control().is_some() { Some(0) } else { None };
        match decide(fd, control_fd, request) {
            IoctlAction::GetWinsize => {
                let lock = control().expect("decide's GetWinsize implies control().is_some()");
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (file, buf) = &mut *guard;
                nonblocking_prefill(file, buf);
                let winsize_lock = cached_winsize();
                let mut cached = winsize_lock.lock().unwrap_or_else(|e| e.into_inner());
                match core_get_winsize(file, buf, &mut cached) {
                    Ok((cols, rows)) => {
                        let out = arg as *mut libc::winsize;
                        *out = std::mem::zeroed();
                        (*out).ws_col = cols as libc::c_ushort;
                        (*out).ws_row = rows as libc::c_ushort;
                        0
                    }
                    Err(e) => {
                        log_control_error("ioctl(TIOCGWINSZ)", &e);
                        *libc::__error() = libc::EIO;
                        -1
                    }
                }
            }
            IoctlAction::SetWinsize => {
                let ws = &*(arg as *const libc::winsize);
                let (cols, rows) = (ws.ws_col as u32, ws.ws_row as u32);
                let lock = control().expect("decide's SetWinsize implies control().is_some()");
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                let (file, buf) = &mut *guard;
                match core_set_winsize(file, buf, cols, rows) {
                    Ok(()) => {
                        *cached_winsize().lock().unwrap_or_else(|e| e.into_inner()) = Some((cols, rows));
                        0
                    }
                    Err(e) => {
                        log_control_error("ioctl(TIOCSWINSZ)", &e);
                        *libc::__error() = libc::EIO;
                        -1
                    }
                }
            }
            IoctlAction::NoJobControl => {
                *libc::__error() = libc::ENOTTY;
                -1
            }
            IoctlAction::Forward => {
                // SAFETY (already an unsafe fn; no nested block needed,
                // matching `super`'s own style): forwards the caller's
                // own (fd, request, arg) unchanged to the real kernel
                // entry point, the raw syscall rather than any libc
                // `ioctl` call-through -- this module's own definition
                // above has already replaced the only symbol of that
                // name there was to call through to (design (e)).
                libc::syscall(SYS_IOCTL, fd, request, arg) as libc::c_int
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::thread;

    const TIOCGWINSZ: u64 = 0x4008_7468;
    const TIOCSWINSZ: u64 = 0x8008_7467;
    const TIOCGPGRP: u64 = 0x4004_7477;
    const TIOCSPGRP: u64 = 0x8004_7476;
    const TIOCGSID: u64 = 0x4004_7463;

    #[test]
    fn decide_classifies_the_three_special_requests_on_a_terminal_fd() {
        for fd in [0, 1, 2] {
            assert_eq!(decide(fd, Some(7), TIOCGWINSZ), IoctlAction::GetWinsize);
            assert_eq!(decide(fd, Some(7), TIOCSWINSZ), IoctlAction::SetWinsize);
            for req in [TIOCGPGRP, TIOCSPGRP, TIOCGSID] {
                assert_eq!(decide(fd, Some(7), req), IoctlAction::NoJobControl, "fd {fd} req {req:#x}");
            }
        }
    }

    /// DoD: "an unrelated request... pass[es] through untouched."
    #[test]
    fn decide_forwards_an_unrelated_request_on_a_terminal_fd() {
        assert_eq!(decide(0, Some(7), 0xdead_beef), IoctlAction::Forward);
        assert_eq!(decide(1, Some(7), 0), IoctlAction::Forward);
    }

    /// DoD: "a non-terminal fd" pass[es] through untouched -- every
    /// request, including the three this shim special-cases on a
    /// terminal fd, and regardless of whether this process even has a
    /// control descriptor at all.
    #[test]
    fn decide_forwards_every_request_on_a_non_terminal_fd() {
        for req in [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP, TIOCSPGRP, TIOCGSID, 0xdead_beef] {
            assert_eq!(decide(3, Some(7), req), IoctlAction::Forward, "fd 3, req {req:#x}");
            assert_eq!(decide(-1, Some(7), req), IoctlAction::Forward, "fd -1, req {req:#x}");
        }
    }

    /// DoD: "a non-terminal fd" also covers "this session has no
    /// terminal at all" -- fd 0/1/2 with no control descriptor is not a
    /// terminal fd either (`super::is_terminal_fd`'s own decision table).
    #[test]
    fn decide_forwards_every_request_with_no_control_descriptor() {
        for req in [TIOCGWINSZ, TIOCSWINSZ, TIOCGPGRP] {
            assert_eq!(decide(0, None, req), IoctlAction::Forward, "req {req:#x}");
        }
    }

    fn fake_psshd_winsize_set(mut sock: UnixStream) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64];
        loop {
            match ptyctl::decode(&buf) {
                Decoded::Message(Message::WinsizeSet { .. }, consumed) => {
                    buf.drain(..consumed);
                    let mut out = Vec::new();
                    ptyctl::encode(Message::Ack, &mut out);
                    let _ = sock.write_all(&out);
                    return;
                }
                Decoded::Incomplete => match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                },
                other => panic!("fake psshd (winsize set): unexpected {other:?}"),
            }
        }
    }

    /// DoD coverage (round trip): `ioctl(TIOCSWINSZ)`'s core sends
    /// `WinsizeSet` and only returns `Ok` on a real `Ack`.
    /// A notify queued before the shim's own `TIOCSWINSZ` is older than the
    /// size the app set: the Ack must be taken and the app's size must win
    /// on the next `TIOCGWINSZ` (#146.3 review of the notify-skip fix).
    #[test]
    fn tiocswinsz_behind_a_queued_notify_keeps_the_set_size() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut staged = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols: 100, rows: 40 }, &mut staged);
        ptyctl::encode(Message::Ack, &mut staged);
        psshd_end.write_all(&staged).expect("stage notify then ack");

        let mut recv_buf = Vec::new();
        core_set_winsize(&mut shim_end, &mut recv_buf, 132, 43).expect("tiocswinsz behind a notify");
        assert!(recv_buf.is_empty(), "the older notify is dropped once the set is acked");
        // the ffi layer caches the set size after the Ack (ffi `ioctl`)
        let mut cached = Some((132, 43));
        let size = core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("tiocgwinsz");
        assert_eq!(size, (132, 43), "the app's own set size wins over the older notify");
    }

    /// EOF while a notify was set aside: the error is returned and the
    /// notify is back in `recv_buf`, not lost.
    #[test]
    fn notify_set_aside_survives_an_eof_before_the_reply() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut notify = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols: 100, rows: 40 }, &mut notify);
        psshd_end.write_all(&notify).expect("stage notify");
        // close only psshd's sending half: the request still writes, the read then sees EOF
        psshd_end.shutdown(std::net::Shutdown::Write).expect("shutdown write");

        let mut recv_buf = Vec::new();
        let err = super::super::core_tcsetattr(&mut shim_end, &mut recv_buf, crate::terminal::Modes::default(), false)
            .expect_err("EOF before any reply");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(recv_buf, notify, "the set-aside notify is restored on the error path");
    }

    #[test]
    fn tiocswinsz_round_trips_to_an_ack() {
        let (mut shim_end, psshd_end) = UnixStream::pair().expect("socketpair");
        let server = thread::spawn(move || fake_psshd_winsize_set(psshd_end));

        let mut recv_buf = Vec::new();
        core_set_winsize(&mut shim_end, &mut recv_buf, 132, 50).expect("tiocswinsz");

        drop(shim_end);
        server.join().expect("fake psshd thread panicked");
    }

    #[test]
    fn tiocswinsz_rejects_an_unexpected_reply() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut bad = Vec::new();
        ptyctl::encode(Message::TermiosReply(crate::terminal::Modes::default()), &mut bad);
        psshd_end.write_all(&bad).expect("stage a reply of the wrong kind");

        let mut recv_buf = Vec::new();
        let err = core_set_winsize(&mut shim_end, &mut recv_buf, 80, 24).expect_err("must not accept a TermiosReply as an Ack");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    /// DoD: "Host tests cover the size read after a resize message."
    /// First call: nothing cached yet, so the core asks explicitly
    /// (`WinsizeGet`/`WinsizeReply`) -- the session's initial size, as
    /// `pty-req` set it. Second call: a `window-change` pushed a
    /// `ResizeNotify` with no request from this side at all (design
    /// (f)); the answer must reflect that new size, not the stale one,
    /// and must come from decoding already-buffered bytes alone (no
    /// second request goes out).
    #[test]
    fn tiocgwinsz_reads_the_size_after_a_resize_message() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut recv_buf = Vec::new();
        let mut cached: Option<(u32, u32)> = None;

        // Stage the initial reply before the shim even asks: this test
        // is about the SECOND call's drain behaviour, not about the
        // request/reply ordering itself (`tiocswinsz_round_trips_to_an_
        // ack` above, and `super`'s own termios round-trip test, already
        // cover that shape).
        let mut reply = Vec::new();
        ptyctl::encode(Message::WinsizeReply { cols: 80, rows: 24 }, &mut reply);
        psshd_end.write_all(&reply).expect("stage initial reply");

        let first = core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("first tiocgwinsz");
        assert_eq!(first, (80, 24), "first call must ask and get the session's initial size");
        assert_eq!(cached, Some((80, 24)));

        // Drain the shim's own WinsizeGet request off the wire so it
        // doesn't confuse what's read below (not required for
        // correctness -- recv_buf and the request travel in opposite
        // directions on this full-duplex stream -- just keeps the test
        // reading exactly what it pushes next).
        let mut discard = [0u8; 64];
        let _ = psshd_end.read(&mut discard);

        // A `window-change` arrives: psshd pushes `ResizeNotify`,
        // unsolicited, with no request from the shim at all.
        let mut notify = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols: 120, rows: 40 }, &mut notify);
        psshd_end.write_all(&notify).expect("push resize notify");

        // Simulate the FFI layer's own non-blocking pre-read: the notify
        // bytes are already staged above, so this read cannot block.
        let mut chunk = [0u8; 64];
        let n = shim_end.read(&mut chunk).expect("read the queued ResizeNotify");
        recv_buf.extend_from_slice(&chunk[..n]);

        let second = core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("second tiocgwinsz");
        assert_eq!(
            second,
            (120, 40),
            "must reflect the resize message, not the stale initial size"
        );
    }

    /// A second call with nothing new to drain just returns the
    /// unchanged cache -- the non-blocking case never errors just
    /// because there was nothing to read.
    #[test]
    fn tiocgwinsz_with_nothing_new_returns_the_unchanged_cache() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut recv_buf = Vec::new();
        let mut cached: Option<(u32, u32)> = None;

        let mut reply = Vec::new();
        ptyctl::encode(Message::WinsizeReply { cols: 100, rows: 30 }, &mut reply);
        psshd_end.write_all(&reply).expect("stage initial reply");

        let first = core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("first tiocgwinsz");
        assert_eq!(first, (100, 30));

        // No new bytes staged at all this time.
        let second = core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("second tiocgwinsz");
        assert_eq!(second, (100, 30), "nothing to drain must not change the cached size");
    }
}
