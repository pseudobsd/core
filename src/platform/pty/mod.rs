// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! PTY runtime shim, termios half (slave side) -- #132.1.
//!
//! **Written from behaviour / observed API contract** (the #125 relicense
//! cut-out, `docs/planning/todo/ITEM-125.md` Context): nothing here is
//! ported from `ps5-std-rt` or the pinned SDK's own libc sources, both
//! GPL. Sources for this module's shape: `docs/terminal.md` "Emulated PTY
//! (#107)"'s design calls (c) (the `PSSHD_PTY_FD` env var, already wired
//! by `src/exec.rs`'s `terminal_env`) and (e) (the shim's symbol set,
//! `termios.o`'s own members, re-verified against the pinned
//! `PS5_PAYLOAD_SDK` v0.45 below); `src/ptyctl.rs` (#107.5) for the wire
//! format; `src/terminal.rs` (#24.2) for the `Modes` shape psshd's own
//! master side (#131, closed 2026-12-03) already answers and applies.
//!
//! A program linking the `psshd` crate (`contrib/sh`, `init` today --
//! design call (d)) gets this shim's `isatty`, `tcgetattr`, `tcsetattr`,
//! `cfmakeraw` and the rest of the pinned SDK's `termios.o` symbol set
//! instead of the SDK's own definitions, so that a call the SDK's
//! `termios.o` would otherwise answer never pulls that whole object in
//! and duplicate-symbols our own code (design (e); 107.2's
//! `override_collision` finding).
//!
//! **Re-verified this row** (`llvm-nm -A --defined-only` of
//! `$PS5_PAYLOAD_SDK/target/lib/libc.a`, 2026-12-04): `termios.o` defines
//! 17 `T` (function) symbols -- `cfgetispeed`, `cfgetospeed`,
//! `cfmakeraw`, `cfmakesane`, `cfsetispeed`, `cfsetospeed`, `cfsetspeed`,
//! `tcdrain`, `tcflow`, `tcflush`, `tcgetattr`, `tcgetpgrp`, `tcgetsid`,
//! `tcsendbreak`, `tcsetattr`, `tcsetpgrp`, `tcsetsid` -- plus one `r`
//! (read-only data) symbol, `ttydefchars`, which nothing in this tree
//! references. The item's own Grounding section (2026-12-03) rounded
//! this to "18 functions"; the 18th is that data symbol, not a function,
//! so the 17 functions below are the complete set. `isatty` is still its
//! own object (`isatty.o`), as that Grounding section also found.
//!
//! **Env-seeded state.** `isatty`/`tcgetattr`/`tcsetattr` on fd 0, 1 or 2
//! answer for a real terminal only when this process's env carries
//! [`PTY_FD_ENV`]: its value names the control descriptor's fd number in
//! *this* process (`src/exec.rs`'s `terminal_env`, design call (c)),
//! seeded once by psshd at spawn time and read here once per process (an
//! `OnceLock`, not re-read on every call) to learn whether there is a
//! terminal at all and, if so, which fd carries its control channel.
//! Every other fd, and every fd when the env var is absent or
//! unparsable, falls through to the real SDK behavior unchanged --
//! design (c)'s own "absent, it returns false," generalized to
//! `tcgetattr`/`tcsetattr` by forwarding to the real `TIOCGETA`/
//! `TIOCSETA*` ioctl (FreeBSD's own `tcgetattr`/`tcsetattr`
//! implementation, `lib/libc/gen/termios.c`: **Inferred** from the
//! standard FreeBSD libc source shape, not disassembled from the pinned
//! SDK's own `termios.o` object code).
//!
//! **Split, per this row's own DoD.** [`control_request`] and the
//! `core_*` functions below are plain Rust, generic over any
//! `Read + Write` transport, so `host-tests/src/lib.rs` exercises them
//! against a real `UnixStream::pair()` loopback with no PS5 target and
//! no real SDK `libc` in the loop (see the `tests` module at the bottom
//! of this file). The `ffi` submodule holds the actual
//! `#[no_mangle] extern "C"` symbols a linked ELF calls, gated
//! `target_vendor = "sie"` so the host test binary never interposes its
//! own libc's `isatty`/`tcgetattr`/... with these definitions -- exactly
//! why those symbols are not declared unconditionally.

use std::io::{self, Read, Write};

use crate::ptyctl::{self, Decoded, Message};
use crate::terminal::Modes;

// PTY runtime shim, `ioctl` half (ITEM-132 #132.2): `TIOCGWINSZ`/
// `TIOCSWINSZ` and the `TIOCGPGRP` job-control class on terminal fds,
// forwarding everything else unchanged (`docs/terminal.md` "Emulated PTY
// (#107)" design (e)/(f)). A plain `mod` (not `pub mod`) is enough to
// keep its `#[no_mangle]` FFI symbols in the link, same reasoning
// `src/platform/mod.rs`'s own `pub mod pty;` comment gives for this
// module as a whole; nothing outside `pty` names `pty::ioctl` directly.
mod ioctl;

// `openpty`/`posix_openpt` emulation (ITEM-132 #132.3): an in-process
// embedded `Terminal` plays the master for a program hosting its own
// ptys, reusing this file's and `ioctl`'s own `core_*` functions
// unchanged for the slave side's termios/ioctl calls. `pub mod` (ITEM-133
// #133.1): the acceptance program (`tools/pty-accept/`) is a separate
// crate linking `psshd` as a library and needs the Rust-native
// `openpty()`/`Pty`/`Master`/`Slave` directly (`docs/terminal.md`
// "Runtime shim built (#132)": "a caller needing the shim to answer
// termios/ioctl on a real child must use the Rust-native openpty()
// instead") -- the FFI `#[no_mangle] extern "C" fn openpty` below is
// still gated `target_vendor = "sie"` and still kept in the link the same
// way regardless of this module's own visibility.
pub mod openpty;

/// Env var naming this process's control-descriptor fd (`src/exec.rs`'s
/// `terminal_env`, design call (c)); `PSSHD_PTY_FD=<n>`.
pub const PTY_FD_ENV: &str = "PSSHD_PTY_FD";

/// `true` for the three fds design call (c) names ("on `{0,1,2}`") --
/// stdin, stdout, stderr. No other fd is ever a terminal fd under this
/// shim, whatever the env says.
pub fn is_std_fd(fd: i32) -> bool {
    matches!(fd, 0..=2)
}

/// Parse [`PTY_FD_ENV`]'s value. `None` for "the var is absent" (no
/// terminal this session -- design (c)'s "absent, it returns false") and
/// for a value that does not parse as a fd number: a malformed env is
/// not a crash, it is treated the same as "no terminal."
pub fn parse_pty_fd_env(raw: Option<&str>) -> Option<i32> {
    raw?.parse::<i32>().ok()
}

/// Whether `fd`, in a process whose control descriptor is `control_fd`
/// (`None` when [`PTY_FD_ENV`] was absent or unparsable), is a terminal
/// fd under this shim -- design (c): "`isatty(fd)` for `fd` in `{0,1,2}`
/// returns true only when that env var is present."
pub fn is_terminal_fd(fd: i32, control_fd: Option<i32>) -> bool {
    control_fd.is_some() && is_std_fd(fd)
}

/// One request/reply round trip on the control descriptor: encode `msg`,
/// write it, then read until a complete reply decodes. `recv_buf` is the
/// caller's own leftover-bytes buffer (the same shape `src/main.rs`'s own
/// `control_channel_loop` and this module's host tests use): a caller
/// making one request at a time, as every `core_*` function below does,
/// never has bytes left over from a previous call -- psshd answers each
/// request with exactly one reply before the next one arrives
/// (`docs/terminal.md` "Master side built (#131)"). The exception is an
/// unsolicited [`Message::ResizeNotify`] psshd pushed on a `window-change`
/// and nothing has drained yet: it is skipped over while waiting for the
/// reply and left at the front of `recv_buf` for the winsize path
/// (`ioctl::core_get_winsize`) to apply. Checked live #146.3 run 2
/// (2026-12-07): without this, vi's exit `tcsetattr` read such a notify as
/// its reply and failed with EIO.
///
/// A short read (0 bytes, no error) means the other end closed the
/// descriptor: reported as [`io::ErrorKind::UnexpectedEof`]. A decoded
/// [`Decoded::Error`] (a garbled or unknown message) is fatal for the
/// connection, same as `src/ptyctl.rs`'s own module doc states for
/// #131/#132: reported as [`io::ErrorKind::InvalidData`].
pub fn control_request<S: Read + Write>(
    stream: &mut S,
    recv_buf: &mut Vec<u8>,
    msg: Message,
) -> io::Result<Message> {
    let mut out = Vec::new();
    ptyctl::encode(msg, &mut out);
    stream.write_all(&out)?;

    // A `ResizeNotify` decoded ahead of the reply is psshd's async push, not
    // the answer (no request elicits it). The latest one is set aside and put
    // back at the front of `recv_buf` on EVERY exit (reply, EOF, read error,
    // garbled bytes), so the winsize path's next drain
    // (`ioctl::core_get_winsize`) still applies it. Only the latest is kept:
    // an older size is superseded by it. Live #146.3 run 2 (2026-12-07):
    // vi's exit tcsetattr read a notify queued since the resize
    // (`unexpected reply ResizeNotify`, EIO).
    let mut deferred: Vec<u8> = Vec::new();
    let result = await_reply(stream, recv_buf, &mut deferred);
    if !deferred.is_empty() {
        deferred.extend_from_slice(recv_buf);
        *recv_buf = deferred;
    }
    result
}

/// [`control_request`]'s read loop: the first message that is not a
/// `ResizeNotify` is the reply; each `ResizeNotify` before it replaces
/// `*deferred` (raw bytes, latest only). The caller restores `*deferred`.
fn await_reply<S: Read>(stream: &mut S, recv_buf: &mut Vec<u8>, deferred: &mut Vec<u8>) -> io::Result<Message> {
    loop {
        match ptyctl::decode(recv_buf) {
            Decoded::Message(Message::ResizeNotify { .. }, consumed) => {
                deferred.clear();
                deferred.extend(recv_buf.drain(..consumed));
            }
            Decoded::Message(reply, consumed) => {
                recv_buf.drain(..consumed);
                return Ok(reply);
            }
            Decoded::Incomplete => {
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
            Decoded::Error(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("garbled control-descriptor reply: {e:?}"),
                ));
            }
        }
    }
}

/// Drop every whole `ResizeNotify` at the front of `recv_buf`: they are
/// older than a reply that just arrived (`control_request` keeps them in
/// front), so a size the shim itself just set must win over them
/// (`ioctl::core_set_winsize`).
pub fn drop_leading_resize_notifies(recv_buf: &mut Vec<u8>) {
    while let Decoded::Message(Message::ResizeNotify { .. }, consumed) = ptyctl::decode(recv_buf) {
        recv_buf.drain(..consumed);
    }
}

/// The shim's `tcgetattr`, over the control descriptor: psshd answers
/// [`Message::TermiosGet`] with [`Message::TermiosReply`]
/// (`src/ptyctl.rs`'s own module doc).
pub fn core_tcgetattr<S: Read + Write>(stream: &mut S, recv_buf: &mut Vec<u8>) -> io::Result<Modes> {
    match control_request(stream, recv_buf, Message::TermiosGet)? {
        Message::TermiosReply(modes) => Ok(modes),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tcgetattr: unexpected reply {other:?}"),
        )),
    }
}

/// The shim's `tcsetattr`, over the control descriptor: psshd acks
/// [`Message::TermiosSet`] with [`Message::Ack`] (`src/ptyctl.rs`'s own
/// module doc). `discard_input` is `TCSAFLUSH`'s half of design (g);
/// `TCSANOW`/`TCSADRAIN` pass `false` (the `ffi` wrapper below picks
/// this per design (g): this transport has no real output buffer, so
/// `TCSADRAIN` and `TCSANOW` are equivalent here).
pub fn core_tcsetattr<S: Read + Write>(
    stream: &mut S,
    recv_buf: &mut Vec<u8>,
    modes: Modes,
    discard_input: bool,
) -> io::Result<()> {
    match control_request(stream, recv_buf, Message::TermiosSet { modes, discard_input })? {
        Message::Ack => Ok(()),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tcsetattr: unexpected reply {other:?}"),
        )),
    }
}

/// `cfmakeraw`'s effect on the modes [`crate::terminal::Terminal`] tracks:
/// turn off every one of them. This mirrors POSIX `cfmakeraw`'s real
/// effect on the flags this shim has an equivalent for -- `ICANON`,
/// `ECHO`, `ISIG`, `ICRNL` (input raw) and the one flag this codebase
/// keys output translation on, `ONLCR` (`docs/terminal.md` design (e)
/// and #24.1 decision 1's "`OPOST` off would in a real tty also disable
/// `ONLCR`; psshd keys only on `ONLCR`"). The real POSIX call also
/// clears flags this shim's `Modes` does not track at all (`IXON`,
/// `BRKINT`, `INPCK`, `ISTRIP`, `OPOST` itself, and sets `MIN`/`TIME`):
/// there is nothing in `Modes` for those to land on, so they are not
/// represented here -- **Inferred** from the standard `cfmakeraw(3)`
/// description (POSIX / FreeBSD `termios(4)`), not disassembled from the
/// pinned SDK's own `cfmakeraw` object code.
pub fn core_cfmakeraw(modes: &mut Modes) {
    modes.icanon = false;
    modes.echo = false;
    modes.isig = false;
    modes.icrnl = false;
    modes.onlcr = false;
}

/// `cfmakesane`'s effect: psshd's own sane default, `Modes::default()`
/// (the `pty-req` default set `src/terminal.rs` already uses).
/// **Inferred**, same basis as [`core_cfmakeraw`] above.
pub fn core_cfmakesane(modes: &mut Modes) {
    *modes = Modes::default();
}

// ---------------------------------------------------------------------
// FFI wrappers: the actual `#[no_mangle] extern "C"` symbols a linked
// ELF calls, replacing the pinned SDK's `isatty.o`/`termios.o` members
// (design (e)). Gated to the PS5 target: the host test binary links its
// own (Apple-shaped) libc, whose `struct termios` layout and flag
// constants differ from FreeBSD's -- compiling these for the host would
// both be meaningless (wrong struct shape) and risk the host test binary
// interposing its own libc's isatty/tcgetattr/..., which the module
// doc above calls out as the reason for this gate.
// ---------------------------------------------------------------------

#[cfg(target_vendor = "sie")]
pub(crate) mod ffi {
    use super::{core_cfmakeraw, core_cfmakesane, core_tcgetattr, core_tcsetattr, is_std_fd, parse_pty_fd_env, PTY_FD_ENV};
    use crate::terminal::Modes;
    use std::fs::File;
    use std::os::fd::FromRawFd;
    use std::sync::{Mutex, OnceLock};

    /// The control connection and its reply buffer, behind one lock.
    type ControlConn = Mutex<(File, Vec<u8>)>;

    /// This process's control descriptor, opened once from [`PTY_FD_ENV`]
    /// (design (c)) and reused for every termios call thereafter.
    /// `OnceLock` so the env lookup and the `File::from_raw_fd` wrapping
    /// happen at most once per process. The paired `Vec<u8>` is
    /// [`control_request`]'s own `recv_buf` for this process's one
    /// control-descriptor conversation.
    ///
    /// `pub(crate)` (below, with [`control`]/[`is_terminal`]/
    /// [`log_control_error`]): ITEM-132 #132.2's own `ioctl.rs` shares
    /// this exact connection and lock -- one control descriptor per
    /// process, one conversation at a time, termios and winsize requests
    /// alike -- rather than opening a second one or duplicating this
    /// `OnceLock`/env-parse dance.
    static CONTROL: OnceLock<Option<ControlConn>> = OnceLock::new();

    pub(crate) fn control() -> Option<&'static ControlConn> {
        CONTROL
            .get_or_init(|| {
                let fd = parse_pty_fd_env(std::env::var(PTY_FD_ENV).ok().as_deref())?;
                // SAFETY: `fd` names the control descriptor `src/exec.rs`'s
                // `terminal_env` wired into this process's own descriptor
                // table at spawn time (design (c)); this process is the
                // sole owner of it (it exists only to talk to psshd over
                // this channel), and this is the only place that takes
                // ownership of it via `File::from_raw_fd`.
                let file = unsafe { File::from_raw_fd(fd) };
                Some(Mutex::new((file, Vec::new())))
            })
            .as_ref()
    }

    /// Design (c): a terminal fd is 0/1/2, and only when this process has
    /// a control descriptor at all.
    pub(crate) fn is_terminal(fd: libc::c_int) -> bool {
        is_std_fd(fd) && control().is_some()
    }

    pub(crate) fn log_control_error(call: &str, e: &std::io::Error) {
        crate::platform::klog(&format!("psshd-shim: {call}: control descriptor error: {e}"));
    }

    /// FreeBSD's disabled-control-character marker (`_POSIX_VDISABLE`,
    /// `0xff` -- same value `src/ptyctl.rs`'s own `encode_cc`/`decode_cc`
    /// already key on for "disabled").
    const VDISABLE: libc::cc_t = 0xff;

    fn cc_from_termios(t: &libc::termios, idx: usize) -> Option<u8> {
        match t.c_cc[idx] {
            0 | VDISABLE => None,
            v => Some(v),
        }
    }

    fn cc_to_termios(cc: Option<u8>) -> libc::cc_t {
        cc.unwrap_or(VDISABLE)
    }

    /// Read the six flags and four control characters this shim tracks
    /// out of a `libc::termios` the caller already populated (e.g. a
    /// struct this module's own `tcgetattr` built, or one `cfmakeraw`
    /// below is about to mutate in place). Every other field of `t`
    /// (`c_cflag`, `c_ispeed`/`c_ospeed`, the other sixteen `c_cc`
    /// entries) is not represented in [`Modes`] and is simply not read
    /// here. `echoctl` (#49.5) reads the real FreeBSD `ECHOCTL` `c_lflag`
    /// bit, same as every other flag here -- `libc::ECHOCTL` is defined
    /// for this target (`unix/bsd/mod.rs`, shared by every BSD `libc`
    /// platform including `freebsd`, this crate's `os`).
    fn modes_from_termios(t: &libc::termios) -> Modes {
        Modes {
            echo: t.c_lflag & libc::ECHO != 0,
            icanon: t.c_lflag & libc::ICANON != 0,
            isig: t.c_lflag & libc::ISIG != 0,
            icrnl: t.c_iflag & libc::ICRNL != 0,
            onlcr: t.c_oflag & libc::ONLCR != 0,
            echoctl: t.c_lflag & libc::ECHOCTL != 0,
            vintr: cc_from_termios(t, libc::VINTR),
            veof: cc_from_termios(t, libc::VEOF),
            verase: cc_from_termios(t, libc::VERASE),
            vkill: cc_from_termios(t, libc::VKILL),
        }
    }

    /// Write `modes`'s six flags and four control characters into `t`,
    /// touching only those bits/entries -- every other field of `t` is
    /// left exactly as the caller had it. `tcgetattr` below zeroes the
    /// whole struct first so its result is fully determined by `modes`;
    /// `cfmakeraw`/`cfmakesane` instead start from the caller's own
    /// struct, so this function's "only touch what we track" shape is
    /// what lets their unmodeled fields (`c_cflag`, speeds, other `c_cc`
    /// entries) survive unchanged, as the real POSIX calls leave them.
    fn apply_modes_to_termios(modes: &Modes, t: &mut libc::termios) {
        set_flag(&mut t.c_lflag, libc::ECHO, modes.echo);
        set_flag(&mut t.c_lflag, libc::ICANON, modes.icanon);
        set_flag(&mut t.c_lflag, libc::ISIG, modes.isig);
        set_flag(&mut t.c_iflag, libc::ICRNL, modes.icrnl);
        set_flag(&mut t.c_oflag, libc::ONLCR, modes.onlcr);
        set_flag(&mut t.c_lflag, libc::ECHOCTL, modes.echoctl);
        t.c_cc[libc::VINTR] = cc_to_termios(modes.vintr);
        t.c_cc[libc::VEOF] = cc_to_termios(modes.veof);
        t.c_cc[libc::VERASE] = cc_to_termios(modes.verase);
        t.c_cc[libc::VKILL] = cc_to_termios(modes.vkill);
    }

    fn set_flag(field: &mut libc::tcflag_t, bit: libc::tcflag_t, on: bool) {
        if on {
            *field |= bit;
        } else {
            *field &= !bit;
        }
    }

    /// Replaces the SDK's `isatty.o` (design (e): "own definition, no
    /// collision risk"). For a terminal fd, true only with a control
    /// descriptor (design (c)). For every other fd, "behaves as the SDK
    /// does": the real FreeBSD `isatty` is `tcgetattr(fd, &t) == 0`
    /// (**Inferred**, standard `lib/libc/gen/isatty.c` shape); calling
    /// this module's own `tcgetattr` below reproduces that, and for a
    /// non-terminal fd its own fallback reaches the real kernel
    /// unchanged (see `tcgetattr`'s own doc below).
    ///
    /// # Safety
    /// FFI entry point called by linked C/Rust code with an arbitrary
    /// (but POSIX-contract-honoring) `fd`; no pointer arguments.
    #[no_mangle]
    pub unsafe extern "C" fn isatty(fd: libc::c_int) -> libc::c_int {
        if is_terminal(fd) {
            return 1;
        }
        let mut t: libc::termios = std::mem::zeroed();
        (tcgetattr(fd, &mut t) == 0) as libc::c_int
    }

    /// Replaces the SDK's `termios.o` `tcgetattr`. For a terminal fd,
    /// asks psshd over the control descriptor ([`core_tcgetattr`]) and
    /// builds a fresh, fully-zeroed `termios` from the reply -- every
    /// field this shim does not track (speeds, `c_cflag`, the other
    /// sixteen `c_cc` entries) reads back as zero, since there is no
    /// real device state behind them in this pipe-based transport. For
    /// any other fd, forwards to the real `TIOCGETA` ioctl unchanged
    /// (**Inferred** FreeBSD `termios.c` shape, see the module doc
    /// above): `libc::ioctl` here is the real SDK import until #132.2
    /// redefines `ioctl` itself, and once it does, that row's own
    /// forwarding (every non-`TIOCGWINSZ` request reaches the real
    /// kernel unchanged, design (e)) keeps this call correct without
    /// this function changing.
    ///
    /// # Safety
    /// `termios_p` must be a valid, writable `*mut libc::termios` for
    /// the duration of the call, as the C `tcgetattr(3)` contract
    /// requires of every caller.
    #[no_mangle]
    pub unsafe extern "C" fn tcgetattr(fd: libc::c_int, termios_p: *mut libc::termios) -> libc::c_int {
        if is_terminal(fd) {
            let lock = control().expect("is_terminal(fd) implies control().is_some()");
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (file, buf) = &mut *guard;
            return match core_tcgetattr(file, buf) {
                Ok(modes) => {
                    *termios_p = std::mem::zeroed();
                    apply_modes_to_termios(&modes, &mut *termios_p);
                    0
                }
                Err(e) => {
                    log_control_error("tcgetattr", &e);
                    *libc::__error() = libc::EIO;
                    -1
                }
            };
        }
        libc::ioctl(fd, libc::TIOCGETA, termios_p)
    }

    /// Replaces the SDK's `termios.o` `tcsetattr`. For a terminal fd,
    /// reads `modes` out of the caller's struct and sends them to psshd
    /// over the control descriptor ([`core_tcsetattr`]); `discard_input`
    /// is set only for `TCSAFLUSH` (design (g): `TCSANOW`/`TCSADRAIN`
    /// collapse to `false`, since this transport has no real output
    /// buffer for `TCSADRAIN` to differ over). `TCSASOFT` is not
    /// specially handled: design (g) does not mention it, and no caller
    /// in this tree (`contrib/sh`, `host-tests`) uses it. For any other
    /// fd, forwards to the matching real `TIOCSETA`/`TIOCSETAW`/
    /// `TIOCSETAF` ioctl unchanged, same `libc::ioctl` forwarding and
    /// the same #132.2 interaction `tcgetattr` documents above.
    ///
    /// # Safety
    /// `termios_p` must be a valid, readable `*const libc::termios` for
    /// the duration of the call, as `tcsetattr(3)` requires.
    #[no_mangle]
    pub unsafe extern "C" fn tcsetattr(
        fd: libc::c_int,
        optional_actions: libc::c_int,
        termios_p: *const libc::termios,
    ) -> libc::c_int {
        if is_terminal(fd) {
            let modes = modes_from_termios(&*termios_p);
            let discard_input = optional_actions == libc::TCSAFLUSH;
            let lock = control().expect("is_terminal(fd) implies control().is_some()");
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (file, buf) = &mut *guard;
            return match core_tcsetattr(file, buf, modes, discard_input) {
                Ok(()) => 0,
                Err(e) => {
                    log_control_error("tcsetattr", &e);
                    *libc::__error() = libc::EIO;
                    -1
                }
            };
        }
        let cmd = match optional_actions {
            libc::TCSADRAIN => libc::TIOCSETAW,
            libc::TCSAFLUSH => libc::TIOCSETAF,
            _ => libc::TIOCSETA,
        };
        libc::ioctl(fd, cmd, termios_p)
    }

    /// # Safety
    /// `termios_p` must be a valid, read-write `*mut libc::termios` for
    /// the duration of the call, as `cfmakeraw(3)` requires.
    #[no_mangle]
    pub unsafe extern "C" fn cfmakeraw(termios_p: *mut libc::termios) {
        let mut modes = modes_from_termios(&*termios_p);
        core_cfmakeraw(&mut modes);
        apply_modes_to_termios(&modes, &mut *termios_p);
    }

    /// # Safety
    /// `termios_p` must be a valid, read-write `*mut libc::termios` for
    /// the duration of the call, as `cfmakesane(3)` requires.
    #[no_mangle]
    pub unsafe extern "C" fn cfmakesane(termios_p: *mut libc::termios) {
        let mut modes = modes_from_termios(&*termios_p);
        core_cfmakesane(&mut modes);
        apply_modes_to_termios(&modes, &mut *termios_p);
    }

    // ---- plain struct-field accessors: no device, no shim state ----
    // (design (e): "no device access needed").

    /// # Safety
    /// `termios_p` must be a valid, readable `*const libc::termios`.
    #[no_mangle]
    pub unsafe extern "C" fn cfgetispeed(termios_p: *const libc::termios) -> libc::speed_t {
        (*termios_p).c_ispeed
    }

    /// # Safety
    /// `termios_p` must be a valid, readable `*const libc::termios`.
    #[no_mangle]
    pub unsafe extern "C" fn cfgetospeed(termios_p: *const libc::termios) -> libc::speed_t {
        (*termios_p).c_ospeed
    }

    /// # Safety
    /// `termios_p` must be a valid, writable `*mut libc::termios`.
    #[no_mangle]
    pub unsafe extern "C" fn cfsetispeed(termios_p: *mut libc::termios, speed: libc::speed_t) -> libc::c_int {
        (*termios_p).c_ispeed = speed;
        0
    }

    /// # Safety
    /// `termios_p` must be a valid, writable `*mut libc::termios`.
    #[no_mangle]
    pub unsafe extern "C" fn cfsetospeed(termios_p: *mut libc::termios, speed: libc::speed_t) -> libc::c_int {
        (*termios_p).c_ospeed = speed;
        0
    }

    /// # Safety
    /// `termios_p` must be a valid, writable `*mut libc::termios`.
    #[no_mangle]
    pub unsafe extern "C" fn cfsetspeed(termios_p: *mut libc::termios, speed: libc::speed_t) -> libc::c_int {
        (*termios_p).c_ispeed = speed;
        (*termios_p).c_ospeed = speed;
        0
    }

    // ---- no-ops returning success: no real device buffer to act on
    // in a pipe-based transport (design (e)) ----

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcflush(_fd: libc::c_int, _queue_selector: libc::c_int) -> libc::c_int {
        0
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcdrain(_fd: libc::c_int) -> libc::c_int {
        0
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcflow(_fd: libc::c_int, _action: libc::c_int) -> libc::c_int {
        0
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcsendbreak(_fd: libc::c_int, _duration: libc::c_int) -> libc::c_int {
        0
    }

    // ---- errors: no job control over this transport (design (e),
    // matching zarvox.org ptyd's own precedent) ----

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcgetpgrp(_fd: libc::c_int) -> libc::pid_t {
        *libc::__error() = libc::ENOTTY;
        -1
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcsetpgrp(_fd: libc::c_int, _pgrp_id: libc::pid_t) -> libc::c_int {
        *libc::__error() = libc::ENOTTY;
        -1
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate.
    #[no_mangle]
    pub unsafe extern "C" fn tcgetsid(_fd: libc::c_int) -> libc::pid_t {
        *libc::__error() = libc::ENOTTY;
        -1
    }

    /// # Safety
    /// FFI entry point; no pointer arguments to validate. Not a POSIX
    /// public API (no job control session-id *setter* is standard), but
    /// present in the pinned SDK's `termios.o`, so this signature is
    /// **Inferred** from that symbol's presence, not from a header this
    /// SDK ships.
    #[no_mangle]
    pub unsafe extern "C" fn tcsetsid(_fd: libc::c_int, _sid: libc::pid_t) -> libc::c_int {
        *libc::__error() = libc::ENOTTY;
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::thread;

    #[test]
    fn pty_fd_env_absent_or_unparsable_is_none() {
        assert_eq!(parse_pty_fd_env(None), None);
        assert_eq!(parse_pty_fd_env(Some("")), None);
        assert_eq!(parse_pty_fd_env(Some("not-a-number")), None);
    }

    #[test]
    fn pty_fd_env_valid_value_parses() {
        assert_eq!(parse_pty_fd_env(Some("7")), Some(7));
    }

    /// DoD: "Host tests cover a terminal fd against a non-terminal fd."
    #[test]
    fn terminal_fd_is_only_0_1_2_and_only_with_a_control_fd() {
        for fd in [0, 1, 2] {
            assert!(is_terminal_fd(fd, Some(7)), "fd {fd} with a control fd must be a terminal");
            assert!(!is_terminal_fd(fd, None), "fd {fd} with no control fd must not be a terminal");
        }
        for fd in [3, 4, 10, -1] {
            assert!(!is_terminal_fd(fd, Some(7)), "fd {fd} is never a terminal fd under this shim");
        }
    }

    /// A fake "psshd": answers `TermiosGet` with its stored [`Modes`],
    /// answers `TermiosSet` by storing the new modes and replying `Ack`
    /// -- enough of `src/main.rs`'s own `control_channel_loop` to
    /// exercise this row's DoD round trip without a live console.
    fn fake_psshd(mut sock: UnixStream) {
        let mut state = Modes::default();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match ptyctl::decode(&buf) {
                Decoded::Message(msg, consumed) => {
                    buf.drain(..consumed);
                    let reply = match msg {
                        Message::TermiosGet => Message::TermiosReply(state),
                        Message::TermiosSet { modes, .. } => {
                            state = modes;
                            Message::Ack
                        }
                        other => panic!("fake_psshd: unexpected request {other:?}"),
                    };
                    let mut out = Vec::new();
                    ptyctl::encode(reply, &mut out);
                    if sock.write_all(&out).is_err() {
                        return;
                    }
                }
                Decoded::Incomplete => match sock.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                },
                Decoded::Error(e) => panic!("fake_psshd: garbled request {e:?}"),
            }
        }
    }

    /// DoD: "a `tcsetattr`-then-`tcgetattr` round trip."
    #[test]
    fn tcsetattr_then_tcgetattr_round_trips_over_the_control_descriptor() {
        let (mut shim_end, psshd_end) = UnixStream::pair().expect("socketpair");
        let server = thread::spawn(move || fake_psshd(psshd_end));

        let mut recv_buf = Vec::new();
        let initial = core_tcgetattr(&mut shim_end, &mut recv_buf).expect("initial tcgetattr");
        assert_eq!(initial, Modes::default(), "fake psshd starts at the session default");

        let raw = Modes {
            echo: false,
            icanon: false,
            isig: false,
            icrnl: false,
            onlcr: false,
            ..Modes::default()
        };
        core_tcsetattr(&mut shim_end, &mut recv_buf, raw, false).expect("tcsetattr");

        let after = core_tcgetattr(&mut shim_end, &mut recv_buf).expect("tcgetattr after set");
        assert_eq!(after, raw, "tcsetattr's modes must read back exactly on tcgetattr");

        drop(shim_end);
        server.join().expect("fake psshd thread panicked");
    }

    #[test]
    fn tcsetattr_discard_input_true_round_trips_too() {
        let (mut shim_end, psshd_end) = UnixStream::pair().expect("socketpair");
        let server = thread::spawn(move || fake_psshd(psshd_end));

        let mut recv_buf = Vec::new();
        let modes = Modes { vintr: None, ..Modes::default() };
        core_tcsetattr(&mut shim_end, &mut recv_buf, modes, true).expect("tcsetattr TCSAFLUSH");
        let after = core_tcgetattr(&mut shim_end, &mut recv_buf).expect("tcgetattr after set");
        assert_eq!(after, modes);

        drop(shim_end);
        server.join().expect("fake psshd thread panicked");
    }

    /// #146.3 run 2 (live, 2026-12-07): a `window-change` pushed a
    /// `ResizeNotify` that nothing drained (the app got no SIGWINCH, #151),
    /// so it sat on the control descriptor ahead of the next reply. The
    /// `tcsetattr` must still get its `Ack`, and the notify must stay in
    /// `recv_buf` so the next `TIOCGWINSZ` answers the new size.
    #[test]
    fn resize_notify_queued_ahead_of_ack_is_skipped_and_kept_for_winsize() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut staged = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols: 100, rows: 40 }, &mut staged);
        ptyctl::encode(Message::Ack, &mut staged);
        psshd_end.write_all(&staged).expect("stage notify then ack");

        let mut recv_buf = Vec::new();
        core_tcsetattr(&mut shim_end, &mut recv_buf, Modes::default(), false)
            .expect("tcsetattr must take the Ack behind a queued ResizeNotify");

        let mut cached = Some((80, 24));
        let size = super::ioctl::core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached)
            .expect("tiocgwinsz from the kept notify");
        assert_eq!(size, (100, 40), "the notify skipped by tcsetattr must still reach the winsize cache");
        assert!(recv_buf.is_empty(), "nothing left over after the drain");
    }

    /// Two notifies ahead of a `TermiosReply`: the reply is returned and
    /// both notifies stay, in order (the last one wins in the cache).
    #[test]
    fn two_resize_notifies_ahead_of_termios_reply_keep_their_order() {
        let (mut shim_end, mut psshd_end) = UnixStream::pair().expect("socketpair");
        let mut staged = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols: 90, rows: 30 }, &mut staged);
        ptyctl::encode(Message::ResizeNotify { cols: 120, rows: 50 }, &mut staged);
        ptyctl::encode(Message::TermiosReply(Modes::default()), &mut staged);
        psshd_end.write_all(&staged).expect("stage two notifies then a reply");

        let mut recv_buf = Vec::new();
        let modes = core_tcgetattr(&mut shim_end, &mut recv_buf).expect("tcgetattr behind two notifies");
        assert_eq!(modes, Modes::default());

        let mut cached = Some((80, 24));
        let size = super::ioctl::core_get_winsize(&mut shim_end, &mut recv_buf, &mut cached).expect("tiocgwinsz");
        assert_eq!(size, (120, 50), "the later notify wins");
    }

    #[test]
    fn cfmakeraw_clears_every_mode_this_shim_tracks() {
        let mut modes = Modes::default();
        core_cfmakeraw(&mut modes);
        assert!(!modes.echo && !modes.icanon && !modes.isig && !modes.icrnl && !modes.onlcr);
    }

    #[test]
    fn cfmakesane_resets_to_the_session_default() {
        let mut modes = Modes {
            echo: false,
            icanon: false,
            isig: false,
            icrnl: false,
            onlcr: false,
            ..Modes::default()
        };
        core_cfmakesane(&mut modes);
        assert_eq!(modes, Modes::default());
    }
}
