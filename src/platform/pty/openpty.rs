// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `openpty`/`posix_openpt` emulation (slave side) -- #132.3.
//!
//! **Written from behaviour / observed API contract** (the #125 relicense
//! cut-out, `docs/planning/todo/ITEM-125.md` Context, same basis `super`'s
//! own module doc states for the termios/ioctl halves): nothing here is
//! ported from `ps5-std-rt` or the pinned SDK's own libc sources, both
//! GPL. Sources for this module's shape: `docs/terminal.md` "Emulated PTY
//! (#107)" design call (h) (the architecture: an in-process embedded
//! [`crate::terminal::Terminal`] plays the master, exactly as psshd's own
//! session does over SSH, #131); `super` (#132.1) and `super::ioctl`
//! (#132.2) for the termios/winsize request/reply plumbing, reused here
//! unchanged, not duplicated, per this row's own instruction: "the slave
//! fds answer the 132.1/132.2 shim... routed to the SAME termios/ioctl
//! handling already built, not a separate code path."
//!
//! **`posix_openpt`: never defined, per 107.2's already-settled finding.**
//! `docs/terminal.md` design (e): `posix_openpt` always collides against
//! `ps5-std-rt`'s own regenerated syscall stub, the same object as the
//! already-required `dup` (107.2 Finding 1 and case 5) -- unconditional,
//! not something this row could avoid by redefining a wider set, the way
//! `super`'s own `termios.o` redefinition avoided `override_collision`.
//! This module therefore never calls or defines a function literally
//! named `posix_openpt`; `openpty` below does not need a kernel PTY and
//! does not try to get one.
//!
//! **Architecture.** [`openpty`] builds three `UnixStream::pair()`s: one
//! carrying keystrokes from the master side through the embedded
//! [`Terminal`]'s line discipline to the slave (the shim's "stdin"), one
//! carrying the slave's raw program output back through [`Terminal::
//! output`] to the master, and one carrying `crate::ptyctl::Message`
//! framed requests/replies -- the SAME wire format and SAME
//! `core_tcgetattr`/`core_tcsetattr`/`core_get_winsize`/`core_set_winsize`
//! functions `super`/`super::ioctl` already built and host-tested,
//! called here against this pty's own control stream instead of a real
//! psshd's. Three background threads (spawned once per [`Pty`], detached
//! rather than joined -- same precedent `src/platform/forkd/self_check.
//! rs`'s own drain thread sets for a leaked, harmless helper thread that
//! exits on EOF when its stream closes) relay keystrokes, program output
//! and control requests respectively; none of this runs inside a forked
//! command's own restricted body (`CLAUDE.md` "Child-process scheme", #65
//! D7 -- that rule is about a *forked child's* body, not the ordinary
//! parent context `openpty` itself always runs in), so a plain
//! `std::thread::spawn` is the same choice `self_check.rs` and
//! `src/platform/process.rs`'s own production relay threads already make.
//!
//! **Known gaps, not built here (recorded per this item's own "findings
//! go into this doc" instruction, not filed as new backlog rows -- same
//! disposal #131's own "Open items this design leaves for #132/#133" list
//! used):**
//! - [`Action::Interrupt`]/[`Action::Eof`] from the master-to-slave
//!   keystroke relay are dropped with no event surfaced to [`Master`]:
//!   there is no SSH client session here to deliver a signal to, and no
//!   open design call asks for one; a caller needing Ctrl-C/Ctrl-D
//!   semantics for its own locally-hosted pty is not served by this row.
//! - `TermiosSet { discard_input: true, .. }` does not discard pending
//!   input, the same already-recorded `#131` gap (`Terminal` has no
//!   public method to clear its edit buffer) -- not newly introduced.
//! - The FFI `openpty` below (gated `target_vendor = "sie"`) can only
//!   return two fds, matching the real `openpty(3)` signature; its own
//!   doc comment records the consequence.

use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::ptyctl::{self, Decoded, Message};
use crate::terminal::{Action, Modes, Terminal};

/// The master side of a locally-hosted pty: the human/driving-program end
/// -- writes keystrokes, reads echo and mapped program output, and can
/// push a resize.
pub struct Master {
    data: UnixStream,
    control: Arc<Mutex<UnixStream>>,
    terminal: Arc<Mutex<Terminal>>,
}

impl Master {
    /// A `window-change`: update the embedded [`Terminal`]'s size and
    /// push [`Message::ResizeNotify`] on the control stream, the same
    /// async push `docs/terminal.md` design (f) has psshd's own session
    /// send to a real shim. [`super::ioctl::core_get_winsize`] on the
    /// slave side picks this up on its next call (design (f)'s
    /// "non-blocking drain... before answering" -- [`Slave::get_winsize`]
    /// does the equivalent prefill).
    pub fn resize(&self, cols: u32, rows: u32) -> io::Result<()> {
        self.terminal.lock().unwrap_or_else(|e| e.into_inner()).resize(cols, rows);
        let mut out = Vec::new();
        ptyctl::encode(Message::ResizeNotify { cols, rows }, &mut out);
        self.control.lock().unwrap_or_else(|e| e.into_inner()).write_all(&out)
    }
}

impl Read for Master {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read(buf)
    }
}

impl Write for Master {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.data.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.data.flush()
    }
}

/// ITEM-133 #133.1: the acceptance program reports this pty's fds in its
/// own `pty-accept: openpty master=<fd> slave=<fd> result=<ok|err>`
/// output line (design (i)); delegates to the private `data` stream's
/// own `AsRawFd`, the same pattern [`Read`]/[`Write`] above already use.
impl AsRawFd for Master {
    fn as_raw_fd(&self) -> RawFd {
        self.data.as_raw_fd()
    }
}

/// The slave side of a locally-hosted pty: what a program -- or, once
/// wired through an env var the way design (c)/(h) describe, a forked
/// child under the shim -- reads (post-line-discipline keystrokes) and
/// writes (raw program output), plus the termios/winsize calls
/// [`super`]/[`super::ioctl`]'s own `core_*` functions already implement.
pub struct Slave {
    data: UnixStream,
    control: UnixStream,
    recv_buf: Vec<u8>,
    winsize_cache: Option<(u32, u32)>,
}

impl Slave {
    /// The shim's `tcgetattr`, reused unchanged ([`super::core_tcgetattr`]).
    pub fn tcgetattr(&mut self) -> io::Result<Modes> {
        super::core_tcgetattr(&mut self.control, &mut self.recv_buf)
    }

    /// The shim's `tcsetattr`, reused unchanged ([`super::core_tcsetattr`]).
    pub fn tcsetattr(&mut self, modes: Modes, discard_input: bool) -> io::Result<()> {
        super::core_tcsetattr(&mut self.control, &mut self.recv_buf, modes, discard_input)
    }

    /// The shim's `ioctl(TIOCGWINSZ)`, reused unchanged
    /// ([`super::ioctl::core_get_winsize`]). Prefills `recv_buf` with
    /// whatever is already waiting on the control stream first, the same
    /// non-blocking drain `super::ioctl::ffi::nonblocking_prefill` does
    /// for the real shim (design (f)) -- without it, a `ResizeNotify`
    /// [`Master::resize`] already pushed would sit unread and this call
    /// would return the stale cached size instead.
    pub fn get_winsize(&mut self) -> io::Result<(u32, u32)> {
        nonblocking_prefill(&mut self.control, &mut self.recv_buf);
        super::ioctl::core_get_winsize(&mut self.control, &mut self.recv_buf, &mut self.winsize_cache)
    }

    /// The shim's `ioctl(TIOCSWINSZ)`, reused unchanged
    /// ([`super::ioctl::core_set_winsize`]).
    pub fn set_winsize(&mut self, cols: u32, rows: u32) -> io::Result<()> {
        super::ioctl::core_set_winsize(&mut self.control, &mut self.recv_buf, cols, rows)
    }
}

impl Read for Slave {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.data.read(buf)
    }
}

impl Write for Slave {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.data.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.data.flush()
    }
}

/// Same reasoning as [`Master`]'s own `AsRawFd` impl above.
impl AsRawFd for Slave {
    fn as_raw_fd(&self) -> RawFd {
        self.data.as_raw_fd()
    }
}

/// Read whatever is already waiting on `stream` into `buf`, without
/// blocking if nothing is ready. `poll` (zero timeout) decides readiness,
/// so the `read` that follows is guaranteed not to block -- the same
/// trick `super::ioctl`'s own `ffi::nonblocking_prefill` uses for the
/// real shim. `libc::poll` is POSIX-standard with the same shape on the
/// host and the PS5 target (unlike `libc::termios`/`TIOC*`, which are
/// OS-shape-specific -- the reason `super`/`super::ioctl`'s own pure
/// cores avoid `libc` entirely), so this helper needs no
/// `target_vendor = "sie"` gate to be host-testable and correct on both.
fn nonblocking_prefill(stream: &mut UnixStream, buf: &mut Vec<u8>) {
    use std::os::fd::AsRawFd;
    loop {
        let mut pfd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one stack-local pollfd, one entry, zero timeout -- this
        // call cannot block.
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ready <= 0 || pfd.revents & libc::POLLIN == 0 {
            return;
        }
        let mut chunk = [0u8; 256];
        // `poll` just confirmed data is ready, so this read cannot block.
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// A locally-hosted pty pair (design call (h)).
pub struct Pty {
    pub master: Master,
    pub slave: Slave,
}

/// Build a pty pair backed by an in-process embedded [`Terminal`]
/// (design (h)): `cols`/`rows` seed its initial size, `modes` its
/// initial termios state (`None` -> [`Modes::default`], the same
/// `pty-req` default set `src/terminal.rs` already uses).
pub fn openpty(cols: u32, rows: u32, modes: Option<Modes>) -> io::Result<Pty> {
    let terminal = Arc::new(Mutex::new(Terminal::new("", cols, rows, modes.unwrap_or_default())));

    // Keystrokes: master writes here, read by the keys thread; the same
    // end also carries echo bytes back to the master (design (h): the
    // calling program is its own master/mediator).
    let (master_data, responder_master_data) = UnixStream::pair()?;
    // Program output: slave writes here, read by the output thread.
    let (responder_slave_data, slave_data) = UnixStream::pair()?;
    // Control descriptor: the shim's `core_*` request/reply traffic
    // (design (a): never mixed with the two data streams above).
    let (responder_control, slave_control) = UnixStream::pair()?;

    let control_write = Arc::new(Mutex::new(responder_control.try_clone()?));

    spawn_keys_thread(
        responder_master_data.try_clone()?,
        responder_slave_data.try_clone()?,
        Arc::clone(&terminal),
    );
    spawn_output_thread(
        responder_slave_data,
        responder_master_data,
        Arc::clone(&terminal),
    );
    spawn_control_thread(responder_control, Arc::clone(&control_write), Arc::clone(&terminal));

    Ok(Pty {
        master: Master {
            data: master_data,
            control: control_write,
            terminal,
        },
        slave: Slave {
            data: slave_data,
            control: slave_control,
            recv_buf: Vec::new(),
            winsize_cache: None,
        },
    })
}

/// Relay keystrokes from the master through [`Terminal::input`] to the
/// slave. `read_write` is the responder's end of the master-facing pair
/// (read incoming keystrokes, write echo back on the same end);
/// `to_slave` delivers [`Action::Child`] bytes.
fn spawn_keys_thread(mut read_write: UnixStream, mut to_slave: UnixStream, terminal: Arc<Mutex<Terminal>>) {
    thread::spawn(move || {
        let mut chunk = [0u8; 256];
        loop {
            let n = match read_write.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let actions = terminal.lock().unwrap_or_else(|e| e.into_inner()).input(&chunk[..n]);
            for action in actions {
                match action {
                    Action::Child(bytes) => {
                        if to_slave.write_all(&bytes).is_err() {
                            return;
                        }
                    }
                    Action::Echo(bytes) => {
                        if read_write.write_all(&bytes).is_err() {
                            return;
                        }
                    }
                    // Known gap (module doc): no event channel to
                    // `Master` for these yet.
                    Action::Interrupt | Action::Eof => {}
                }
            }
        }
    });
}

/// Relay the slave's raw program output through [`Terminal::output`] to
/// the master.
fn spawn_output_thread(mut from_slave: UnixStream, mut to_master: UnixStream, terminal: Arc<Mutex<Terminal>>) {
    thread::spawn(move || {
        let mut chunk = [0u8; 256];
        loop {
            let n = match from_slave.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            let mapped = terminal
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .output(&chunk[..n])
                .into_owned();
            if to_master.write_all(&mapped).is_err() {
                return;
            }
        }
    });
}

/// Answer the slave's control-descriptor requests against the shared
/// [`Terminal`]: this is the master side of the exact same wire protocol
/// `super`'s own `control_request` speaks, played locally instead of by a
/// remote psshd. `read_end` is used for reading only; replies (and
/// [`Master::resize`]'s own `ResizeNotify` push) go through `write_end`'s
/// shared lock so the two writers never interleave a message.
fn spawn_control_thread(
    mut read_end: UnixStream,
    write_end: Arc<Mutex<UnixStream>>,
    terminal: Arc<Mutex<Terminal>>,
) {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            match ptyctl::decode(&buf) {
                Decoded::Message(msg, consumed) => {
                    buf.drain(..consumed);
                    let reply = {
                        let mut t = terminal.lock().unwrap_or_else(|e| e.into_inner());
                        match msg {
                            Message::TermiosGet => Some(Message::TermiosReply(*t.modes())),
                            Message::TermiosSet { modes, .. } => {
                                // `discard_input` not wired -- module
                                // doc's "Known gaps", same as #131.
                                t.set_modes(modes);
                                Some(Message::Ack)
                            }
                            Message::WinsizeGet => Some(Message::WinsizeReply {
                                cols: t.cols(),
                                rows: t.rows(),
                            }),
                            Message::WinsizeSet { cols, rows } => {
                                t.resize(cols, rows);
                                Some(Message::Ack)
                            }
                            // A reply/push tag from the slave side would
                            // be a protocol bug (the slave's own core_*
                            // helpers never send one); ignored rather
                            // than torn down, same leniency a garbled
                            // frame below does not get.
                            Message::TermiosReply(_) | Message::Ack | Message::WinsizeReply { .. } | Message::ResizeNotify { .. } => None,
                        }
                    };
                    if let Some(reply) = reply {
                        let mut out = Vec::new();
                        ptyctl::encode(reply, &mut out);
                        if write_end.lock().unwrap_or_else(|e| e.into_inner()).write_all(&out).is_err() {
                            return;
                        }
                    }
                }
                Decoded::Incomplete => {
                    let n = match read_end.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                }
                // Fatal for the connection, same as `super::control_
                // request`'s own doc states for a garbled reply.
                Decoded::Error(_) => return,
            }
        }
    });
}

// ---------------------------------------------------------------------
// FFI: the actual `#[no_mangle] extern "C" fn openpty`, gated to the PS5
// target for the same reason `super`/`super::ioctl`'s own `ffi`
// submodules are.
// ---------------------------------------------------------------------

#[cfg(target_vendor = "sie")]
mod ffi {
    use super::{openpty as core_openpty, Master, Pty, Slave};
    use std::os::fd::IntoRawFd;

    impl Master {
        /// Consume this handle, returning the raw data fd. The control
        /// connection and the shared `Terminal` are leaked (kept alive,
        /// unreachable from here on) -- see this module's own `openpty`
        /// doc comment below for why.
        fn into_data_fd(self) -> libc::c_int {
            let Master { data, control, terminal } = self;
            std::mem::forget(control);
            std::mem::forget(terminal);
            data.into_raw_fd()
        }
    }

    impl Slave {
        /// Consume this handle, returning the raw data fd. The control
        /// stream is leaked, same reasoning as [`Master::into_data_fd`].
        fn into_data_fd(self) -> libc::c_int {
            let Slave { data, control, .. } = self;
            std::mem::forget(control);
            data.into_raw_fd()
        }
    }

    /// Replaces... there is no SDK definition to replace (design (e):
    /// "own definition, no collision" -- `openpty` is not a `libc.a`
    /// member).
    ///
    /// **Known gap, FFI-signature limited.** The real `openpty(3)`
    /// returns exactly two fds (`amaster`, `aslave`); this pty's own
    /// architecture needs a THIRD, the control descriptor (design (h)'s
    /// "PSSHD_PTY_FD-style env mechanism"), for a forked child's own
    /// 132.1/132.2 shim to answer `isatty`/`tcgetattr`/`ioctl` on
    /// `aslave`. There is no slot for it in this C signature.
    /// **Decision:** this entry point gives `aslave` as a plain data fd
    /// only (the line-discipline-processed stdin/stdout stream); its
    /// control descriptor and the background responder threads keep
    /// running (leaked, per [`Master::into_data_fd`]/[`Slave::
    /// into_data_fd`]) but are unreachable through this call -- a caller
    /// that needs the shim to answer termios/`ioctl` on a real child
    /// built from this pair must use the Rust-native [`core_openpty`]
    /// instead, which returns the control descriptor explicitly
    /// (`Slave`'s own `tcgetattr`/`tcsetattr`/`get_winsize`/
    /// `set_winsize`). `name` is a non-functional placeholder (design
    /// (h): no real device path); seeding initial `Modes` from `termp` is
    /// not wired (`winp`'s initial size is) -- both are `Not built`, not
    /// silently wrong, since nothing in this tree calls this C entry
    /// point yet (`ITEM-132.md`'s own Grounding grep).
    ///
    /// # Safety
    /// `amaster`/`aslave` must be valid, writable `*mut c_int`; `name`, if
    /// non-null, a writable buffer this call may zero; `winp`, if
    /// non-null, valid for a read of a `libc::winsize`. `termp` is
    /// accepted (for signature compatibility) and never read.
    #[no_mangle]
    pub unsafe extern "C" fn openpty(
        amaster: *mut libc::c_int,
        aslave: *mut libc::c_int,
        name: *mut libc::c_char,
        _termp: *const libc::termios,
        winp: *const libc::winsize,
    ) -> libc::c_int {
        if !name.is_null() {
            *name = 0;
        }
        let (cols, rows) = if !winp.is_null() {
            ((*winp).ws_col as u32, (*winp).ws_row as u32)
        } else {
            (80, 24)
        };
        match core_openpty(cols, rows, None) {
            Ok(Pty { master, slave }) => {
                *amaster = master.into_data_fd();
                *aslave = slave.into_data_fd();
                0
            }
            Err(e) => {
                crate::platform::pty::ffi::log_control_error("openpty", &e);
                *libc::__error() = libc::EIO;
                -1
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DoD: "A host test runs a round trip: the parent opens a pty, a
    /// slave-side writer in raw mode, the parent reads the output, then
    /// a mode change and a resize as seen from the slave."
    #[test]
    fn openpty_round_trip() {
        let mut pty = openpty(80, 24, None).expect("openpty");

        // Default modes: ONLCR is on, so a slave-side writer's NL maps
        // to CR NL on the master's read side.
        pty.slave.write_all(b"hi\n").expect("slave write (cooked)");
        let mut buf = [0u8; 64];
        let n = pty.master.read(&mut buf).expect("master read (cooked)");
        assert_eq!(&buf[..n], b"hi\r\n", "ONLCR must map the slave's NL for the master");

        // A slave-side writer in raw mode: tcgetattr, flip to raw
        // (cfmakeraw, reusing `super`'s own already-tested core),
        // tcsetattr, then write -- the parent must read the output
        // unmapped (ONLCR off under cfmakeraw).
        let mut modes = pty.slave.tcgetattr().expect("tcgetattr");
        super::super::core_cfmakeraw(&mut modes);
        pty.slave.tcsetattr(modes, false).expect("tcsetattr raw");
        pty.slave.write_all(b"raw\n").expect("slave write (raw)");
        let n = pty.master.read(&mut buf).expect("master read (raw)");
        assert_eq!(&buf[..n], b"raw\n", "cfmakeraw's ONLCR-off must reach the master unmapped");

        // A mode change as seen from the slave: set modes back to the
        // session default, read them back.
        pty.slave.tcsetattr(Modes::default(), false).expect("tcsetattr default");
        let readback = pty.slave.tcgetattr().expect("tcgetattr after set");
        assert_eq!(readback, Modes::default(), "tcsetattr's modes must read back exactly");

        // A resize as seen from the slave: the FIRST ever get_winsize
        // asks explicitly and gets the session's initial size.
        let (cols, rows) = pty.slave.get_winsize().expect("first get_winsize");
        assert_eq!((cols, rows), (80, 24));

        // The master pushes a resize; the slave must see the NEW size
        // without the master sending anything else.
        pty.master.resize(132, 50).expect("master resize");
        // Give the control thread a moment to deliver the push before
        // the slave's own non-blocking prefill looks for it.
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (cols, rows) = pty.slave.get_winsize().expect("get_winsize after resize");
        assert_eq!((cols, rows), (132, 50), "must reflect the pushed resize, not the stale size");
    }

    /// Keystrokes from the master go through line-mode editing before
    /// the slave sees them, and the master sees its own echo -- the
    /// input half of the architecture the round-trip test above does not
    /// exercise.
    #[test]
    fn keystrokes_go_through_line_discipline_to_the_slave() {
        let mut pty = openpty(80, 24, None).expect("openpty");
        pty.master.write_all(b"ls\r").expect("master write keystrokes");

        let mut echo_buf = [0u8; 64];
        let n = pty.master.read(&mut echo_buf).expect("master read echo");
        assert_eq!(&echo_buf[..n], b"ls\r\n", "master must see its own echo");

        let mut line_buf = [0u8; 64];
        let n = pty.slave.read(&mut line_buf).expect("slave read line");
        assert_eq!(&line_buf[..n], b"ls\n", "slave must see the completed line");
    }

    /// `set_winsize` (the shim's `ioctl(TIOCSWINSZ)`) from the slave side
    /// round-trips to an `Ack` and is itself visible on a later
    /// `get_winsize`.
    #[test]
    fn slave_set_winsize_round_trips() {
        let mut pty = openpty(80, 24, None).expect("openpty");
        pty.slave.set_winsize(100, 40).expect("set_winsize");
        let (cols, rows) = pty.slave.get_winsize().expect("get_winsize after slave-side set");
        assert_eq!((cols, rows), (100, 40));
    }

    /// Seeding `openpty` with explicit initial modes (the Rust-native
    /// `modes` parameter, analogous to the real `openpty(3)`'s `termp`).
    #[test]
    fn openpty_seeds_initial_modes() {
        let seeded = Modes {
            echo: false,
            ..Modes::default()
        };
        let mut pty = openpty(80, 24, Some(seeded)).expect("openpty");
        assert_eq!(pty.slave.tcgetattr().expect("tcgetattr"), seeded);
    }
}
