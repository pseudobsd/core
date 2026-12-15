// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! pty-accept -- emulated-PTY acceptance program (ITEM-133 #133.1).
//!
//! Runs the five cases `docs/terminal.md` "Emulated PTY (#107)" design call
//! (i) fixed, in order, each printed as one greppable
//! `pty-accept: <case> key=value ...` line, ending with the `pty-accept:
//! done` sentinel that design (i) itself calls for (so 133.2's driving
//! probe never waits on EOF -- the winpty/ConPTY pitfall
//! `docs/records/emulated-pty-107.md`'s "Runtimes that supply termios"
//! section records):
//!
//! 1. `isatty` -- via [`crossterm::tty::IsTty`], exercising the shim's
//!    `isatty` (`src/platform/pty/mod.rs`'s `ffi::isatty`) through
//!    crossterm's default rustix backend.
//! 2. A raw keypress echo -- `crossterm::terminal::enable_raw_mode()`
//!    (`tcgetattr`/`cfmakeraw`/`tcsetattr` through the shim), one key
//!    event read back and echoed, then `disable_raw_mode()` (restores
//!    the original modes, `Terminal::restore_modes()` on exit is #131's
//!    own job, not this program's).
//! 3. A size read -- `crossterm::terminal::size()`
//!    (`ioctl(TIOCGWINSZ)` through the shim).
//! 4. A resize event -- blocks for a real `SIGWINCH`-driven
//!    `Event::Resize` (design (f): psshd signals the direct child on a
//!    live `window-change`; 133.2/133.3's driving probe sends one while
//!    this case is waiting. This row only builds and host-checks the
//!    program -- the live wait is exercised by 133.3, not here).
//! 5. An `openpty` round trip -- the Rust-native
//!    [`psshd::platform::pty::openpty::openpty`] directly, not the FFI C
//!    entry point: `docs/terminal.md` "Runtime shim built (#132)" notes
//!    the real `openpty(3)` signature has no slot for the shim's third
//!    (control) descriptor, so a caller wanting the shim to answer
//!    termios/ioctl on the pair uses the Rust-native API's `Slave`
//!    methods instead. Self-contained (no real child attached), the same
//!    shape as `src/platform/pty/openpty.rs`'s own `openpty_round_trip`
//!    host test.
//!
//! Console-only exercise (133.2/133.3) is NOT run by this row: 133.1
//! only builds `build/pty-accept.elf` and keeps the host suite green.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode};
use crossterm::terminal;
use crossterm::tty::IsTty;

use psshd::platform::pty::{core_cfmakeraw, openpty};

/// How long each live-interaction case (the raw keypress and the resize
/// event) waits for its driving probe before giving up and reporting a
/// timeout rather than hanging forever (`docs/planning/todo/.CONFIG.md`
/// Lane prompt's "WAIT IN THE FOREGROUND": never end a turn -- or here, a
/// program -- idle on an implied future callback with no bound).
const LIVE_CASE_TIMEOUT: Duration = Duration::from_secs(30);

fn main() {
    // ITEM-143: the non-interactive modes a line-fed `ssh -tt` session can run
    // (tools/user-session-cmds.d/143.txt); neither waits for a keypress or a resize.
    match std::env::args().nth(1).as_deref() {
        Some("--ctlfd") => {
            let (line, ok) = ctlfd_line();
            println!("{line}");
            std::process::exit(if ok { 0 } else { 1 });
        }
        Some("--selftest") => std::process::exit(selftest()),
        _ => {}
    }

    let mut ok = true;

    // Case 1: isatty.
    let is_tty = std::io::stdout().is_tty();
    println!("pty-accept: isatty result={}", if is_tty { "true" } else { "false" });

    // Case 2: raw keypress echo.
    match terminal::enable_raw_mode() {
        Ok(()) => {
            match read_one_key(LIVE_CASE_TIMEOUT) {
                Some(bytes) => {
                    let hex = to_hex(&bytes);
                    let mut out = std::io::stdout();
                    let _ = out.write_all(&bytes);
                    let _ = out.flush();
                    println!("pty-accept: raw-echo key={hex} echoed={hex}");
                }
                None => {
                    println!("pty-accept: raw-echo key= echoed= timeout");
                    ok = false;
                }
            }
            if let Err(e) = terminal::disable_raw_mode() {
                println!("pty-accept: raw-echo disable-error err={e}");
                ok = false;
            }
        }
        Err(e) => {
            println!("pty-accept: raw-echo key= echoed= error={e}");
            ok = false;
        }
    }

    // Case 3: size read.
    match terminal::size() {
        Ok((cols, rows)) => println!("pty-accept: size cols={cols} rows={rows}"),
        Err(e) => {
            println!("pty-accept: size cols=0 rows=0 error={e}");
            ok = false;
        }
    }

    // Case 4: resize event.
    match wait_for_resize(LIVE_CASE_TIMEOUT) {
        Some((cols, rows)) => println!("pty-accept: resize cols={cols} rows={rows}"),
        None => {
            println!("pty-accept: resize cols=0 rows=0 timeout");
            ok = false;
        }
    }

    // Case 5: openpty round trip (self-contained, no live driving probe
    // needed).
    let (openpty_line, openpty_ok) = openpty_round_trip();
    println!("pty-accept: openpty {openpty_line}");
    ok = ok && openpty_ok;

    let status: i32 = if ok { 0 } else { 1 };
    println!("pty-accept: exit status={status}");
    println!("pty-accept: done");
    std::process::exit(status);
}

/// ITEM-143: whether this process holds a live control descriptor. Returns the
/// greppable `pty-accept: ctlfd env=<n|unset> open=<bool> socket=<bool>` line and whether the
/// descriptor named by `PSSHD_PTY_FD` is open AND a socket (what `contrib/sh`'s own
/// `ambient_control_fd` requires before forwarding it). The probe is a `dup` (`F_DUPFD_CLOEXEC`,
/// EBADF when the number is not open) plus `getsockopt(SO_ERROR)` (ENOTSOCK when not a socket) on
/// the duplicate, which is closed again on drop; the original stays untouched.
fn ctlfd_line() -> (String, bool) {
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    let raw = std::env::var(psshd::platform::pty::PTY_FD_ENV).ok();
    let fd = psshd::platform::pty::parse_pty_fd_env(raw.as_deref());
    let (open, socket) = match fd {
        None => (false, false),
        Some(n) if n < 0 => (false, false),
        Some(n) => {
            // SAFETY: the borrow lasts only for the `try_clone_to_owned` call below; an fd that
            // is not open makes it return EBADF and nothing else happens.
            let dup: std::io::Result<OwnedFd> = unsafe { BorrowedFd::borrow_raw(n) }.try_clone_to_owned();
            match dup {
                Err(_) => (false, false),
                Ok(owned) => (true, UnixStream::from(owned).take_error().is_ok()),
            }
        }
    };
    let env = fd.map_or_else(|| "unset".to_string(), |n| n.to_string());
    (format!("pty-accept: ctlfd env={env} open={open} socket={socket}"), open && socket)
}

/// ITEM-143: psshd's current terminal modes for this session, asked over a dup of the control
/// descriptor (`PSSHD_PTY_FD`) with the shim's own `core_tcgetattr`. `Err` text when there is no
/// usable control fd or psshd does not answer. Self-test only: its private receive buffer drops any
/// `ResizeNotify` read ahead of the reply (harmless here: a line-fed session sends no
/// window-change, and the later size read asks psshd afresh).
fn psshd_modes() -> Result<psshd::terminal::Modes, String> {
    use std::os::fd::{BorrowedFd, OwnedFd};
    use std::os::unix::net::UnixStream;

    let raw = std::env::var(psshd::platform::pty::PTY_FD_ENV).ok();
    let fd = match psshd::platform::pty::parse_pty_fd_env(raw.as_deref()) {
        Some(n) if n >= 0 => n,
        _ => return Err("no-ctlfd".to_string()),
    };
    // SAFETY: as in `ctlfd_line`: borrowed only for the dup; a closed fd returns EBADF.
    let owned: OwnedFd = unsafe { BorrowedFd::borrow_raw(fd) }
        .try_clone_to_owned()
        .map_err(|e| format!("dup:{e}"))?;
    let mut stream = UnixStream::from(owned);
    let mut buf = Vec::new();
    psshd::platform::pty::core_tcgetattr(&mut stream, &mut buf).map_err(|e| format!("get:{e}"))
}

/// `icanon,echo,isig,icrnl,onlcr` as 0/1, or `err(<why>)`, for the raw-mode line.
fn modes_str(m: &Result<psshd::terminal::Modes, String>) -> String {
    match m {
        Ok(m) => format!(
            "{}{}{}{}{}",
            m.icanon as u8, m.echo as u8, m.isig as u8, m.icrnl as u8, m.onlcr as u8
        ),
        Err(e) => format!("err({})", e.replace(' ', "_")),
    }
}

/// ITEM-143: the line-fed self-test. Case 0 is the control descriptor, then isatty, a raw-mode
/// enable/disable round trip (no key read), a size read and the openpty round trip; the raw-echo
/// and resize cases need a driver and are skipped. Returns the exit status (0 only when every
/// case passed).
fn selftest() -> i32 {
    let mut ok = true;
    let (line, ctl_ok) = ctlfd_line();
    println!("{line}");
    ok &= ctl_ok;

    let is_tty = std::io::stdout().is_tty();
    println!("pty-accept: isatty result={}", if is_tty { "true" } else { "false" });
    ok &= is_tty;

    // `on` and `restored` are psshd's own modes, read back over the control descriptor
    // (`core_tcgetattr`), not crossterm's `is_raw_mode_enabled()`: that only reports whether
    // crossterm saved a prior termios (crossterm 0.29.0 src/terminal/sys/unix.rs), so it is true
    // whenever enable returned Ok and proves nothing about the terminal.
    let before = psshd_modes();
    let raw_ok = terminal::enable_raw_mode().is_ok();
    let during = psshd_modes();
    let dis_ok = terminal::disable_raw_mode().is_ok();
    let after = psshd_modes();
    let cooked_before = before.as_ref().is_ok_and(|m| m.icanon && m.echo);
    let raw_on = during.as_ref().is_ok_and(|m| !m.icanon && !m.echo && !m.isig);
    let restored = matches!((&before, &after), (Ok(b), Ok(a)) if a == b);
    println!(
        "pty-accept: raw-mode enable={raw_ok} disable={dis_ok} before={} during={} after={} \
         cooked-before={cooked_before} on={raw_on} restored={restored}",
        modes_str(&before),
        modes_str(&during),
        modes_str(&after)
    );
    ok &= raw_ok && dis_ok && cooked_before && raw_on && restored;

    match terminal::size() {
        Ok((cols, rows)) => println!("pty-accept: size cols={cols} rows={rows}"),
        Err(e) => {
            println!("pty-accept: size cols=0 rows=0 error={e}");
            ok = false;
        }
    }

    let (openpty_line, openpty_ok) = openpty_round_trip();
    println!("pty-accept: openpty {openpty_line}");
    ok &= openpty_ok;

    println!("pty-accept: skipped raw-echo resize (selftest)");
    let status: i32 = if ok { 0 } else { 1 };
    println!("pty-accept: selftest result={}", if ok { "PASS" } else { "FAIL" });
    println!("pty-accept: exit status={status}");
    println!("pty-accept: done");
    status
}

/// Poll for the next key event up to `timeout`, returning the bytes this
/// program echoes back. Crossterm decodes raw input into [`KeyCode`]
/// rather than exposing the original bytes, so [`key_to_bytes`]
/// reconstructs a byte sequence for the common cases a driving probe
/// sends; an unmapped key still produces *some* printable bytes (its
/// Debug text) rather than silently dropping the case.
fn read_one_key(timeout: Duration) -> Option<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match event::poll(remaining) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) => return Some(key_to_bytes(key.code)),
                Ok(_) => continue,
                Err(_) => return None,
            },
            Ok(false) => continue,
            Err(_) => return None,
        }
    }
}

/// Poll for the next `Event::Resize` up to `timeout` (design (f): a real
/// `SIGWINCH`-driven size change, via crossterm's `mio`/`signal-hook-mio`
/// event backend -- `docs/records/emulated-pty-107.md`'s call table).
fn wait_for_resize(timeout: Duration) -> Option<(u16, u16)> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match event::poll(remaining) {
            Ok(true) => match event::read() {
                Ok(Event::Resize(cols, rows)) => return Some((cols, rows)),
                Ok(_) => continue,
                Err(_) => return None,
            },
            Ok(false) => continue,
            Err(_) => return None,
        }
    }
}

/// Reconstruct the raw byte sequence for a [`KeyCode`] crossterm decoded
/// -- enough for the cases a driving probe is expected to send
/// (printable characters, Enter, Tab, Esc, Backspace). Not exhaustive
/// (modifier combinations, function keys): out of scope for 133.1's own
/// case list.
fn key_to_bytes(code: KeyCode) -> Vec<u8> {
    match code {
        KeyCode::Char(c) => c.to_string().into_bytes(),
        KeyCode::Enter => vec![b'\r'],
        KeyCode::Tab => vec![b'\t'],
        KeyCode::Esc => vec![0x1b],
        KeyCode::Backspace => vec![0x7f],
        other => format!("{other:?}").into_bytes(),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Case 5: an `openpty` round trip against the Rust-native API directly
/// -- the same shape `src/platform/pty/openpty.rs`'s own
/// `openpty_round_trip` host test already exercises (cooked write
/// mapped by `ONLCR`, a raw-mode write left unmapped, then a
/// master-pushed resize observed from the slave). Returns the design
/// (i) `openpty master=<fd> slave=<fd> result=<ok|err>` fields (plus
/// `err=<msg>` on failure) and whether the round trip passed.
fn openpty_round_trip() -> (String, bool) {
    let mut pty = match openpty::openpty(80, 24, None) {
        Ok(p) => p,
        Err(e) => return (format!("master=-1 slave=-1 result=err err={e}"), false),
    };
    let master_fd = pty.master.as_raw_fd();
    let slave_fd = pty.slave.as_raw_fd();

    let result = (|| -> std::io::Result<()> {
        // Cooked write from the slave: ONLCR maps the slave's NL to CR
        // NL for the master (default modes).
        pty.slave.write_all(b"hi\n")?;
        let mut buf = [0u8; 64];
        let n = pty.master.read(&mut buf)?;
        if &buf[..n] != b"hi\r\n" {
            return Err(io_other("cooked round trip did not map ONLCR"));
        }

        // Raw mode from the slave: tcgetattr, cfmakeraw (reusing the
        // shim's own core, same function the FFI `cfmakeraw` symbol
        // calls), tcsetattr, then write unmapped.
        let mut modes = pty.slave.tcgetattr()?;
        core_cfmakeraw(&mut modes);
        pty.slave.tcsetattr(modes, false)?;
        pty.slave.write_all(b"raw\n")?;
        let n = pty.master.read(&mut buf)?;
        if &buf[..n] != b"raw\n" {
            return Err(io_other("raw round trip was still ONLCR-mapped"));
        }

        // A resize pushed from the master, observed from the slave.
        pty.master.resize(132, 50)?;
        std::thread::sleep(Duration::from_millis(50));
        let (cols, rows) = pty.slave.get_winsize()?;
        if (cols, rows) != (132, 50) {
            return Err(io_other("resize did not reach the slave"));
        }
        Ok(())
    })();

    match result {
        Ok(()) => (format!("master={master_fd} slave={slave_fd} result=ok"), true),
        Err(e) => (format!("master={master_fd} slave={slave_fd} result=err err={e}"), false),
    }
}

fn io_other(msg: &str) -> std::io::Error {
    std::io::Error::other(msg)
}
