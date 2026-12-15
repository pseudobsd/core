// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! psshd-side terminal: a pure line-discipline core (ITEM-024 #24.2).
//!
//! The console kernel has no PTY (#24 step 1: `posix_openpt` returns
//! ENOSYS, no `/dev/ptmx`), so when a client sends `pty-req` psshd plays
//! the terminal itself, between the SSH channel and the child's plain
//! pipes. This module is that layer's logic with no I/O: no russh, no
//! tokio, no file descriptors. The channel wiring (#24.3) feeds client
//! bytes to [`Terminal::input`] and acts on the returned [`Action`]s, and
//! passes the child's output through [`Terminal::output`]. The host test
//! crate `#[path]`-includes this file.
//!
//! What is honoured, from the `pty-req` encoded modes (RFC 4254 section 8;
//! anything not listed is ignored):
//!
//! - `ICANON` (51): line mode. Bytes collect into an edit buffer and reach
//!   the child as a whole line (with its trailing `\n`) when a newline
//!   arrives. Off: raw mode, every byte goes to the child as it arrives.
//! - `ECHO` (53): echo typed input back to the client, in either mode.
//! - `ISIG` (50): `VINTR` becomes [`Action::Interrupt`] (in both modes).
//! - `ICRNL` (36): CR on input is read as NL. In line mode a CR LF pair
//!   counts as one newline (a client that sends CR LF for Enter must not
//!   produce an extra empty line); that is a deliberate departure from a
//!   kernel tty, which would deliver two. Raw mode maps CR to NL with no
//!   pairing, as POSIX does.
//! - `ONLCR` (72): on output every NL becomes CR NL. This is the POSIX
//!   mapping: an NL already preceded by CR is still mapped (`\r\n` ->
//!   `\r\r\n`), which a terminal renders the same as `\r\n`.
//! - `ECHOCTL` (60, #49.5): in line mode, with `ECHO` also on, echo a
//!   control character other than TAB/CR/NL as `^X` (`^` + the byte with
//!   bit `0x40` flipped; DEL (0x7f) as `^?`) instead of the raw byte --
//!   see the ECHOCTL bullet below for the full behaviour. Off: a control
//!   character echoes as its raw byte, as it always did before #49.5.
//! - `VINTR` (1), `VEOF` (5), `VERASE` (3), `VKILL` (4): the control
//!   characters. A value of 0 or 255 (Linux and BSD `_POSIX_VDISABLE`), or
//!   any value above 255, disables that character. In line mode both DEL
//!   (0x7f) and BS (0x08) always erase, whatever `VERASE` says, because
//!   clients disagree on which one the Backspace key sends.
//!
//! Defaults, used when `pty-req` sends no value for a mode: `ECHO`,
//! `ICANON`, `ISIG`, `ICRNL`, `ONLCR`, `ECHOCTL` all on; `VINTR` 0x03,
//! `VEOF` 0x04, `VERASE` 0x7f, `VKILL` 0x15.
//!
//! Line-mode editing (reference: zsshd `src/app/shell.c`'s line editor):
//!
//! - Erase removes the character immediately before the cursor (a whole
//!   UTF-8 sequence, not one byte; #49.3 generalised this from the edit
//!   buffer's last character to wherever the cursor sits) and echoes
//!   `\x08 \x08` (plus the redrawn tail, mid-line); at the start of the
//!   line it does nothing.
//! - Kill removes the whole edit buffer regardless of cursor position,
//!   echoing `\x08 \x08` per character of the line just removed (plus
//!   the bytes from the cursor to the end of the display, first, to
//!   park the terminal's own cursor there).
//! - `VINTR` (with `ISIG`) discards the edit buffer, echoes `^C\r\n` and
//!   yields [`Action::Interrupt`].
//! - `VEOF` on an empty line yields [`Action::Eof`]; on a non-empty line it
//!   sends the partial line to the child with no newline (POSIX: the bytes
//!   are made available to a reader at once) and echoes nothing.
//! - The edit buffer holds at most [`MAX_LINE`] bytes; further characters
//!   are dropped (not echoed) until a newline, erase, kill, `VINTR` or
//!   `VEOF`.
//! - Escape sequences (CSI `ESC [ ... final` and SS3 `ESC O final`) are
//!   parsed instead of being stored and echoed as plain bytes (#49.2). A
//!   recognised key becomes an internal key event: `Left`/`Right`/
//!   `Home`/`End`/`Delete` get real editing behaviour (#49.3, below);
//!   `Up`/`Down` walk the sent-line history (#49.4, below). A lone
//!   `ESC`, `ESC` followed by a byte that is neither `[` nor `O`, an
//!   unrecognised final byte, or a `~` with an
//!   unsupported parameter are all dropped the same way: never buffered
//!   into the line, never sent to the child, never echoed. The parser's
//!   state (and any partial numeric parameter) survives across separate
//!   [`Terminal::input`] calls, exactly as `after_cr` already does, so a
//!   sequence split across packets (`ESC`, then `[`, then `A`) still
//!   resolves as one key. A second `ESC` always restarts the parser (so
//!   `ESC ESC [ A` is just one swallowed key); any other byte right
//!   after a lone `ESC` or `ESC O` is dropped together with it (`ESC`
//!   followed by Ctrl-C or a newline does not reach the line or the
//!   child -- no re-parsing). Mid-CSI-parameter, a byte outside the CSI
//!   grammar abandons the sequence and IS re-parsed from scratch (so
//!   `ESC [` followed by, say, a plain character starts that character
//!   fresh, and `ESC [` followed by Ctrl-C still interrupts). Raw mode is
//!   unaffected: `ESC` and everything after it pass straight through
//!   like any other raw-mode byte.
//! - **Cursor and mid-line editing (#49.3).** `Terminal` keeps a cursor:
//!   a *character* index into the edit buffer (`0..=`the number of UTF-8
//!   characters in it), not a byte offset. `Left`/`Right`/`Home`/`End`
//!   move it; an ordinary byte inserts at it (not just at the end); DEL/
//!   BS/`VERASE` erase the character immediately before it; the `Delete`
//!   key removes the character under it. Every one of these moves or
//!   erases a whole UTF-8 character, never a lone byte of one -- a
//!   multibyte character arriving one byte at a time still lands, moves
//!   and erases as a single unit, generalising the old end-of-buffer-only
//!   `erase_char`. An insert holds a multibyte lead byte in a small
//!   pending buffer until its continuation bytes have all arrived (even
//!   across separate `input` calls) before splicing it in and echoing
//!   it with the tail redraw, so the client is never shown a sequence
//!   broken by whatever comes after it in the line. There is no
//!   East-Asian wide-character or
//!   combining-mark width: every character occupies exactly one display
//!   column, *except* an ECHOCTL-echoed control character (#49.5, below),
//!   which occupies two (tracked by the internal `display_width` method,
//!   the one place that distinction is made; every column-counting call
//!   site goes through it instead of assuming "1" inline). A line
//!   wider than the terminal's `cols` has no wrap/scroll handling -- the
//!   client's own wrapping takes over and this module's column counting
//!   (and so its backspace math) is then wrong, the same documented
//!   limit zsshd has. Enter, VEOF and kill are unaffected by *where* the
//!   cursor sits: Enter and a non-empty-line VEOF still send the *whole*
//!   buffered line (VEOF with no trailing newline, resetting the cursor
//!   to 0 with no echo); kill (`VKILL`/Ctrl-U) still removes the whole
//!   line regardless of cursor position, echoing the bytes from the
//!   cursor to the end of the display (to park the terminal's own cursor
//!   there) followed by the existing per-character `\x08 \x08` erase,
//!   once per display column of the line just removed. Insert, erase-
//!   before-cursor and Delete-at-cursor redraw only the tail (the bytes
//!   after the edit) and then backspace over its columns, rather than
//!   repainting the whole line.
//! - **History (#49.4).** `Terminal` keeps a bounded, deduped ring of
//!   previously sent lines (newest last, capacity `HIST_MAX`) and a walk
//!   index into it, both surviving across `input` calls exactly as
//!   `after_cr`/`esc` do. A line ended by `Enter` is pushed onto it when
//!   `ECHO` is on (a line typed with `ECHO` off -- a password -- never
//!   lands in history) and is not pushed if it is identical to the most
//!   recent entry (consecutive-repeat dedupe only); a `VEOF`-flushed
//!   partial line is never pushed either. Pushing past `HIST_MAX` drops
//!   the oldest entry. `Up` walks to the next older entry (a no-op with
//!   no older entry, including on empty history); `Down` walks back
//!   toward the newest, and past the newest restores an empty line --
//!   including when not currently walking, so `Down` on an untouched or
//!   freshly-typed line clears it (matches zsshd; there is no draft to
//!   protect, see below). Pressing `Down` again once the line is
//!   already empty is then a true no-op. Either key replaces the
//!   *whole* edit buffer with a full-line replace redraw: erase the
//!   display from the cursor to the end of the old line (the same
//!   erase-every-column echo `kill_line` already uses), then echo the
//!   new content; the cursor ends at the end of the replaced line
//!   (matching zsshd and the readline family -- not otherwise specified
//!   by the design). The line being walked away from is never saved as
//!   a draft -- `Up` discards
//!   whatever was typed or walked to, with no way back except retyping.
//!   `VINTR` resets the walk to "not walking"; sending a line (whether or
//!   not it was actually pushed) resets it to the newest as well. A
//!   `VEOF`-flushed partial line does neither -- the design left this
//!   case unspecified, and the implemented behaviour is that a walk in
//!   progress survives a `VEOF` flush untouched (so a later `Up`/`Down`
//!   continues from wherever it was).
//! - **ECHOCTL (#49.5).** With `ECHO` and `ECHOCTL` both on, a control
//!   byte (`iscntrl`, i.e. `0x00..=0x1f` or `0x7f`) other than TAB, CR or
//!   NL echoes as two bytes, `^` followed by the byte with bit `0x40`
//!   flipped (`0x00` -> `^@` ... `0x1a` -> `^Z` ... `0x1f` -> `^_`; DEL
//!   `0x7f` -> `^?`), instead of its raw byte. TAB echoes as itself, one
//!   column, same as any ordinary character (the explicit `c != '\t'`
//!   guard real ttys use); CR and NL never reach this path at all --
//!   in line mode they are the line terminators, handled before a byte
//!   ever becomes an ordinary character. The byte stays exactly as typed
//!   in the edit buffer either way -- only its echo changes -- so a
//!   `^X`-echoed byte is one *character* (what the cursor counts, what
//!   gets erased as one unit) but two display *columns* (what `verase`,
//!   `Delete`, redraw and cursor movement all backspace/blank over,
//!   via `display_width`/`render_echo` below). `VINTR`'s own echo (the
//!   fixed `^C\r\n`) is unaffected either way -- it already hardcodes
//!   the `^C` ECHOCTL would have produced for `0x03` and stays
//!   independent of the `echoctl` mode. `ECHOCTL` off: a control byte
//!   echoes as its raw byte, exactly as every mode before #49.5.
//!
//! Tab completion is not done here: `sh` switches to raw mode and runs brush's own
//! editor and completer (`contrib/sh`, #144); this line mode knows nothing of the
//! shell's builtins, PATH or working directory.
//!
//! **Known limits, out of scope for #24/#49** (zsshd has the editing feature in each
//! case; psshd's line editor does not): no ESC-prefix timeout, so a standalone `ESC` key press (not the
//! start of a CSI/SS3 sequence) is swallowed rather than delivered -- a real terminal
//! waits ~50 ms before treating a lone `ESC` byte as a key in its own right, and this
//! module has no such timer; no East-Asian wide-character or combining-mark display
//! width (above).
//!
//! Echo bytes go through the same `ONLCR` mapping as child output, so an
//! echoed newline is `\r\n` when `ONLCR` is set.
//!
//! Mode-change API (#131.1): a child linking the runtime shim (#132) can
//! change these modes at runtime (`tcsetattr`, over the control descriptor
//! `docs/terminal.md` "Emulated PTY (#107)" design calls (a)/(e)).
//! [`Terminal::set_modes`] applies such a request; [`Terminal::modes`]
//! keeps reporting the live value. The session's original `pty-req` modes
//! are kept separately ([`Terminal::pty_req_modes`]) and
//! [`Terminal::restore_modes`] puts them back -- the automatic `stty sane`
//! on child exit (#131.5).

use std::borrow::Cow;

/// Longest line the edit buffer holds (bytes, newline excluded).
pub const MAX_LINE: usize = 4096;

/// Bound on the sent-line history ring (#49.4 design: a round modern
/// default; zsshd uses 64, either is fine). Pushing past this drops the
/// oldest entry.
const HIST_MAX: usize = 100;

/// RFC 4254 section 8 opcodes this module reads. 0 is `TTY_OP_END`.
pub mod opcode {
    pub const TTY_OP_END: u8 = 0;
    pub const VINTR: u8 = 1;
    pub const VERASE: u8 = 3;
    pub const VKILL: u8 = 4;
    pub const VEOF: u8 = 5;
    pub const ICRNL: u8 = 36;
    pub const ISIG: u8 = 50;
    pub const ICANON: u8 = 51;
    pub const ECHO: u8 = 53;
    pub const ECHOCTL: u8 = 60;
    pub const ONLCR: u8 = 72;
}

const BS: u8 = 0x08;
const DEL: u8 = 0x7f;
const CR: u8 = b'\r';
const NL: u8 = b'\n';
const ESC: u8 = 0x1b;
const ERASE_ECHO: &[u8] = b"\x08 \x08";
const INTR_ECHO: &[u8] = b"^C\r\n";

/// Whether `c` is a byte ECHOCTL (#49.5) renders as `^X` rather than
/// itself: `iscntrl` except TAB (`n_tty.c` `echo_char`'s guard
/// `L_ECHOCTL && iscntrl(c) && c != '\t'`), and -- defensively, since
/// neither ever reaches here (see below) -- except CR and NL, the line
/// terminators. `char::is_ascii_control` is exactly the byte-level
/// `iscntrl` test here: every character this module ever stores that
/// originated from a *multibyte* UTF-8 sequence decodes to a code point
/// `>= 0x80`, which `is_ascii_control` already excludes, so this never
/// mistakes a two-, three- or four-byte character for a one-byte control
/// code. CR and NL never actually reach this function: `input_line_normal`
/// intercepts both before a byte ever becomes an ordinary character (they
/// end a line instead), so the edit buffer never stores one.
fn is_echoctl_char(c: char) -> bool {
    c.is_ascii_control() && c != '\t' && c != '\r' && c != '\n'
}

/// Whether `b` is a line-buffer byte [`is_echoctl_char`] would call true
/// once decoded -- the byte-level twin used by [`Terminal::render_echo`],
/// which works directly on raw buffer bytes rather than decoding them.
/// Every [`is_echoctl_char`] character is a single ASCII byte (multibyte
/// UTF-8 never decodes into the control range), so the two tests agree
/// byte-for-byte.
fn is_echoctl_byte(b: u8) -> bool {
    (b < 0x20 || b == DEL) && b != b'\t' && b != CR && b != NL
}

impl Terminal {
    /// Display width, in terminal columns, of one already-decoded
    /// character from the edit buffer (#49.3's cursor model). One UTF-8
    /// character is one column -- no East-Asian wide width, no combining
    /// marks, the documented approximation -- **except** an
    /// [`is_echoctl_char`] control byte with `ECHOCTL` on (#49.5 design
    /// section 2): that one character echoes as two bytes, `^` +
    /// `(byte ^ 0x40)`, so it occupies two columns. This method checks
    /// only `echoctl`, not `echo`: every caller already only *uses* a
    /// width when `self.modes.echo` is true (the surrounding `if
    /// self.modes.echo` at each call site), the same way the pre-#49.5
    /// code never asked "is anyone even looking" before counting -- a
    /// width computed with echo off is simply discarded, never wrong.
    /// With `ECHOCTL` off, or the character not a control byte, this is
    /// 1, same as before #49.5. Every column-counting call site goes
    /// through this method instead of assuming "1" inline, which is what
    /// lets erase/Delete/redraw/cursor movement all account for the
    /// two-column case by construction rather than by a special case at
    /// each site.
    fn display_width(&self, c: char) -> usize {
        if self.modes.echoctl && is_echoctl_char(c) {
            2
        } else {
            1
        }
    }

    /// Render raw bytes straight from the edit buffer (`line`, or a
    /// history entry about to replace it) as what the client should see
    /// on a redraw (#49.5 design section 6): unchanged when `ECHOCTL` is
    /// off, or with every [`is_echoctl_byte`] byte expanded to its
    /// two-byte `^X` form (`^` + `byte ^ 0x40`; DEL -> `^?`) when it is
    /// on. The buffer itself never changes -- only the echo does -- so
    /// every redraw site that re-echoes buffer content (insert's tail,
    /// erase/Delete's tail, a cursor key retyping the character it moves
    /// over, kill/history's full-line erase-and-replace) goes through
    /// this instead of copying `line`'s bytes directly, or a control
    /// character already sitting in the tail would echo as its raw byte
    /// on a redraw even with `ECHOCTL` on.
    fn render_echo(&self, raw: &[u8]) -> Vec<u8> {
        if !self.modes.echoctl {
            return raw.to_vec();
        }
        let mut out = Vec::with_capacity(raw.len());
        for &b in raw {
            if is_echoctl_byte(b) {
                out.push(b'^');
                out.push(b ^ 0x40);
            } else {
                out.push(b);
            }
        }
        out
    }
}

/// Whether `b` is the first byte of a UTF-8 character, i.e. anything but
/// a continuation byte (`0x80..=0xbf`). Used to find character
/// boundaries in the edit buffer by inspecting bytes directly rather
/// than decoding the buffer as UTF-8, so a malformed or still-partial
/// multibyte sequence (one whose continuation bytes have not all
/// arrived yet) still has well-defined boundaries -- the same tolerance
/// the old `erase_char` already had.
fn is_char_lead(b: u8) -> bool {
    b & 0xc0 != 0x80
}

/// Expected total byte length (RFC 3629) of the UTF-8 character led by
/// `b`: 1 for ASCII, 2/3/4 for a multibyte lead. `None` for a byte that
/// cannot start one (a continuation byte, or `0xf8..=0xff`, invalid in
/// UTF-8) -- a caller treats that the same as `Some(1)` (its own
/// one-byte "character"), never rejecting it outright, matching this
/// module's existing tolerance for malformed input.
fn utf8_seq_len(b: u8) -> Option<usize> {
    match b {
        0x00..=0x7f => Some(1),
        0xc0..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf7 => Some(4),
        _ => None,
    }
}

/// Where the line-mode escape parser (#49.2) is, mid-sequence. `None` on
/// [`Terminal::esc`] means "not in a sequence" (the common case); this
/// enum only names the three states reached from `ESC`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscState {
    /// Saw `ESC`; waiting for `[` (CSI) or `O` (SS3).
    Esc,
    /// Saw `ESC [`; accumulating parameter bytes, waiting for the final
    /// byte.
    Csi,
    /// Saw `ESC O`; waiting for the one final byte.
    Ss3,
}

/// A recognised escape-sequence key (#49.2). `Left`/`Right`/`Home`/`End`/
/// `Delete` move or edit the line (#49.3); `Up`/`Down` walk the sent-line
/// history (#49.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
}

/// Resolve a CSI final byte (`0x40..=0x7e`) plus whatever parameter bytes
/// were accumulated, per the design's grammar: `A`/`B`/`C`/`D`/`H`/`F`
/// directly, or `~` with a numeric parameter of 1/7 (Home), 4/8 (End) or
/// 3 (Delete). Anything else -- including `~` with no parameter or an
/// unsupported one -- is not recognised.
fn csi_key(final_byte: u8, params: &[u8]) -> Option<Key> {
    match final_byte {
        b'A' => Some(Key::Up),
        b'B' => Some(Key::Down),
        b'C' => Some(Key::Right),
        b'D' => Some(Key::Left),
        b'H' => Some(Key::Home),
        b'F' => Some(Key::End),
        b'~' => match parse_param(params) {
            Some(1 | 7) => Some(Key::Home),
            Some(4 | 8) => Some(Key::End),
            Some(3) => Some(Key::Delete),
            _ => None,
        },
        _ => None,
    }
}

/// Resolve an SS3 final byte: the cursor keys plus Home/End, same letters
/// as CSI's non-`~` cases.
fn ss3_key(final_byte: u8) -> Option<Key> {
    match final_byte {
        b'A' => Some(Key::Up),
        b'B' => Some(Key::Down),
        b'C' => Some(Key::Right),
        b'D' => Some(Key::Left),
        b'H' => Some(Key::Home),
        b'F' => Some(Key::End),
        _ => None,
    }
}

/// Parse a CSI parameter buffer as a single decimal number. `None` for an
/// empty buffer or one holding anything but ASCII digits (a multi-param
/// `;`-separated or private-sequence buffer is out of scope -- the design
/// only recognises a single simple numeric parameter).
fn parse_param(params: &[u8]) -> Option<u32> {
    if params.is_empty() || !params.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(params).ok()?.parse().ok()
}

/// The terminal modes psshd honours. `None` for a control character means
/// disabled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Modes {
    pub echo: bool,
    pub icanon: bool,
    pub isig: bool,
    pub icrnl: bool,
    pub onlcr: bool,
    /// ECHOCTL (opcode 60, #49.5): with `echo` also on, echo a control
    /// character other than TAB/CR/NL as `^X` instead of its raw byte.
    pub echoctl: bool,
    pub vintr: Option<u8>,
    pub veof: Option<u8>,
    pub verase: Option<u8>,
    pub vkill: Option<u8>,
}

impl Default for Modes {
    fn default() -> Self {
        Modes {
            echo: true,
            icanon: true,
            isig: true,
            icrnl: true,
            onlcr: true,
            echoctl: true,
            vintr: Some(0x03),
            veof: Some(0x04),
            verase: Some(DEL),
            vkill: Some(0x15),
        }
    }
}

impl Modes {
    /// Build from a `pty-req` mode list of (opcode, value) pairs, starting
    /// from the defaults. Unknown opcodes are ignored. `TTY_OP_END` entries
    /// are skipped, not treated as the end: russh hands the server a fixed
    /// 130-entry array in which an opcode it does not know stays
    /// `TTY_OP_END` while later entries still hold real modes (russh
    /// 0.65.2 `src/server/encrypted.rs`, pty-req parsing).
    pub fn from_opcodes<I>(modes: I) -> Modes
    where
        I: IntoIterator<Item = (u8, u32)>,
    {
        let mut m = Modes::default();
        for (code, value) in modes {
            let flag = value != 0;
            match code {
                opcode::VINTR => m.vintr = cc(value),
                opcode::VERASE => m.verase = cc(value),
                opcode::VKILL => m.vkill = cc(value),
                opcode::VEOF => m.veof = cc(value),
                opcode::ICRNL => m.icrnl = flag,
                opcode::ISIG => m.isig = flag,
                opcode::ICANON => m.icanon = flag,
                opcode::ECHO => m.echo = flag,
                opcode::ECHOCTL => m.echoctl = flag,
                opcode::ONLCR => m.onlcr = flag,
                _ => {}
            }
        }
        m
    }
}

/// A control-character value from the mode list: 0 and 255 are the
/// disabled markers (`_POSIX_VDISABLE` on Linux and the BSDs), and a value
/// that does not fit a byte cannot name a key.
fn cc(value: u32) -> Option<u8> {
    match value {
        1..=254 => Some(value as u8),
        _ => None,
    }
}

/// What the caller must do with one chunk of client input, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send these bytes back to the client (already `ONLCR`-mapped).
    Echo(Vec<u8>),
    /// Write these bytes to the child's stdin: a completed line with its
    /// trailing `\n`, a `VEOF`-flushed partial line, or raw-mode bytes.
    Child(Vec<u8>),
    /// `VINTR` with `ISIG` set: interrupt the running command.
    Interrupt,
    /// `VEOF` on an empty line: end of input for the child.
    Eof,
}

/// One session's terminal state: what `pty-req` asked for, the current
/// size, and the line-mode edit buffer.
#[derive(Clone, Debug)]
pub struct Terminal {
    term: String,
    cols: u32,
    rows: u32,
    modes: Modes,
    /// The modes the session's `pty-req` asked for (#131.1), captured once
    /// at construction and never changed by [`Terminal::set_modes`]. A
    /// child under the shim (#132) can change `modes` at will (`tcsetattr`
    /// over the control descriptor, #107.3 design call (a)/(e)); this is
    /// what [`Terminal::restore_modes`] puts back on child exit (#131.5's
    /// automatic `stty sane`).
    pty_req_modes: Modes,
    line: Vec<u8>,
    /// Line mode with ICRNL: the previous input byte was a CR taken as a
    /// newline, so an LF right after it is swallowed. Survives across
    /// `input` calls (CR and LF can arrive in separate packets).
    after_cr: bool,
    /// Line mode's escape-sequence parser state (#49.2): `None` when not
    /// mid-sequence. Survives across `input` calls exactly as `after_cr`
    /// does, so a sequence split across packets still resolves as one
    /// key.
    esc: Option<EscState>,
    /// CSI parameter bytes accumulated so far (digits and `;`; other
    /// parameter/intermediate bytes are tolerated but not stored). Only
    /// meaningful while `esc == Some(EscState::Csi)`.
    esc_params: Vec<u8>,
    /// Line mode's cursor (#49.3): a *character* index into `line`
    /// (`0..=` the number of UTF-8 characters currently in it), not a
    /// byte offset -- `line.len()` counts bytes, this counts characters.
    /// Survives across `input` calls exactly as `after_cr`/`esc` do.
    /// Reset to 0 wherever `line` is cleared (a completed line, a
    /// non-empty `VEOF` flush, `VINTR`, kill), since a cleared buffer
    /// has nothing left to point into.
    cursor: usize,
    /// Bytes of one character being inserted at the cursor, not yet
    /// spliced into `line` (#49.3): a multibyte lead byte starts this
    /// buffer and waits for its continuation bytes rather than echoing
    /// (and redrawing the tail past) a sequence the client cannot yet
    /// decode. Flushed -- inserted and echoed as one unit -- once every
    /// expected byte ([`utf8_seq_len`] of the first byte) has arrived,
    /// or at once for an ASCII byte. Empty when not mid-character.
    /// Survives across `input` calls exactly as `after_cr`/`esc` do.
    pending_insert: Vec<u8>,
    /// Bounded, deduped ring of previously sent lines (#49.4), newest
    /// last, capped at [`HIST_MAX`] entries (pushing past the cap drops
    /// the oldest). Populated only from a line ended by `Enter` while
    /// `ECHO` is on; a `VEOF`-flushed partial line never lands here.
    history: Vec<Vec<u8>>,
    /// Where the history walk is, `0..=history.len()`. `history.len()`
    /// means "not walking" (the position one past the newest entry,
    /// mirroring zsshd's `hist_pos == hist_count`); any smaller value is
    /// an index into `history`. Reset to `history.len()` by `VINTR` and
    /// by sending a line (#49.4 design's "Reset"). Survives across
    /// `input` calls exactly as `after_cr`/`esc`/`cursor` do.
    history_walk: usize,
}

impl Terminal {
    pub fn new(term: &str, cols: u32, rows: u32, modes: Modes) -> Terminal {
        Terminal {
            term: term.to_owned(),
            cols,
            rows,
            modes,
            pty_req_modes: modes,
            line: Vec::new(),
            after_cr: false,
            esc: None,
            esc_params: Vec::new(),
            cursor: 0,
            pending_insert: Vec::new(),
            history: Vec::new(),
            history_walk: 0,
        }
    }

    /// Convenience over [`Terminal::new`] for a raw `pty-req` mode list.
    pub fn from_pty_req<I>(term: &str, cols: u32, rows: u32, modes: I) -> Terminal
    where
        I: IntoIterator<Item = (u8, u32)>,
    {
        Terminal::new(term, cols, rows, Modes::from_opcodes(modes))
    }

    pub fn term(&self) -> &str {
        &self.term
    }

    pub fn cols(&self) -> u32 {
        self.cols
    }

    pub fn rows(&self) -> u32 {
        self.rows
    }

    pub fn modes(&self) -> &Modes {
        &self.modes
    }

    /// The session's original `pty-req` modes (#131.1), unaffected by any
    /// [`Terminal::set_modes`] call so far. `Modes` is the same shape the
    /// shim exchanges over the control descriptor (`crate::ptyctl::Message::
    /// TermiosReply`/`TermiosSet`, #107.5): there is no separate termios
    /// struct to convert to or from on this side.
    pub fn pty_req_modes(&self) -> Modes {
        self.pty_req_modes
    }

    /// Apply a requested mode set: the shim's `tcsetattr` (#107.3 design
    /// call (e)), carried over the control descriptor as `crate::ptyctl::
    /// Message::TermiosSet`'s `modes` field. Takes effect at once for
    /// every later [`Terminal::input`]/[`Terminal::output`] call. Does not
    /// touch [`Terminal::pty_req_modes`] or the pending edit buffer -- a
    /// caller honouring `TCSAFLUSH`'s "discard pending input" (design (g))
    /// clears that separately, since whether to discard is a property of
    /// the request, not of the mode values themselves. A non-empty
    /// [`Terminal::pending_line`] at an ICANON-off switch is delivered to
    /// the child by the next [`Terminal::input`] (#144).
    /// Clears `after_cr` (an ICRNL CR/LF split survives only within one
    /// mode) so a later line-mode LF is never wrongly swallowed by a CR
    /// seen before an intervening mode switch. Clears any pending
    /// escape-sequence state (#49.2) and any not-yet-complete multibyte
    /// insert (#49.3's `pending_insert`) the same way -- a half-seen
    /// sequence does not survive a mode switch. An `echoctl` toggle
    /// (#49.5) mid-line is not repainted: the client's screen already shows
    /// whatever width the *old* `echoctl` produced for any control bytes
    /// already in `self.line`, and nothing here repaints the line to
    /// match the new value -- only a later edit or redraw recomputes
    /// columns, now under the new setting.
    pub fn set_modes(&mut self, modes: Modes) {
        self.modes = modes;
        self.after_cr = false;
        self.esc = None;
        self.esc_params.clear();
        self.pending_insert.clear();
    }

    /// Put the session's `pty-req` modes back (#131.5's automatic
    /// `stty sane` on every child-exit path, clean or crashed). Returns
    /// the restored modes so the caller can klog them.
    pub fn restore_modes(&mut self) -> Modes {
        self.modes = self.pty_req_modes;
        self.after_cr = false;
        self.esc = None;
        self.esc_params.clear();
        self.pending_insert.clear();
        self.modes
    }

    /// The line-mode edit buffer (what has been typed and not yet sent).
    pub fn pending_line(&self) -> &[u8] {
        &self.line
    }

    /// A `window-change`: record the new size.
    pub fn resize(&mut self, cols: u32, rows: u32) {
        self.cols = cols;
        self.rows = rows;
    }

    /// Map child output (or echo) for the client: with `ONLCR`, every NL
    /// becomes CR NL. Borrows the input when nothing changes.
    pub fn output<'a>(&self, bytes: &'a [u8]) -> Cow<'a, [u8]> {
        map_onlcr(self.modes.onlcr, bytes)
    }

    /// Run one chunk of client input through the line discipline.
    pub fn input(&mut self, bytes: &[u8]) -> Vec<Action> {
        let mut out = Out {
            onlcr: self.modes.onlcr,
            actions: Vec::new(),
        };
        // Type-ahead left in the edit buffer by a switch to raw mode (#144:
        // `sh`'s editor does that at every prompt) goes to the child ahead of
        // the next keystroke, unechoed, as a tty hands its canonical buffer
        // to a raw reader.
        if !self.modes.icanon && !bytes.is_empty() && !self.line.is_empty() {
            let line = std::mem::take(&mut self.line);
            self.cursor = 0;
            // An interrupt discards pending input instead, as a tty does.
            if !self.is_intr(bytes[0]) {
                out.child(&line);
            }
        }
        for &b in bytes {
            if self.modes.icanon {
                self.input_line(b, &mut out);
            } else {
                self.input_raw(b, &mut out);
            }
        }
        out.actions
    }

    fn is_intr(&self, b: u8) -> bool {
        self.modes.isig && self.modes.vintr == Some(b)
    }

    fn input_raw(&mut self, b: u8, out: &mut Out) {
        if self.is_intr(b) {
            if self.modes.echo {
                out.echo_fixed(INTR_ECHO);
            }
            out.push(Action::Interrupt);
            return;
        }
        let b = if self.modes.icrnl && b == CR { NL } else { b };
        if self.modes.echo {
            out.echo_typed(b);
        }
        out.child(&[b]);
    }

    fn input_line(&mut self, b: u8, out: &mut Out) {
        let after_cr = std::mem::replace(&mut self.after_cr, false);
        match self.esc {
            None => self.dispatch_line_byte(b, after_cr, out),
            Some(state) => self.input_escape(state, b, after_cr, out),
        }
    }

    /// Not currently mid-escape-sequence: either start one (`ESC`) or run
    /// the byte through ordinary line-mode processing. Shared between a
    /// fresh byte and a byte that just abandoned a pending CSI/SS3
    /// sequence and must be re-parsed from scratch (the design's "a
    /// second ESC, or any byte outside the grammar, ... re-enters the
    /// parser at that byte").
    fn dispatch_line_byte(&mut self, b: u8, after_cr: bool, out: &mut Out) {
        if b == ESC {
            // Starting an escape sequence abandons any not-yet-complete
            // multibyte insert the same way `input_line_normal` already
            // does for an ordinary non-continuation byte (#49.3 review
            // fix) -- `ESC` never reaches `input_line_normal` itself
            // (it is intercepted here), so that check alone would miss
            // this path and leave a stale pending sequence sitting
            // behind a cursor key.
            self.flush_pending_insert(out);
            self.esc = Some(EscState::Esc);
            self.esc_params.clear();
            return;
        }
        self.input_line_normal(b, after_cr, out);
    }

    /// Advance the escape-sequence parser (#49.2) by one byte. `state` is
    /// `self.esc`'s value at entry (already taken out of `Option` by the
    /// caller for convenience).
    fn input_escape(&mut self, state: EscState, b: u8, after_cr: bool, out: &mut Out) {
        match state {
            EscState::Esc => match b {
                b'[' => {
                    self.esc = Some(EscState::Csi);
                    self.esc_params.clear();
                }
                b'O' => self.esc = Some(EscState::Ss3),
                _ => {
                    // `ESC` + anything else: drop both, unless the byte
                    // is itself a second `ESC`, which restarts the parser
                    // at that byte (equivalent to staying in `Esc`).
                    self.esc = None;
                    if b == ESC {
                        self.dispatch_line_byte(b, after_cr, out);
                    }
                }
            },
            EscState::Csi => match b {
                // Parameter bytes: digits and `;` matter and are kept
                // (bounded -- #49.2 only ever reads a single short
                // numeric parameter); the rest of this range
                // (private-sequence markers such as `<`/`=`/`>`/`?`) is
                // tolerated and ignored, same as the intermediate-byte
                // range below.
                0x30..=0x3f => {
                    if (b.is_ascii_digit() || b == b';') && self.esc_params.len() < 16 {
                        self.esc_params.push(b);
                    }
                }
                0x20..=0x2f => {}
                0x40..=0x7e => {
                    self.esc = None;
                    let key = csi_key(b, &self.esc_params);
                    self.esc_params.clear();
                    if let Some(key) = key {
                        self.apply_key(key, out);
                    }
                    // An unrecognised final (or `~` with an unsupported
                    // parameter) is simply dropped.
                }
                _ => {
                    // Outside the CSI grammar (a control byte, another
                    // `ESC`, DEL, or anything above 0x7e): abandon this
                    // sequence and re-parse the byte from scratch.
                    self.esc = None;
                    self.esc_params.clear();
                    self.dispatch_line_byte(b, after_cr, out);
                }
            },
            EscState::Ss3 => {
                self.esc = None;
                match ss3_key(b) {
                    Some(key) => self.apply_key(key, out),
                    None if b == ESC => self.dispatch_line_byte(b, after_cr, out),
                    // An unrecognised final just drops the whole sequence.
                    None => {}
                }
            }
        }
    }

    fn input_line_normal(&mut self, b: u8, after_cr: bool, out: &mut Out) {
        if !self.pending_insert.is_empty() {
            if !is_char_lead(b) {
                // A continuation byte of the pending multibyte
                // character: extend it, completing (inserting and
                // echoing it as one unit) once every expected byte has
                // arrived (#49.3 review fix: a lead byte never reaches
                // the client without its continuation bytes right
                // behind it, even with a non-empty tail to redraw).
                self.pending_insert.push(b);
                let want = utf8_seq_len(self.pending_insert[0]).unwrap_or(1);
                if self.pending_insert.len() >= want {
                    self.flush_pending_insert(out);
                }
                return;
            }
            // Not a continuation byte: the pending sequence is
            // abandoned (a malformed or truncated client send) -- flush
            // whatever arrived so far as its own character before
            // handling `b` on its own.
            self.flush_pending_insert(out);
        }
        if self.is_intr(b) {
            self.line.clear();
            self.cursor = 0;
            // #49.4 design "Reset": VINTR resets the walk to "not
            // walking".
            self.history_walk = self.history.len();
            if self.modes.echo {
                out.echo_fixed(INTR_ECHO);
            }
            out.push(Action::Interrupt);
            return;
        }
        let b = if self.modes.icrnl && b == CR {
            self.after_cr = true;
            NL
        } else if b == NL && after_cr {
            // Second half of CR LF: the CR already ended the line.
            return;
        } else {
            b
        };
        if b == NL {
            // The cursor is an editing affordance only: Enter always
            // sends the *whole* buffered line, regardless of where it
            // sits (#49.3 design section 2). Record it to history (#49.4)
            // before the trailing NL is appended -- history stores the
            // buffer as sent, newline excluded.
            self.record_history();
            self.line.push(NL);
            if self.modes.echo {
                out.echo_typed(NL);
            }
            out.child(&self.line);
            self.line.clear();
            self.cursor = 0;
            // #49.4 design "Reset": sending a line resets the walk to
            // the newest, whether or not `record_history` actually
            // pushed it (a dedup-skipped or ECHO-off line still ends the
            // walk the same way).
            self.history_walk = self.history.len();
        } else if self.modes.veof == Some(b) {
            if self.line.is_empty() {
                out.push(Action::Eof);
            } else {
                // Same "whole line, cursor position irrelevant" rule as
                // Enter, minus the trailing newline and the echo
                // (#49.3 design section 4).
                out.child(&self.line);
                self.line.clear();
                self.cursor = 0;
            }
        } else if b == DEL || b == BS || self.modes.verase == Some(b) {
            self.verase(out);
        } else if self.modes.vkill == Some(b) {
            self.kill_line(out);
        } else if self.line.len() + self.pending_insert.len() < MAX_LINE {
            self.pending_insert.push(b);
            if utf8_seq_len(b).unwrap_or(1) <= 1 {
                // ASCII, or a byte that cannot start a multibyte
                // sequence (treated, as before, as its own one-byte
                // character rather than rejected): complete at once.
                self.flush_pending_insert(out);
            }
        }
    }

    /// Act on a recognised cursor/Home/End/Delete/history key.
    fn apply_key(&mut self, key: Key, out: &mut Out) {
        match key {
            Key::Up => self.history_up(out),
            Key::Down => self.history_down(out),
            Key::Left => self.move_left(out),
            Key::Right => self.move_right(out),
            Key::Home => self.move_home(out),
            Key::End => self.move_end(out),
            Key::Delete => self.delete_key(out),
        }
    }

    // ----- byte offset / UTF-8 boundary helpers (#49.3) -----

    /// The byte offset in `line` of the character at `char_index`
    /// (`0..=char_len()`). `char_index == char_len()` (one past the
    /// last character, as `cursor` can be) resolves to `line.len()`.
    fn byte_offset(&self, char_index: usize) -> usize {
        let mut count = 0;
        for (i, &b) in self.line.iter().enumerate() {
            if is_char_lead(b) {
                if count == char_index {
                    return i;
                }
                count += 1;
            }
        }
        self.line.len()
    }

    /// Byte length of the character starting at `byte_offset` (which
    /// must be a character boundary, e.g. from [`Terminal::byte_offset`]
    /// and `< line.len()`): 1 plus however many continuation bytes
    /// follow.
    fn char_byte_len_at(&self, byte_offset: usize) -> usize {
        let mut len = 1;
        while byte_offset + len < self.line.len() && !is_char_lead(self.line[byte_offset + len]) {
            len += 1;
        }
        len
    }

    /// The byte offset of the character immediately before `byte_offset`
    /// (which must itself be a character boundary, `> 0`): walk back
    /// over continuation bytes to the lead byte that starts it.
    fn prev_char_start(&self, byte_offset: usize) -> usize {
        let mut i = byte_offset;
        while i > 0 {
            i -= 1;
            if is_char_lead(self.line[i]) {
                break;
            }
        }
        i
    }

    /// Decode the character starting at `byte_offset` (a character
    /// boundary, `< line.len()`). A malformed sequence (should not
    /// happen with a well-formed client, but this module never panics
    /// on one) decodes as U+FFFD, which still occupies exactly one
    /// character slot and one display column either way.
    fn char_at(&self, byte_offset: usize) -> char {
        let len = self.char_byte_len_at(byte_offset);
        std::str::from_utf8(&self.line[byte_offset..byte_offset + len])
            .ok()
            .and_then(|s| s.chars().next())
            .unwrap_or('\u{fffd}')
    }

    /// Total number of UTF-8 characters currently in `line` (what
    /// `cursor` ranges over, `0..=char_len()`).
    fn char_len(&self) -> usize {
        self.line.iter().filter(|&&b| is_char_lead(b)).count()
    }

    /// The raw bytes of `line` from character `from_char` to the end --
    /// the "tail" that a redraw reprints.
    fn tail_bytes(&self, from_char: usize) -> &[u8] {
        &self.line[self.byte_offset(from_char)..]
    }

    /// Display columns occupied by the characters from `from_char` to
    /// the end of `line` -- what a redraw backspaces over after
    /// reprinting [`Terminal::tail_bytes`].
    fn tail_columns(&self, from_char: usize) -> usize {
        let mut cols = 0;
        let mut pos = self.byte_offset(from_char);
        while pos < self.line.len() {
            cols += self.display_width(self.char_at(pos));
            pos += self.char_byte_len_at(pos);
        }
        cols
    }

    /// Display columns occupied by the characters from the start of
    /// `line` up to (not including) the current cursor -- what
    /// [`Terminal::move_home`] backspaces over.
    fn columns_before_cursor(&self) -> usize {
        let mut cols = 0;
        let mut pos = 0;
        for _ in 0..self.cursor {
            cols += self.display_width(self.char_at(pos));
            pos += self.char_byte_len_at(pos);
        }
        cols
    }

    // ----- cursor movement (#49.3) -----

    fn move_left(&mut self, out: &mut Out) {
        if self.cursor == 0 {
            return;
        }
        let byte_pos = self.byte_offset(self.cursor);
        let start = self.prev_char_start(byte_pos);
        let width = self.display_width(self.char_at(start));
        self.cursor -= 1;
        if self.modes.echo {
            out.echo_fixed(&vec![BS; width]);
        }
    }

    fn move_right(&mut self, out: &mut Out) {
        if self.cursor >= self.char_len() {
            return;
        }
        let byte_pos = self.byte_offset(self.cursor);
        let char_bytes = self.line[byte_pos..byte_pos + self.char_byte_len_at(byte_pos)].to_vec();
        self.cursor += 1;
        if self.modes.echo {
            let echoed = self.render_echo(&char_bytes);
            out.echo_fixed(&echoed);
        }
    }

    fn move_home(&mut self, out: &mut Out) {
        if self.cursor == 0 {
            return;
        }
        let cols = self.columns_before_cursor();
        self.cursor = 0;
        if self.modes.echo {
            out.echo_fixed(&vec![BS; cols]);
        }
    }

    fn move_end(&mut self, out: &mut Out) {
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        let bytes = self.render_echo(self.tail_bytes(self.cursor));
        self.cursor = len;
        if self.modes.echo {
            out.echo_fixed(&bytes);
        }
    }

    // ----- mid-line editing (#49.3) -----

    /// Insert `self.pending_insert` (one whole character's bytes -- a
    /// single ASCII byte, a complete multibyte sequence, or whatever
    /// arrived before an incomplete one was abandoned) at the cursor,
    /// generalising the old end-of-buffer-only push: the cursor moves
    /// past the one new character. Echoes those bytes, the redrawn
    /// tail, then backspaces over the tail's columns (design section 3)
    /// -- when the cursor is at the end of the line (ordinary typing)
    /// the tail is empty and this is exactly a plain echo. No-op if
    /// `pending_insert` is empty (nothing to flush).
    fn flush_pending_insert(&mut self, out: &mut Out) {
        if self.pending_insert.is_empty() {
            return;
        }
        let seq = std::mem::take(&mut self.pending_insert);
        let seq_len = seq.len();
        let byte_pos = self.byte_offset(self.cursor);
        self.line.splice(byte_pos..byte_pos, seq.iter().copied());
        self.cursor += 1;
        if !self.modes.echo {
            return;
        }
        let tail_cols = self.tail_columns(self.cursor);
        let mut echoed = self.render_echo(&seq);
        echoed.extend_from_slice(&self.render_echo(&self.line[byte_pos + seq_len..]));
        echoed.extend(std::iter::repeat_n(BS, tail_cols));
        out.echo_fixed(&echoed);
    }

    /// Remove the character immediately before the cursor (a whole
    /// UTF-8 sequence). Returns its display width, or `None` when the
    /// cursor was already at the start of the line (nothing to erase).
    fn erase_before_cursor(&mut self) -> Option<usize> {
        if self.cursor == 0 {
            return None;
        }
        let byte_pos = self.byte_offset(self.cursor);
        let start = self.prev_char_start(byte_pos);
        let width = self.display_width(self.char_at(start));
        self.line.drain(start..byte_pos);
        self.cursor -= 1;
        Some(width)
    }

    /// `VERASE`/Backspace/DEL: erase the character before the cursor and
    /// echo the tail redraw (design section 3) -- a leading backspace
    /// over the erased character's columns (the cursor moved back over
    /// it), the tail from the new cursor position, `erased_width`
    /// trailing spaces to blank the stale columns the shorter line
    /// leaves behind, then backspaces over `tail_columns + erased_width`.
    /// `erased_width` is 1 except an ECHOCTL-echoed control character
    /// (#49.5), which leaves two stale columns, not one, so it takes two
    /// of each -- this is the one site that would have under-erased a
    /// `^X` character if it had kept #49.3's original hardcoded single
    /// space/backspace. No-op (no echo) at the start of the line.
    fn verase(&mut self, out: &mut Out) {
        let Some(erased_width) = self.erase_before_cursor() else {
            return;
        };
        if !self.modes.echo {
            return;
        }
        let tail_cols = self.tail_columns(self.cursor);
        let tail_echo = self.render_echo(self.tail_bytes(self.cursor));
        let mut echoed = vec![BS; erased_width];
        echoed.extend_from_slice(&tail_echo);
        echoed.extend(std::iter::repeat_n(b' ', erased_width));
        echoed.extend(std::iter::repeat_n(BS, tail_cols + erased_width));
        out.echo_fixed(&echoed);
    }

    /// The `Delete` key: remove the character under the cursor (a whole
    /// UTF-8 sequence) and echo the tail redraw -- the same tail +
    /// blank + backspace pattern as [`Terminal::verase`] (generalised to
    /// `deleted_width` trailing spaces/backspaces the same way, #49.5),
    /// minus its leading backspace (the cursor itself does not move).
    /// No-op at the end of the line. (Ctrl-D is `VEOF`, handled by
    /// `input_line_normal` directly -- an empty line yields
    /// [`Action::Eof`], a non-empty one flushes the whole buffered line;
    /// it never reaches this function.)
    fn delete_key(&mut self, out: &mut Out) {
        if self.cursor >= self.char_len() {
            return;
        }
        let byte_pos = self.byte_offset(self.cursor);
        let seq_len = self.char_byte_len_at(byte_pos);
        let deleted_width = self.display_width(self.char_at(byte_pos));
        self.line.drain(byte_pos..byte_pos + seq_len);
        if !self.modes.echo {
            return;
        }
        let tail_cols = self.tail_columns(self.cursor);
        let mut echoed = self.render_echo(self.tail_bytes(self.cursor));
        echoed.extend(std::iter::repeat_n(b' ', deleted_width));
        echoed.extend(std::iter::repeat_n(BS, tail_cols + deleted_width));
        out.echo_fixed(&echoed);
    }

    /// `VKILL`/Ctrl-U: remove the whole line regardless of cursor
    /// position (design section 4), echoing the bytes from the cursor
    /// to the end of the displayed line (parking the terminal's own
    /// cursor there) followed by the existing per-character
    /// `\x08 \x08` erase, once per display column of the line just
    /// removed.
    fn kill_line(&mut self, out: &mut Out) {
        if self.line.is_empty() {
            return;
        }
        if self.modes.echo {
            let mut echoed = self.render_echo(self.tail_bytes(self.cursor));
            for _ in 0..self.tail_columns(0) {
                echoed.extend_from_slice(ERASE_ECHO);
            }
            out.echo_fixed(&echoed);
        }
        self.line.clear();
        self.cursor = 0;
    }

    // ----- history (#49.4) -----

    /// Push `self.line` (the buffer before the trailing NL) onto the
    /// history ring, called right before a completed line is sent. A
    /// no-op when `ECHO` is off (a typed password never lands in
    /// history, design section 5), when the line is empty (nothing
    /// useful to recall, matching zsshd's `len > 0` guard), or when it is
    /// identical to the most recent entry (consecutive-repeat dedupe
    /// only). Pushing past `HIST_MAX` drops the oldest entry.
    fn record_history(&mut self) {
        if !self.modes.echo || self.line.is_empty() {
            return;
        }
        if self.history.last().map(Vec::as_slice) == Some(self.line.as_slice()) {
            return;
        }
        if self.history.len() >= HIST_MAX {
            self.history.remove(0);
        }
        self.history.push(self.line.clone());
    }

    /// Replace the whole edit buffer with `new_line` via a full-line
    /// replace redraw (#49.4 design section 5; the history walk's only
    /// caller): echo the bytes from the cursor to the end of the
    /// *current* line, then one `ERASE_ECHO` triple per display column of
    /// the current line -- the same erase-every-column pattern
    /// [`Terminal::kill_line`] already uses to park the terminal's own
    /// cursor and blank the old content -- followed by `new_line`'s own
    /// bytes (both runs through [`Terminal::render_echo`], #49.5: a
    /// history entry can itself hold a control byte typed before it was
    /// recorded, which must echo as `^X` on recall exactly as it did the
    /// first time). The cursor ends at the end of the replaced line (not
    /// specified explicitly by the design; this matches zsshd and the
    /// readline family). Emits no `Action::Echo` at all when there is
    /// nothing to erase and nothing new to show (both the old and new
    /// line are empty), matching [`Terminal::kill_line`]'s already-empty
    /// no-op.
    fn replace_line(&mut self, new_line: Vec<u8>, out: &mut Out) {
        if self.modes.echo {
            let mut echoed = self.render_echo(self.tail_bytes(self.cursor));
            for _ in 0..self.tail_columns(0) {
                echoed.extend_from_slice(ERASE_ECHO);
            }
            echoed.extend_from_slice(&self.render_echo(&new_line));
            if !echoed.is_empty() {
                out.echo_fixed(&echoed);
            }
        }
        self.line = new_line;
        self.cursor = self.char_len();
    }

    /// `Up`: walk to the next older history entry. A no-op when already
    /// at the oldest entry, including on empty history (`history_walk ==
    /// 0` covers both -- #49.4 design).
    fn history_up(&mut self, out: &mut Out) {
        if self.history_walk == 0 {
            return;
        }
        self.history_walk -= 1;
        let entry = self.history[self.history_walk].clone();
        self.replace_line(entry, out);
    }

    /// `Down`: walk back toward the newest history entry. Past the
    /// newest (including when not currently walking) restores an empty
    /// line -- also then a no-op once the line is already empty, per
    /// [`Terminal::replace_line`]'s own no-op case.
    fn history_down(&mut self, out: &mut Out) {
        if self.history_walk + 1 < self.history.len() {
            self.history_walk += 1;
            let entry = self.history[self.history_walk].clone();
            self.replace_line(entry, out);
        } else {
            self.history_walk = self.history.len();
            self.replace_line(Vec::new(), out);
        }
    }
}

/// `ONLCR` over an owned buffer, for callers that hold a copy of the flag
/// rather than the [`Terminal`] (the exec relay, #24.3). With `onlcr` off,
/// or no NL in `bytes`, the same buffer comes back untouched.
pub fn map_output(onlcr: bool, bytes: Vec<u8>) -> Vec<u8> {
    if !onlcr || !bytes.contains(&NL) {
        return bytes;
    }
    map_onlcr(true, &bytes).into_owned()
}

fn map_onlcr(onlcr: bool, bytes: &[u8]) -> Cow<'_, [u8]> {
    if !onlcr || !bytes.contains(&NL) {
        return Cow::Borrowed(bytes);
    }
    let mut v = Vec::with_capacity(bytes.len() + 8);
    for &b in bytes {
        if b == NL {
            v.push(CR);
        }
        v.push(b);
    }
    Cow::Owned(v)
}

/// Collects actions, merging adjacent echo or child chunks so one `input`
/// call yields few, larger writes.
struct Out {
    onlcr: bool,
    actions: Vec<Action>,
}

impl Out {
    fn push(&mut self, a: Action) {
        self.actions.push(a);
    }

    /// Echo text that is already in terminal form (`^C\r\n`, `\x08 \x08`).
    fn echo_fixed(&mut self, bytes: &[u8]) {
        if let Some(Action::Echo(v)) = self.actions.last_mut() {
            v.extend_from_slice(bytes);
        } else {
            self.actions.push(Action::Echo(bytes.to_vec()));
        }
    }

    /// Echo one typed byte, through the `ONLCR` mapping.
    fn echo_typed(&mut self, b: u8) {
        if self.onlcr && b == NL {
            self.echo_fixed(b"\r\n");
        } else {
            self.echo_fixed(&[b]);
        }
    }

    fn child(&mut self, bytes: &[u8]) {
        if let Some(Action::Child(v)) = self.actions.last_mut() {
            v.extend_from_slice(bytes);
        } else {
            self.actions.push(Action::Child(bytes.to_vec()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn echo(b: &[u8]) -> Action {
        Action::Echo(b.to_vec())
    }

    fn child(b: &[u8]) -> Action {
        Action::Child(b.to_vec())
    }

    fn line_term() -> Terminal {
        Terminal::new("xterm-256color", 80, 24, Modes::default())
    }

    fn raw_modes() -> Modes {
        Modes {
            icanon: false,
            echo: false,
            icrnl: false,
            ..Modes::default()
        }
    }

    // ----- construction / modes -----

    #[test]
    fn defaults_match_a_cooked_tty() {
        let m = Modes::default();
        assert!(m.echo && m.icanon && m.isig && m.icrnl && m.onlcr && m.echoctl);
        assert_eq!(m.vintr, Some(0x03));
        assert_eq!(m.veof, Some(0x04));
        assert_eq!(m.verase, Some(0x7f));
        assert_eq!(m.vkill, Some(0x15));
    }

    #[test]
    fn from_opcodes_reads_rfc4254_values() {
        let m = Modes::from_opcodes([
            (opcode::VINTR, 0x07),
            (opcode::VERASE, 0x08),
            (opcode::VKILL, 0x0b),
            (opcode::VEOF, 0x1a),
            (opcode::ECHO, 0),
            (opcode::ICANON, 0),
            (opcode::ISIG, 0),
            (opcode::ICRNL, 0),
            (opcode::ONLCR, 0),
        ]);
        assert_eq!(
            m,
            Modes {
                echo: false,
                icanon: false,
                isig: false,
                icrnl: false,
                onlcr: false,
                vintr: Some(0x07),
                veof: Some(0x1a),
                verase: Some(0x08),
                vkill: Some(0x0b),
                ..Modes::default()
            }
        );
    }

    #[test]
    fn from_opcodes_keeps_defaults_ignores_unknown_and_skips_op_end() {
        // russh pads the list with TTY_OP_END and leaves one in place of an
        // opcode it does not know; later entries must still apply.
        let m = Modes::from_opcodes([
            (opcode::TTY_OP_END, 0),
            (2, 0x1c), // VQUIT: not honoured
            (200, 1),  // undefined
            (opcode::ECHO, 0),
            (opcode::TTY_OP_END, 0),
        ]);
        assert_eq!(
            m,
            Modes {
                echo: false,
                ..Modes::default()
            }
        );
    }

    #[test]
    fn disabled_control_chars() {
        let m = Modes::from_opcodes([
            (opcode::VINTR, 0),
            (opcode::VEOF, 255),
            (opcode::VKILL, 0x1_0000),
        ]);
        assert_eq!((m.vintr, m.veof, m.vkill), (None, None, None));
        let mut t = Terminal::new("vt100", 80, 24, m);
        // With VINTR/VEOF disabled, 0x03/0x04 are ordinary characters --
        // and `ECHOCTL` defaults on (#49.5), so they echo as `^C^D`, not
        // their raw bytes, same as any other control byte typed with no
        // special meaning.
        assert_eq!(t.input(b"\x03\x04"), vec![echo(b"^C^D")]);
        assert_eq!(t.pending_line(), b"\x03\x04");
    }

    #[test]
    fn getters_and_resize() {
        let mut t = Terminal::from_pty_req("xterm", 80, 24, [(opcode::ECHO, 0)]);
        assert_eq!((t.term(), t.cols(), t.rows()), ("xterm", 80, 24));
        assert!(!t.modes().echo);
        t.resize(132, 50);
        assert_eq!((t.cols(), t.rows()), (132, 50));
        assert_eq!(t.term(), "xterm");
    }

    // ----- line mode -----

    #[test]
    fn line_mode_echo_on() {
        let mut t = line_term();
        assert_eq!(t.input(b"ls"), vec![echo(b"ls")]);
        assert_eq!(t.input(b" -l\r"), vec![echo(b" -l\r\n"), child(b"ls -l\n")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn line_mode_echo_off() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        assert_eq!(t.input(b"secret\r"), vec![child(b"secret\n")]);
        assert_eq!(t.input(b"ab\x7f"), vec![]);
        assert_eq!(t.pending_line(), b"a");
    }

    #[test]
    fn several_lines_in_one_chunk() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        assert_eq!(t.input(b"a\rb\rc"), vec![child(b"a\nb\n")]);
        assert_eq!(t.pending_line(), b"c");
    }

    #[test]
    fn backspace_erases_and_echoes() {
        let mut t = line_term();
        t.input(b"abc");
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.input(b"\x08"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.pending_line(), b"a");
        assert_eq!(t.input(b"x\r"), vec![echo(b"x\r\n"), child(b"ax\n")]);
    }

    #[test]
    fn backspace_at_line_start_does_nothing() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x7f\x08\x7f"), vec![]);
        assert!(t.pending_line().is_empty());
        t.input(b"a");
        assert_eq!(t.input(b"\x7f\x7f"), vec![echo(b"\x08 \x08")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn custom_verase_also_erases() {
        let mut t = Terminal::from_pty_req("xterm", 80, 24, [(opcode::VERASE, 0x17)]);
        t.input(b"ab");
        assert_eq!(t.input(b"\x17"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.pending_line(), b"a");
    }

    #[test]
    fn erase_removes_a_whole_utf8_char() {
        let mut t = line_term();
        t.input("a\u{e9}\u{20ac}".as_bytes());
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.pending_line(), "a\u{e9}".as_bytes());
        t.input(b"\x7f");
        assert_eq!(t.pending_line(), b"a");
    }

    #[test]
    fn kill_line() {
        let mut t = line_term();
        t.input(b"abc");
        assert_eq!(t.input(b"\x15"), vec![echo(b"\x08 \x08\x08 \x08\x08 \x08")]);
        assert!(t.pending_line().is_empty());
        assert_eq!(t.input(b"\x15"), vec![]);
        assert_eq!(t.input(b"x\r"), vec![echo(b"x\r\n"), child(b"x\n")]);
    }

    #[test]
    fn type_ahead_goes_to_a_raw_reader_with_the_next_key() {
        let mut t = line_term();
        t.input(b"ls /da");
        t.set_modes(raw_modes());
        assert_eq!(t.input(b""), vec![]);
        assert_eq!(t.input(b"\t"), vec![child(b"ls /da\t")]);
        assert!(t.pending_line().is_empty());
        t.set_modes(Modes::default());
        assert_eq!(t.input(b"ok\r"), vec![echo(b"ok\r\n"), child(b"ok\n")]);

        // Raw mode with ISIG still on: Ctrl-C drops the type-ahead.
        t.input(b"stale");
        t.set_modes(raw_modes());
        assert_eq!(t.input(b"\x03"), vec![Action::Interrupt]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn ctrl_c_mid_line_discards_and_interrupts() {
        let mut t = line_term();
        t.input(b"sleep 10");
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C\r\n"), Action::Interrupt]);
        assert!(t.pending_line().is_empty());
        assert_eq!(t.input(b"ok\r"), vec![echo(b"ok\r\n"), child(b"ok\n")]);
    }

    #[test]
    fn ctrl_c_echo_off_and_isig_off() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        t.input(b"ab");
        assert_eq!(t.input(b"\x03"), vec![Action::Interrupt]);
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                isig: false,
                ..Modes::default()
            },
        );
        // `ISIG` off: 0x03 is an ordinary character, so `ECHOCTL`
        // (default on, #49.5) renders it as `^C`, not its raw byte.
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C")]);
        assert_eq!(t.pending_line(), b"\x03");
    }

    #[test]
    fn ctrl_d_on_empty_line_is_eof() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x04"), vec![Action::Eof]);
        t.input(b"a\r");
        assert_eq!(t.input(b"\x04"), vec![Action::Eof]);
    }

    #[test]
    fn ctrl_d_on_non_empty_line_flushes_without_newline() {
        let mut t = line_term();
        t.input(b"abc");
        assert_eq!(t.input(b"\x04"), vec![child(b"abc")]);
        assert!(t.pending_line().is_empty());
        // A second Ctrl-D now meets an empty line.
        assert_eq!(t.input(b"\x04"), vec![Action::Eof]);
    }

    #[test]
    fn cr_is_newline_with_icrnl() {
        let mut t = line_term();
        assert_eq!(t.input(b"a\r"), vec![echo(b"a\r\n"), child(b"a\n")]);
        assert_eq!(t.input(b"b\n"), vec![echo(b"b\r\n"), child(b"b\n")]);
    }

    #[test]
    fn crlf_counts_once() {
        let mut t = line_term();
        assert_eq!(
            t.input(b"a\r\nb\r\n"),
            vec![echo(b"a\r\n"), child(b"a\n"), echo(b"b\r\n"), child(b"b\n")]
        );
        // Split across two packets.
        assert_eq!(t.input(b"c\r"), vec![echo(b"c\r\n"), child(b"c\n")]);
        assert_eq!(t.input(b"\n"), vec![]);
        // An LF not right after a CR is its own (empty) line.
        assert_eq!(
            t.input(b"\r\x7f\n"),
            vec![echo(b"\r\n"), child(b"\n"), echo(b"\r\n"), child(b"\n")]
        );
    }

    #[test]
    fn cr_without_icrnl_is_an_ordinary_byte() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                icrnl: false,
                echo: false,
                ..Modes::default()
            },
        );
        assert_eq!(t.input(b"a\r"), vec![]);
        assert_eq!(t.input(b"\n"), vec![child(b"a\r\n")]);
    }

    #[test]
    fn echoed_newline_without_onlcr() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                onlcr: false,
                ..Modes::default()
            },
        );
        assert_eq!(t.input(b"a\r"), vec![echo(b"a\n"), child(b"a\n")]);
    }

    #[test]
    fn line_length_is_capped() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        t.input(&vec![b'x'; MAX_LINE + 10]);
        assert_eq!(t.pending_line().len(), MAX_LINE);
        let acts = t.input(b"\r");
        assert_eq!(acts.len(), 1);
        match &acts[0] {
            Action::Child(v) => assert_eq!(v.len(), MAX_LINE + 1),
            other => panic!("unexpected {other:?}"),
        }
    }

    // ----- escape sequences (line mode only; #49.2) -----

    #[test]
    fn escape_csi_arrow_key_swallowed() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x1b[A"), vec![]);
        assert!(t.pending_line().is_empty());
        // The same key split across two `input` calls.
        assert_eq!(t.input(b"\x1b["), vec![]);
        assert_eq!(t.input(b"A"), vec![]);
        assert!(t.pending_line().is_empty());
        // Line editing is unaffected afterwards.
        assert_eq!(t.input(b"ok\r"), vec![echo(b"ok\r\n"), child(b"ok\n")]);
    }

    #[test]
    fn escape_ss3_key_swallowed() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x1bOD"), vec![]);
        assert!(t.pending_line().is_empty());
        // Split across two `input` calls.
        assert_eq!(t.input(b"\x1bO"), vec![]);
        assert_eq!(t.input(b"D"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn escape_csi_tilde_delete_swallowed() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x1b[3~"), vec![]);
        assert!(t.pending_line().is_empty());
        // Split across two `input` calls.
        assert_eq!(t.input(b"\x1b[3"), vec![]);
        assert_eq!(t.input(b"~"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn escape_sequence_split_across_three_packets() {
        // The design's own example: `ESC [ A` in three separate calls.
        let mut t = line_term();
        assert_eq!(t.input(b"\x1b"), vec![]);
        assert_eq!(t.input(b"["), vec![]);
        assert_eq!(t.input(b"A"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn escape_unknown_csi_dropped() {
        let mut t = line_term();
        // 'Z' is not a recognised CSI final byte.
        assert_eq!(t.input(b"\x1b[Z"), vec![]);
        assert!(t.pending_line().is_empty());
        // `~` with an unsupported parameter is likewise dropped.
        assert_eq!(t.input(b"\x1b[9~"), vec![]);
        assert!(t.pending_line().is_empty());
        // Normal input resumes afterwards.
        assert_eq!(t.input(b"a"), vec![echo(b"a")]);
    }

    #[test]
    fn escape_unknown_ss3_dropped() {
        let mut t = line_term();
        // 'Z' is not a recognised SS3 final byte.
        assert_eq!(t.input(b"\x1bOZ"), vec![]);
        assert!(t.pending_line().is_empty());
        assert_eq!(t.input(b"a"), vec![echo(b"a")]);
    }

    #[test]
    fn lone_escape_and_second_escape_are_dropped() {
        let mut t = line_term();
        t.input(b"ab");
        // ESC followed by a byte that is neither `[` nor `O` drops both.
        assert_eq!(t.input(b"\x1bq"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
        // A second ESC abandons the pending sequence and re-enters the
        // parser at that byte, so `ESC ESC [ A` still resolves as one
        // swallowed key rather than leaking anything into the line.
        assert_eq!(t.input(b"\x1b\x1b[A"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
        // Normal input resumes.
        assert_eq!(t.input(b"c"), vec![echo(b"c")]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn escape_then_control_character_drops_both() {
        // Unlike mid-CSI-parameter (where an out-of-grammar byte is
        // re-parsed from scratch), a bare `ESC` or `ESC O` followed by a
        // control character drops both -- the control character is NOT
        // re-dispatched as itself, so Ctrl-C right after an orphaned
        // `ESC` does not interrupt.
        let mut t = line_term();
        t.input(b"ab");
        assert_eq!(t.input(b"\x1b\r"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
        assert_eq!(t.input(b"\x1b\x03"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
        assert_eq!(t.input(b"\x1bO\r"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
        // Normal input, including a real Ctrl-C, still works afterwards.
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C\r\n"), Action::Interrupt]);
    }

    #[test]
    fn escape_csi_param_buffer_is_bounded() {
        // An endless run of digits (no final byte) must not grow
        // `esc_params` without bound; it stays pending, swallowed, and
        // dropped once a recognised-or-not final byte finally arrives.
        let mut t = line_term();
        let mut digits = vec![b'\x1b', b'['];
        digits.extend(vec![b'9'; 1000]);
        digits.push(b'~');
        assert_eq!(t.input(&digits), vec![]);
        assert!(t.pending_line().is_empty());
        assert_eq!(t.input(b"a"), vec![echo(b"a")]);
    }

    // ----- cursor movement and mid-line editing (#49.3) -----

    #[test]
    fn left_right_move_without_erasing() {
        let mut t = line_term();
        t.input(b"ab");
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08")]); // cursor 2 -> 1
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08")]); // cursor 1 -> 0
        assert_eq!(t.input(b"\x1b[D"), vec![]); // already at start: no-op
        assert_eq!(t.input(b"\x1b[C"), vec![echo(b"a")]); // cursor 0 -> 1
        assert_eq!(t.input(b"\x1b[C"), vec![echo(b"b")]); // cursor 1 -> 2
        assert_eq!(t.input(b"\x1b[C"), vec![]); // already at end: no-op
        assert_eq!(t.pending_line(), b"ab");
    }

    #[test]
    fn left_right_move_whole_multibyte_character() {
        let mut t = line_term();
        t.input("a\u{e9}z".as_bytes()); // a, e-acute (2 bytes), z
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08")]); // over z: cursor 3 -> 2
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08")]); // over e-acute as one unit: cursor 2 -> 1
        assert_eq!(t.input(b"\x1b[C"), vec![echo("\u{e9}".as_bytes())]); // back over it: cursor 1 -> 2
        assert_eq!(t.pending_line(), "a\u{e9}z".as_bytes());
    }

    #[test]
    fn home_end_both_encodings() {
        let mut t = line_term();
        t.input(b"abc"); // cursor 3 (end)
        assert_eq!(t.input(b"\x1b[H"), vec![echo(b"\x08\x08\x08")]); // Home: cursor 3 -> 0
        assert_eq!(t.input(b"\x1b[F"), vec![echo(b"abc")]); // End: cursor 0 -> 3
        assert_eq!(t.input(b"\x1b[1~"), vec![echo(b"\x08\x08\x08")]); // Home (tilde 1)
        assert_eq!(t.input(b"\x1b[8~"), vec![echo(b"abc")]); // End (tilde 8)
        assert_eq!(t.input(b"\x1b[7~"), vec![echo(b"\x08\x08\x08")]); // Home (tilde 7)
        assert_eq!(t.input(b"\x1b[4~"), vec![echo(b"abc")]); // End (tilde 4)
        assert_eq!(t.input(b"\x1bOH"), vec![echo(b"\x08\x08\x08")]); // Home (SS3)
        assert_eq!(t.input(b"\x1bOF"), vec![echo(b"abc")]); // End (SS3)
        // At the bounds already: both are no-ops.
        assert_eq!(t.input(b"\x1b[F"), vec![]);
        t.input(b"\x1b[H");
        assert_eq!(t.input(b"\x1b[H"), vec![]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn cursor_keys_split_across_two_input_calls() {
        let mut t = line_term();
        t.input(b"abc"); // cursor 3
        assert_eq!(t.input(b"\x1b"), vec![]);
        assert_eq!(t.input(b"[D"), vec![echo(b"\x08")]); // Left: cursor 2
        assert_eq!(t.input(b"\x1b["), vec![]);
        assert_eq!(t.input(b"C"), vec![echo(b"c")]); // Right: cursor 3
        assert_eq!(t.input(b"\x1bO"), vec![]);
        assert_eq!(t.input(b"H"), vec![echo(b"\x08\x08\x08")]); // Home (SS3): cursor 0
        assert_eq!(t.input(b"\x1b"), vec![]);
        assert_eq!(t.input(b"["), vec![]);
        assert_eq!(t.input(b"4~"), vec![echo(b"abc")]); // End (tilde): cursor 3
        assert_eq!(t.input(b"\x1b[3"), vec![]);
        assert_eq!(t.input(b"~"), vec![]); // Delete at end (cursor 3): no-op
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn insert_at_cursor_line_start() {
        let mut t = line_term();
        t.input(b"bc");
        t.input(b"\x1b[D\x1b[D"); // Home-by-Left: cursor 0
        assert_eq!(t.input(b"a"), vec![echo(b"abc\x08\x08")]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn insert_at_cursor_line_middle() {
        let mut t = line_term();
        t.input(b"ac");
        t.input(b"\x1b[D"); // cursor 1, between 'a' and 'c'
        assert_eq!(t.input(b"b"), vec![echo(b"bc\x08")]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn insert_at_cursor_line_end() {
        // Cursor explicitly navigated back to the end (rather than
        // never having moved): the tail is empty, so this is a plain
        // echo, same as ordinary typing.
        let mut t = line_term();
        t.input(b"ab");
        t.input(b"\x1b[F"); // End: already there, no-op, cursor stays 2
        assert_eq!(t.input(b"c"), vec![echo(b"c")]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn erase_before_cursor_at_line_start_is_a_no_op() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[H"); // cursor 0
        assert_eq!(t.input(b"\x7f"), vec![]);
        assert_eq!(t.pending_line(), b"abc");
    }

    #[test]
    fn erase_before_cursor_line_middle() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[D"); // cursor 2, between 'b' and 'c'
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08c \x08\x08")]);
        assert_eq!(t.pending_line(), b"ac");
    }

    #[test]
    fn erase_before_cursor_line_end_matches_old_shape() {
        // At the end of the line (the old, append-only behaviour) the
        // tail is empty: this must still be exactly the original
        // three-byte erase echo.
        let mut t = line_term();
        t.input(b"abc");
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.pending_line(), b"ab");
    }

    #[test]
    fn erase_before_cursor_whole_multibyte_character() {
        let mut t = line_term();
        t.input("a\u{e9}z".as_bytes()); // a, e-acute (2 bytes), z
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08")]); // cursor 3 -> 2
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08z \x08\x08")]);
        assert_eq!(t.pending_line(), "az".as_bytes());
    }

    #[test]
    fn delete_key_at_line_end_is_a_no_op() {
        let mut t = line_term();
        t.input(b"ab");
        assert_eq!(t.input(b"\x1b[3~"), vec![]);
        assert_eq!(t.pending_line(), b"ab");
    }

    #[test]
    fn delete_key_line_middle() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[H"); // cursor 0
        t.input(b"\x1b[C"); // cursor 1
        assert_eq!(t.input(b"\x1b[3~"), vec![echo(b"c \x08\x08")]);
        assert_eq!(t.pending_line(), b"ac");
    }

    #[test]
    fn delete_key_whole_multibyte_character() {
        let mut t = line_term();
        t.input("a\u{e9}z".as_bytes()); // a, e-acute (2 bytes), z
        t.input(b"\x1b[H"); // cursor 0
        t.input(b"\x1b[C"); // cursor 1, right before e-acute
        assert_eq!(t.input(b"\x1b[3~"), vec![echo(b"z \x08\x08")]);
        assert_eq!(t.pending_line(), "az".as_bytes());
    }

    #[test]
    fn kill_mid_line_erases_whole_buffer_not_just_tail() {
        let mut t = line_term();
        t.input(b"abcde");
        t.input(b"\x1b[H"); // cursor 0
        t.input(b"\x1b[C\x1b[C"); // cursor 2
        let mut expected = b"cde".to_vec();
        for _ in 0..5 {
            expected.extend_from_slice(ERASE_ECHO);
        }
        assert_eq!(t.input(b"\x15"), vec![Action::Echo(expected)]);
        assert!(t.pending_line().is_empty());
        // Cursor was reset to 0: Left on the now-empty line is a no-op
        // rather than a panic on a stale out-of-bounds cursor.
        assert_eq!(t.input(b"\x1b[D"), vec![]);
    }

    #[test]
    fn veof_mid_line_sends_whole_line_resets_cursor_no_echo() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[D"); // cursor 2, mid-line
        assert_eq!(t.input(b"\x04"), vec![child(b"abc")]);
        assert!(t.pending_line().is_empty());
        // Cursor reset to 0: Left on the now-empty line is a no-op
        // rather than a panic on a stale out-of-bounds cursor.
        assert_eq!(t.input(b"\x1b[D"), vec![]);
        assert_eq!(t.input(b"x"), vec![echo(b"x")]);
        assert_eq!(t.pending_line(), b"x");
    }

    #[test]
    fn ctrl_d_mid_line_still_flushes_whole_line_not_delete_at_cursor() {
        // The design prose names "Ctrl-D on a non-empty line" in both
        // the VEOF section (flush the whole line) and, confusingly, the
        // Delete-at-cursor section. Resolved in favour of the existing,
        // already-tested VEOF flush behaviour
        // (`ctrl_d_on_non_empty_line_flushes_without_newline`, which
        // predates this row and must stay green): Ctrl-D is VEOF, not a
        // delete-at-cursor trigger, regardless of cursor position.
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[D"); // cursor 2, mid-line
        assert_eq!(t.input(b"\x04"), vec![child(b"abc")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn enter_mid_line_sends_whole_line() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[D\x1b[D"); // cursor 1
        assert_eq!(t.input(b"\r"), vec![echo(b"\r\n"), child(b"abc\n")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn insert_multibyte_character_mid_line_one_call() {
        // Review fix: a multibyte character inserted at a cursor with a
        // non-empty tail must not leak a lead byte (broken UTF-8) to
        // the client interleaved with the tail redraw -- the whole
        // character is echoed as one unit.
        let mut t = line_term();
        t.input(b"az");
        t.input(b"\x1b[D"); // cursor 1, between 'a' and 'z'
        assert_eq!(
            t.input("\u{e9}".as_bytes()),
            vec![echo("\u{e9}z\x08".as_bytes())]
        );
        assert_eq!(t.pending_line(), "a\u{e9}z".as_bytes());
    }

    #[test]
    fn insert_multibyte_character_mid_line_split_across_two_calls() {
        let mut t = line_term();
        t.input(b"az");
        t.input(b"\x1b[D"); // cursor 1
        // The lead byte alone: nothing is echoed yet (the old bug
        // echoed this byte at once, interleaved with the tail).
        assert_eq!(t.input(&[0xc3]), vec![]);
        assert_eq!(t.input(&[0xa9]), vec![echo("\u{e9}z\x08".as_bytes())]);
        assert_eq!(t.pending_line(), "a\u{e9}z".as_bytes());
    }

    #[test]
    fn insert_multibyte_character_at_line_start_and_end() {
        let mut t = line_term();
        t.input(b"z");
        t.input(b"\x1b[H"); // cursor 0 (start)
        assert_eq!(
            t.input("\u{e9}".as_bytes()),
            vec![echo("\u{e9}z\x08".as_bytes())]
        );
        assert_eq!(t.pending_line(), "\u{e9}z".as_bytes());
        t.input(b"\x1b[F"); // cursor to the end
        assert_eq!(t.input("\u{20ac}".as_bytes()), vec![echo("\u{20ac}".as_bytes())]);
        assert_eq!(t.pending_line(), "\u{e9}z\u{20ac}".as_bytes());
    }

    #[test]
    fn delete_key_split_across_two_calls_mid_line() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[H\x1b[C"); // cursor 1
        assert_eq!(t.input(b"\x1b[3"), vec![]);
        assert_eq!(t.input(b"~"), vec![echo(b"c \x08\x08")]);
        assert_eq!(t.pending_line(), b"ac");
    }

    #[test]
    fn delete_key_at_line_start() {
        let mut t = line_term();
        t.input(b"abc");
        t.input(b"\x1b[H"); // cursor 0
        assert_eq!(t.input(b"\x1b[3~"), vec![echo(b"bc \x08\x08\x08")]);
        assert_eq!(t.pending_line(), b"bc");
    }

    #[test]
    fn home_end_with_a_multibyte_line() {
        let mut t = line_term();
        t.input("a\u{e9}z".as_bytes()); // cursor 3 (end), 3 chars, 4 bytes
        assert_eq!(t.input(b"\x1b[H"), vec![echo(b"\x08\x08\x08")]); // 3 columns
        assert_eq!(
            t.input(b"\x1b[F"),
            vec![echo("a\u{e9}z".as_bytes())]
        );
        assert_eq!(t.pending_line(), "a\u{e9}z".as_bytes());
    }

    #[test]
    fn cursor_moves_with_echo_off() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        t.input(b"ab");
        // Left produces no output with ECHO off, but still moves the
        // cursor: a following insert lands mid-line, not at the end.
        assert_eq!(t.input(b"\x1b[D"), vec![]);
        assert_eq!(t.input(b"x"), vec![]);
        assert_eq!(t.pending_line(), b"axb");
    }

    #[test]
    fn pending_multibyte_insert_abandoned_by_an_escape_sequence() {
        // A lead byte with no continuation yet, immediately followed by
        // a cursor key rather than the rest of the character (not a
        // realistic client, but must not drop data, desync the cursor
        // or panic -- #49.3 review fix, `dispatch_line_byte`'s flush).
        let mut t = line_term();
        t.input(b"az");
        t.input(b"\x1b[D"); // cursor 1, between 'a' and 'z'
        assert_eq!(t.input(&[0xc3]), vec![]); // lead byte pending
        // The pending byte is flushed as its own one-byte "character"
        // before the Left key moves the cursor back over it.
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\xc3z\x08\x08")]);
        assert_eq!(t.pending_line(), b"a\xc3z");
    }

    // ----- output -----

    #[test]
    fn onlcr_output() {
        let t = line_term();
        assert_eq!(&*t.output(b"a\nb\n"), b"a\r\nb\r\n");
        // POSIX ONLCR maps every NL, even one already after CR.
        assert_eq!(&*t.output(b"a\r\n"), b"a\r\r\n");
        assert!(matches!(t.output(b"no newline"), Cow::Borrowed(_)));
        let off = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                onlcr: false,
                ..Modes::default()
            },
        );
        let out = off.output(b"a\nb\n");
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(&*out, b"a\nb\n");
    }

    #[test]
    fn map_output_owned() {
        assert_eq!(map_output(true, b"a\nb".to_vec()), b"a\r\nb");
        // Off, or nothing to map: the very same bytes come back.
        assert_eq!(map_output(false, b"a\nb".to_vec()), b"a\nb");
        assert_eq!(map_output(true, b"plain".to_vec()), b"plain");
        assert_eq!(map_output(true, Vec::new()), b"");
    }

    // ----- raw mode -----

    #[test]
    fn raw_mode_passes_bytes_through() {
        let mut t = Terminal::new("xterm", 80, 24, raw_modes());
        let bytes = b"q\r\n\x7f\x08\x15\x04\x1b[A";
        assert_eq!(t.input(bytes), vec![child(bytes)]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn raw_mode_isig_still_interrupts() {
        let mut t = Terminal::new("xterm", 80, 24, raw_modes());
        assert_eq!(
            t.input(b"a\x03b"),
            vec![child(b"a"), Action::Interrupt, child(b"b")]
        );
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                isig: false,
                ..raw_modes()
            },
        );
        assert_eq!(t.input(b"a\x03b"), vec![child(b"a\x03b")]);
    }

    #[test]
    fn raw_mode_honours_echo_and_icrnl() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: true,
                icrnl: true,
                ..raw_modes()
            },
        );
        assert_eq!(
            t.input(b"x\r"),
            vec![echo(b"x"), child(b"x"), echo(b"\r\n"), child(b"\n")]
        );
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C\r\n"), Action::Interrupt]);
    }

    // ----- mode-change API (#131.1) -----

    #[test]
    fn set_modes_round_trip_line_to_raw_to_line() {
        let mut t = line_term();
        // Line mode: a whole line, not sent until a newline.
        assert_eq!(t.input(b"ab"), vec![echo(b"ab")]);
        assert_eq!(t.input(b"c\r"), vec![echo(b"c\r\n"), child(b"abc\n")]);
        assert!(t.pending_line().is_empty());

        // The shim's `tcsetattr`: switch to raw mode (ICANON off).
        t.set_modes(raw_modes());
        assert!(!t.modes().icanon);
        assert_eq!(t.input(b"x"), vec![child(b"x")]);
        assert_eq!(t.input(b"y"), vec![child(b"y")]);
        assert!(t.pending_line().is_empty());

        // Switch back to line mode: canonical behavior resumes on a fresh
        // line, unaffected by the raw-mode bytes already sent to the child.
        t.set_modes(Modes::default());
        assert!(t.modes().icanon);
        assert_eq!(t.input(b"de"), vec![echo(b"de")]);
        assert_eq!(t.input(b"f\r"), vec![echo(b"f\r\n"), child(b"def\n")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn set_modes_toggles_echo() {
        let mut t = line_term();
        assert_eq!(t.input(b"a"), vec![echo(b"a")]);

        t.set_modes(Modes {
            echo: false,
            ..Modes::default()
        });
        assert!(!t.modes().echo);
        assert_eq!(t.input(b"b\r"), vec![child(b"ab\n")]);
        assert!(t.pending_line().is_empty());

        t.set_modes(Modes::default());
        assert!(t.modes().echo);
        assert_eq!(t.input(b"c"), vec![echo(b"c")]);
    }

    #[test]
    fn set_modes_toggles_isig() {
        let mut t = line_term();
        t.input(b"sleep 10");
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C\r\n"), Action::Interrupt]);
        assert!(t.pending_line().is_empty());

        t.set_modes(Modes {
            isig: false,
            ..Modes::default()
        });
        assert!(!t.modes().isig);
        // With ISIG off, VINTR is an ordinary byte: no interrupt, and no
        // `Action::Interrupt` -- but it still echoes `^C`, now via plain
        // `ECHOCTL` rendering (#49.5) rather than the VINTR-specific
        // fixed `^C\r\n`.
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C")]);
        assert_eq!(t.pending_line(), b"\x03");
    }

    #[test]
    fn restore_modes_returns_exactly_the_pty_req_modes() {
        let pty_req = Modes::from_opcodes([(opcode::ECHO, 0), (opcode::ISIG, 0)]);
        let mut t = Terminal::new("xterm", 80, 24, pty_req);
        assert_eq!(t.pty_req_modes(), pty_req);
        assert_eq!(*t.modes(), pty_req);

        // The shim changes the live modes to something else entirely.
        t.set_modes(Modes::default());
        assert_ne!(*t.modes(), pty_req);
        assert_eq!(t.pty_req_modes(), pty_req, "pty_req_modes must not move");

        let restored = t.restore_modes();
        assert_eq!(restored, pty_req);
        assert_eq!(*t.modes(), pty_req);
        assert_eq!(t.pty_req_modes(), pty_req);
    }

    // ----- history (#49.4) -----

    #[test]
    fn history_up_on_empty_history_is_a_noop() {
        let mut t = line_term();
        assert_eq!(t.input(b"\x1b[A"), vec![]);
        assert!(t.pending_line().is_empty());
        // The same key split across two `input` calls.
        assert_eq!(t.input(b"\x1b["), vec![]);
        assert_eq!(t.input(b"A"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn history_up_down_walks_in_order_with_replace_redraw() {
        let mut t = line_term();
        t.input(b"abc\r");
        t.input(b"de\r");

        // Up shows the newest entry first; the line is empty right
        // after Enter, so there is nothing yet to erase.
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"de")]);
        assert_eq!(t.pending_line(), b"de");

        // Up again moves to the next older entry: erase "de"'s two
        // columns (the exact full-line replace redraw), then the older
        // entry's bytes.
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"\x08 \x08\x08 \x08abc")]);
        assert_eq!(t.pending_line(), b"abc");

        // Up on the oldest entry is a no-op: nothing older survived.
        assert_eq!(t.input(b"\x1b[A"), vec![]);
        assert_eq!(t.pending_line(), b"abc");

        // Down moves back toward the newest: erase "abc"'s three
        // columns, then "de".
        assert_eq!(
            t.input(b"\x1b[B"),
            vec![echo(b"\x08 \x08\x08 \x08\x08 \x08de")]
        );
        assert_eq!(t.pending_line(), b"de");

        // Down past the newest restores an empty line.
        assert_eq!(t.input(b"\x1b[B"), vec![echo(b"\x08 \x08\x08 \x08")]);
        assert!(t.pending_line().is_empty());

        // Down again, already past the newest, is a no-op.
        assert_eq!(t.input(b"\x1b[B"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn history_up_down_keys_split_across_two_input_calls() {
        let mut t = line_term();
        t.input(b"abc\r");

        // Up split across two `input` calls still walks history.
        assert_eq!(t.input(b"\x1b["), vec![]);
        assert_eq!(t.input(b"A"), vec![echo(b"abc")]);
        assert_eq!(t.pending_line(), b"abc");

        // Down split across two `input` calls still restores the empty
        // line.
        assert_eq!(t.input(b"\x1b["), vec![]);
        assert_eq!(
            t.input(b"B"),
            vec![echo(b"\x08 \x08\x08 \x08\x08 \x08")]
        );
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn history_dedupes_consecutive_repeat() {
        let mut t = line_term();
        t.input(b"a\r");
        t.input(b"a\r");
        t.input(b"b\r");

        // Walking up: newest "b", then "a" (the repeat collapsed into
        // one entry), then nothing further -- a third entry would show
        // again if the repeat had not been deduped.
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"b")]);
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"\x08 \x08a")]);
        assert_eq!(t.pending_line(), b"a");
        assert_eq!(t.input(b"\x1b[A"), vec![]);
    }

    #[test]
    fn history_bound_drops_oldest() {
        let mut t = line_term();
        // HIST_MAX + 1 distinct lines: "line0" is pushed out to keep the
        // ring at HIST_MAX entries.
        for i in 0..=HIST_MAX {
            t.input(format!("line{i}\r").as_bytes());
        }
        for _ in 0..HIST_MAX {
            t.input(b"\x1b[A");
        }
        assert_eq!(t.pending_line(), b"line1");
        // One more Up is a no-op: nothing older than "line1" survived.
        assert_eq!(t.input(b"\x1b[A"), vec![]);
    }

    #[test]
    fn history_not_recorded_with_echo_off() {
        let mut t = Terminal::new(
            "xterm",
            80,
            24,
            Modes {
                echo: false,
                ..Modes::default()
            },
        );
        t.input(b"secret\r");
        t.set_modes(Modes::default());
        assert!(t.modes().echo);
        // Nothing was recorded while ECHO was off.
        assert_eq!(t.input(b"\x1b[A"), vec![]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn history_vintr_resets_walk() {
        let mut t = line_term();
        t.input(b"abc\r");
        t.input(b"de\r");
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"de")]);
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"\x08 \x08\x08 \x08abc")]);

        // VINTR discards the edit buffer and resets the walk to "not
        // walking": Up afterwards starts again from the newest entry.
        assert_eq!(t.input(b"\x03"), vec![echo(b"^C\r\n"), Action::Interrupt]);
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"de")]);
    }

    #[test]
    fn history_walk_resets_after_sending_a_new_line() {
        let mut t = line_term();
        t.input(b"abc\r");
        t.input(b"de\r");
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"de")]);

        // Sending the walked-to line (unedited, but the design discards
        // any draft either way) resets the walk to the newest; the
        // dedup-skipped push leaves history unchanged.
        assert_eq!(t.input(b"\r"), vec![echo(b"\r\n"), child(b"de\n")]);
        assert!(t.pending_line().is_empty());
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"de")]);
    }

    // ----- ECHOCTL (#49.5) -----

    #[test]
    fn echoctl_opcode_parses_with_default_on() {
        assert!(Modes::default().echoctl);
        // Omitted entirely (as a real `pty-req` would if the client never
        // sends opcode 60): still the default, on.
        assert!(Modes::from_opcodes([]).echoctl);
        assert!(Modes::from_opcodes([(opcode::ECHOCTL, 1)]).echoctl);
        assert!(!Modes::from_opcodes([(opcode::ECHOCTL, 0)]).echoctl);
    }

    #[test]
    fn echoctl_echoes_a_sample_of_control_bytes_as_caret_notation() {
        // `ECHOCTL` on by default; none of these bytes collide with the
        // default `VINTR`/`VEOF`/`VERASE`/`VKILL`/BS, so each lands as an
        // ordinary character. One `input` call per byte.
        let mut t = line_term();
        assert_eq!(t.input(&[0x00]), vec![echo(b"^@")]);
        assert_eq!(t.input(&[0x01]), vec![echo(b"^A")]);
        assert_eq!(t.input(&[0x1a]), vec![echo(b"^Z")]);
        assert_eq!(t.input(&[0x1c]), vec![echo(b"^\\")]);
        assert_eq!(t.input(&[0x1f]), vec![echo(b"^_")]);
        assert_eq!(t.pending_line(), b"\x00\x01\x1a\x1c\x1f");
    }

    #[test]
    fn echoctl_control_byte_mid_line_two_input_calls() {
        // The byte itself can't split across two `input` calls (it is
        // one byte), but the state it lands in can -- typed, then homed,
        // each its own call -- before the control byte's own call lands
        // it mid-line rather than at the end, exercising the tail-redraw
        // path (#49.3's seam) with a two-column character in the new
        // character slot rather than the tail.
        let mut t = line_term();
        t.input(b"z");
        t.input(b"\x1b[H"); // Home: cursor 0
        assert_eq!(t.input(&[0x01]), vec![echo(b"^Az\x08")]);
        assert_eq!(t.pending_line(), b"\x01z");
    }

    #[test]
    fn echoctl_off_echoes_control_bytes_as_their_raw_byte() {
        let mut t = Terminal::from_pty_req("xterm", 80, 24, [(opcode::ECHOCTL, 0)]);
        assert!(!t.modes().echoctl);
        assert_eq!(t.input(&[0x01]), vec![echo(&[0x01])]);
        assert_eq!(t.input(&[0x1a]), vec![echo(&[0x1a])]);
        assert_eq!(t.pending_line(), b"\x01\x1a");
        // Erase still removes exactly one column (the pre-#49.5 shape)
        // with `ECHOCTL` off.
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08 \x08")]);
        assert_eq!(t.pending_line(), b"\x01");
    }

    #[test]
    fn echoctl_render_echo_and_display_width_handle_del_directly() {
        // DEL (0x7f) always triggers erase in line mode regardless of
        // `VERASE` (module doc, predates #49.5: "both DEL and BS always
        // erase, whatever VERASE says"), so there is no `input()`
        // sequence that ever lands a literal DEL byte in the edit
        // buffer -- the design's own "DEL echoes `^?`" case is exercised
        // directly against the two helpers it runs through instead.
        let t = line_term();
        assert!(t.modes().echoctl);
        assert_eq!(t.render_echo(&[0x7f]), b"^?".to_vec());
        assert_eq!(t.display_width('\u{7f}'), 2);
    }

    #[test]
    fn erase_of_a_caret_echoed_control_character_emits_two_column_erase() {
        let mut t = line_term();
        t.input(&[0x01]); // `^A` -- a two-column character
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08\x08  \x08\x08")]);
        assert!(t.pending_line().is_empty());
    }

    #[test]
    fn erase_of_a_caret_echoed_control_character_mid_line() {
        let mut t = line_term();
        t.input(&[0x01]);
        t.input(b"z");
        t.input(b"\x1b[H\x1b[C"); // cursor 1, right after the control char
        assert_eq!(t.input(b"\x7f"), vec![echo(b"\x08\x08z  \x08\x08\x08")]);
        assert_eq!(t.pending_line(), b"z");
    }

    #[test]
    fn delete_key_on_a_caret_echoed_control_character_emits_two_column_erase() {
        let mut t = line_term();
        t.input(&[0x01]);
        t.input(b"z");
        t.input(b"\x1b[H"); // cursor 0, on the control char
        assert_eq!(t.input(b"\x1b[3~"), vec![echo(b"z  \x08\x08\x08")]);
        assert_eq!(t.pending_line(), b"z");
    }

    #[test]
    fn cursor_movement_over_a_caret_echoed_control_character_uses_two_columns() {
        let mut t = line_term();
        t.input(&[0x01]);
        t.input(b"z");
        t.input(b"\x1b[H"); // cursor 0
        // Right over the control char re-echoes its `^A` form (the
        // client's own cursor advances two columns because it just
        // printed two bytes, not because anything here counts columns
        // for it).
        assert_eq!(t.input(b"\x1b[C"), vec![echo(b"^A")]);
        // Left back over it backspaces both columns.
        assert_eq!(t.input(b"\x1b[D"), vec![echo(b"\x08\x08")]);
        assert_eq!(t.pending_line(), b"\x01z");
    }

    #[test]
    fn home_end_account_for_a_caret_echoed_control_character_in_the_line() {
        let mut t = line_term();
        t.input(&[0x01]);
        t.input(b"z"); // line = [0x01, 'z'], cursor at the end
        // Home backspaces 2 (the control char) + 1 ('z') = 3 columns.
        assert_eq!(t.input(b"\x1b[H"), vec![echo(b"\x08\x08\x08")]);
        // End re-echoes the tail, rendering the control char as `^A`.
        assert_eq!(t.input(b"\x1b[F"), vec![echo(b"^Az")]);
        assert_eq!(t.pending_line(), b"\x01z");
    }

    #[test]
    fn echoctl_renders_a_recalled_history_entry_with_a_control_byte() {
        // A history entry can hold a control byte typed before it was
        // sent (ordinary typing, #49.5's own sample above): recalling it
        // via Up must render that byte as `^X` too, not as its raw byte,
        // since `replace_line`'s new-content bytes go through
        // `render_echo` exactly like any other redraw.
        let mut t = line_term();
        t.input(&[0x01]);
        t.input(b"z\r");
        assert_eq!(t.input(b"\x1b[A"), vec![echo(b"^Az")]);
        assert_eq!(t.pending_line(), b"\x01z");
    }
}
