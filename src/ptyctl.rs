// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Framed-message codec for the PTY control descriptor (#107.3's transport
//! decision; this row, #107.5, designs the wire format itself -- the design
//! doc does not give a byte-exact layout). The shim (runtime side, #132) and
//! psshd (master side, #131) exchange these messages over a dedicated
//! bidirectional descriptor -- never on fd 0/1/2, which carry only program
//! I/O (`docs/terminal.md` "Emulated PTY (#107)" (a)/(b)).
//!
//! This module is pure: no I/O, no allocation on the [`decode`] path (every
//! [`Message`] variant holds only `Copy` scalar fields, read directly out of
//! the input slice). [`encode`] appends to a caller-owned `Vec` and may
//! allocate there; only the decode side -- the one the shim's call path uses
//! -- is held to the no-allocation rule the row's DoD states.
//!
//! Framing: one tag byte selects the message kind, then a fixed number of
//! payload bytes whose length is implied by the tag -- every message here
//! has a fixed shape, nothing carries a variable-length field, so there is
//! no separate length prefix to get wrong or to disagree with the payload.
//! [`decode`] reads from the start of a buffer the caller owns and grows as
//! bytes arrive over the control descriptor (a byte stream that does not
//! preserve message boundaries -- a pipe or socketpair, not a kernel PTY,
//! same as any other framed-stream protocol); it reports how many bytes it
//! consumed so the caller's own I/O loop (not built here) can shift the
//! buffer and feed the rest back in on the next call.
//!
//! Multi-byte fields (`cols`, `rows`) are little-endian; this wire format is
//! private to psshd and the shim (never seen off-console), so there is no
//! interop reason to prefer network byte order.
//!
//! **Adapted DoD, recorded here per the lane's instructions (2026-12-03).**
//! Row 107.5's own text, and its DoD text ("a sequence split across chunk
//! boundaries at every offset, look-alike bytes passed through unchanged,
//! and a truncated or garbled message"), were written generically before
//! 107.3 picked a transport, to cover either candidate ("For in-band, that
//! is a streaming parser... For a control descriptor, it is framed
//! messages"). "Look-alike bytes passed through unchanged" describes the
//! in-band case: telling a control sequence apart from real program data
//! sharing the same stream. That case does not exist here -- every byte on
//! the control descriptor is protocol framing, there is no foreign data
//! sharing this fd -- so no passthrough test is written. The other two DoD
//! cases are still real risks for a framed stream over a pipe (which does
//! not preserve message boundaries) and are kept: a message split across
//! chunk boundaries at every offset, and a truncated or garbled message.
//!
//! Message set, re-derived from `src/terminal.rs`'s actual line-discipline
//! state ([`crate::terminal::Modes`]: `echo`, `icanon`, `isig`, `icrnl`,
//! `onlcr`, `echoctl` (#49.5), and the `vintr`/`veof`/`verase`/`vkill`
//! control chars -- not generic termios fields that module does not
//! track) and from
//! `docs/terminal.md`'s design calls (e) (termios get/set), (f) (resize
//! push) and (g) (`TCSAFLUSH` ordering):
//!
//! - [`Message::TermiosGet`] / [`Message::TermiosReply`]: the shim's
//!   `tcgetattr` asks for the current [`crate::terminal::Modes`]; the reply
//!   carries them.
//! - [`Message::TermiosSet`] / [`Message::Ack`]: the shim's `tcsetattr`
//!   sends the new modes plus `discard_input` (true only for the POSIX
//!   `TCSAFLUSH` ordering; `TCSANOW` and `TCSADRAIN` collapse to
//!   `discard_input: false` per design (g), since this transport has no
//!   real output buffer to drain, so there is nothing for `TCSADRAIN` to
//!   wait on beyond what `TCSANOW` already does). The combined "discard
//!   pending input and set modes" request design (g) calls for is exactly
//!   `TermiosSet { discard_input: true, .. }`, handled atomically by the
//!   receiver -- there is no separate discard message. The ack carries no
//!   payload: applying modes psshd already owns cannot itself fail: a
//!   failure to receive one is a transport-level concern (a truncated or
//!   garbled message), not a modeled protocol error.
//! - [`Message::WinsizeGet`] / [`Message::WinsizeReply`]: `ioctl(TIOCGWINSZ)`.
//! - [`Message::WinsizeSet`]: `ioctl(TIOCSWINSZ)`, per design (e)'s "for
//!   symmetry" with `TIOCGWINSZ`; acked with [`Message::Ack`].
//! - [`Message::ResizeNotify`]: psshd's async push to the shim on a
//!   `window-change` (design (f)); the shim applies it and sends no reply.

use crate::terminal::Modes;

/// One message on the control descriptor. `Copy`: every field is a scalar
/// or [`Modes`] (itself `Copy`), which is what keeps [`decode`]
/// allocation-free.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    /// Request: current terminal modes (`tcgetattr`).
    TermiosGet,
    /// Reply to [`Message::TermiosGet`].
    TermiosReply(Modes),
    /// Request: apply new terminal modes (`tcsetattr`). `discard_input` is
    /// true only for `TCSAFLUSH` -- see the module doc on design (g).
    TermiosSet { modes: Modes, discard_input: bool },
    /// Reply to [`Message::TermiosSet`] or [`Message::WinsizeSet`]: applied.
    Ack,
    /// Request: current window size (`ioctl(TIOCGWINSZ)`).
    WinsizeGet,
    /// Reply to [`Message::WinsizeGet`].
    WinsizeReply { cols: u32, rows: u32 },
    /// Request: set the window size (`ioctl(TIOCSWINSZ)`).
    WinsizeSet { cols: u32, rows: u32 },
    /// Push, no reply expected: a `window-change` arrived (design (f)).
    ResizeNotify { cols: u32, rows: u32 },
}

mod tag {
    pub const TERMIOS_GET: u8 = 1;
    pub const TERMIOS_REPLY: u8 = 2;
    pub const TERMIOS_SET: u8 = 3;
    pub const ACK: u8 = 4;
    pub const WINSIZE_GET: u8 = 5;
    pub const WINSIZE_REPLY: u8 = 6;
    pub const WINSIZE_SET: u8 = 7;
    pub const RESIZE_NOTIFY: u8 = 8;
}

/// Wire length of an encoded [`Modes`]: one flags byte (`echo`/`icanon`/
/// `isig`/`icrnl`/`onlcr`/`echoctl` (#49.5), bits 0-5; bits 6-7 reserved
/// and must be zero) plus one byte each for `vintr`, `veof`, `verase`,
/// `vkill`.
const MODES_LEN: usize = 5;

/// Wire length of an encoded `(cols, rows)` pair: two little-endian `u32`s.
const WINSIZE_LEN: usize = 8;

/// Why [`decode`] could not produce a message from the bytes it had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The tag byte names no message this codec knows.
    UnknownTag(u8),
    /// A field held a value its type does not permit: a reserved flags bit
    /// set, a `discard_input` byte that is not 0 or 1, or a control-char
    /// byte of `0xff` (reserved; see [`decode_cc`]'s doc comment).
    InvalidField,
}

/// What [`decode`] found at the start of a buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A complete message, and how many bytes from the front of the buffer
    /// it used. The caller advances its buffer by this many bytes.
    Message(Message, usize),
    /// Not enough bytes yet for even the tag, or for the tag's payload.
    /// Not an error: the rest of the message has not arrived.
    Incomplete,
    /// The bytes at the front of the buffer cannot be any message this
    /// codec knows, or hold a field value this codec rejects. There is no
    /// resync: the caller (#131/#132) treats this as fatal for the
    /// connection and closes the control descriptor, the same way a
    /// truncated or garbled frame is fatal in every real framed-stream
    /// protocol this item's prior art surveyed (`docs/records/
    /// emulated-pty-107.md`).
    Error(DecodeError),
}

/// Append `msg`'s wire form to `buf`. The encode side may allocate (it owns
/// `buf`); the no-allocation rule is on [`decode`] alone.
pub fn encode(msg: Message, buf: &mut Vec<u8>) {
    match msg {
        Message::TermiosGet => buf.push(tag::TERMIOS_GET),
        Message::TermiosReply(modes) => {
            buf.push(tag::TERMIOS_REPLY);
            encode_modes(modes, buf);
        }
        Message::TermiosSet { modes, discard_input } => {
            buf.push(tag::TERMIOS_SET);
            encode_modes(modes, buf);
            buf.push(discard_input as u8);
        }
        Message::Ack => buf.push(tag::ACK),
        Message::WinsizeGet => buf.push(tag::WINSIZE_GET),
        Message::WinsizeReply { cols, rows } => {
            buf.push(tag::WINSIZE_REPLY);
            encode_winsize(cols, rows, buf);
        }
        Message::WinsizeSet { cols, rows } => {
            buf.push(tag::WINSIZE_SET);
            encode_winsize(cols, rows, buf);
        }
        Message::ResizeNotify { cols, rows } => {
            buf.push(tag::RESIZE_NOTIFY);
            encode_winsize(cols, rows, buf);
        }
    }
}

fn encode_modes(modes: Modes, buf: &mut Vec<u8>) {
    let mut flags = 0u8;
    if modes.echo {
        flags |= 1 << 0;
    }
    if modes.icanon {
        flags |= 1 << 1;
    }
    if modes.isig {
        flags |= 1 << 2;
    }
    if modes.icrnl {
        flags |= 1 << 3;
    }
    if modes.onlcr {
        flags |= 1 << 4;
    }
    if modes.echoctl {
        flags |= 1 << 5;
    }
    buf.push(flags);
    buf.push(encode_cc(modes.vintr));
    buf.push(encode_cc(modes.veof));
    buf.push(encode_cc(modes.verase));
    buf.push(encode_cc(modes.vkill));
}

fn encode_winsize(cols: u32, rows: u32, buf: &mut Vec<u8>) {
    buf.extend_from_slice(&cols.to_le_bytes());
    buf.extend_from_slice(&rows.to_le_bytes());
}

/// `None` -> the canonical disabled marker `0x00`. `Some(v)` -> `v`, except
/// `Some(0)` and `Some(0xff)` also collapse to `0x00`: `src/terminal.rs`'s
/// own `cc()` never constructs either (its module doc: 0 and 255 both mean
/// disabled there too), but `Modes`'s fields are `pub`, so a caller is not
/// forced through `cc()` to build one. Without this, `Some(0)` would
/// round-trip-corrupt to `None` on decode, and `Some(0xff)` would be
/// rejected as garbled by [`decode_cc`] -- a legitimate "disabled" value
/// must not become a transport error.
fn encode_cc(cc: Option<u8>) -> u8 {
    match cc {
        None | Some(0) | Some(0xff) => 0x00,
        Some(v) => v,
    }
}

/// Inverse of [`encode_cc`]. `0xff` is reserved (not a value `cc()` ever
/// produces) so a corrupted control-char byte that lands on it is caught
/// here, rather than silently read as some disabled/enabled control char.
fn decode_cc(byte: u8) -> Result<Option<u8>, DecodeError> {
    match byte {
        0x00 => Ok(None),
        0xff => Err(DecodeError::InvalidField),
        v => Ok(Some(v)),
    }
}

fn decode_winsize(payload: &[u8]) -> (u32, u32) {
    let cols = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let rows = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    (cols, rows)
}

fn decode_modes(payload: &[u8]) -> Result<Modes, DecodeError> {
    let flags = payload[0];
    if flags & !0x3f != 0 {
        // A reserved bit set: not a shape this encoder ever produces.
        return Err(DecodeError::InvalidField);
    }
    Ok(Modes {
        echo: flags & (1 << 0) != 0,
        icanon: flags & (1 << 1) != 0,
        isig: flags & (1 << 2) != 0,
        icrnl: flags & (1 << 3) != 0,
        onlcr: flags & (1 << 4) != 0,
        echoctl: flags & (1 << 5) != 0,
        vintr: decode_cc(payload[1])?,
        veof: decode_cc(payload[2])?,
        verase: decode_cc(payload[3])?,
        vkill: decode_cc(payload[4])?,
    })
}

/// Parse the message at the start of `buf`, if a complete one is there yet.
/// Allocates nothing: every [`Message`] variant holds only `Copy` scalar
/// fields, read directly out of `buf`.
pub fn decode(buf: &[u8]) -> Decoded {
    let Some(&t) = buf.first() else {
        return Decoded::Incomplete;
    };
    // One match per tag, each self-contained (its own length check, then
    // its own parse): no second match on `t` and so no fallback arm that
    // could panic if the two ever disagreed.
    match t {
        tag::TERMIOS_GET => Decoded::Message(Message::TermiosGet, 1),
        tag::ACK => Decoded::Message(Message::Ack, 1),
        tag::WINSIZE_GET => Decoded::Message(Message::WinsizeGet, 1),
        tag::TERMIOS_REPLY => {
            let total = 1 + MODES_LEN;
            if buf.len() < total {
                return Decoded::Incomplete;
            }
            match decode_modes(&buf[1..total]) {
                Ok(modes) => Decoded::Message(Message::TermiosReply(modes), total),
                Err(e) => Decoded::Error(e),
            }
        }
        tag::TERMIOS_SET => {
            let total = 1 + MODES_LEN + 1;
            if buf.len() < total {
                return Decoded::Incomplete;
            }
            let modes = match decode_modes(&buf[1..1 + MODES_LEN]) {
                Ok(modes) => modes,
                Err(e) => return Decoded::Error(e),
            };
            let discard_input = match buf[1 + MODES_LEN] {
                0 => false,
                1 => true,
                _ => return Decoded::Error(DecodeError::InvalidField),
            };
            Decoded::Message(Message::TermiosSet { modes, discard_input }, total)
        }
        tag::WINSIZE_REPLY => {
            let total = 1 + WINSIZE_LEN;
            if buf.len() < total {
                return Decoded::Incomplete;
            }
            let (cols, rows) = decode_winsize(&buf[1..total]);
            Decoded::Message(Message::WinsizeReply { cols, rows }, total)
        }
        tag::WINSIZE_SET => {
            let total = 1 + WINSIZE_LEN;
            if buf.len() < total {
                return Decoded::Incomplete;
            }
            let (cols, rows) = decode_winsize(&buf[1..total]);
            Decoded::Message(Message::WinsizeSet { cols, rows }, total)
        }
        tag::RESIZE_NOTIFY => {
            let total = 1 + WINSIZE_LEN;
            if buf.len() < total {
                return Decoded::Incomplete;
            }
            let (cols, rows) = decode_winsize(&buf[1..total]);
            Decoded::Message(Message::ResizeNotify { cols, rows }, total)
        }
        other => Decoded::Error(DecodeError::UnknownTag(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_modes() -> Modes {
        Modes {
            echo: true,
            icanon: false,
            isig: true,
            icrnl: false,
            onlcr: true,
            // Off, unlike `Modes::default`'s `true` (#49.5): a non-default
            // value here, like every other field above, is what actually
            // exercises the round trip rather than coincidentally passing
            // even if the bit were never read.
            echoctl: false,
            vintr: Some(0x03),
            veof: None,
            verase: Some(0x7f),
            vkill: Some(0x15),
        }
    }

    /// One of every message kind this codec defines, each with distinct
    /// field values so a field mix-up would show up as a mismatch.
    fn all_sample_messages() -> Vec<Message> {
        vec![
            Message::TermiosGet,
            Message::TermiosReply(sample_modes()),
            Message::TermiosReply(Modes::default()),
            Message::TermiosSet {
                modes: sample_modes(),
                discard_input: false,
            },
            Message::TermiosSet {
                modes: Modes::default(),
                discard_input: true,
            },
            Message::Ack,
            Message::WinsizeGet,
            Message::WinsizeReply { cols: 80, rows: 24 },
            Message::WinsizeSet {
                cols: 132,
                rows: 50,
            },
            Message::ResizeNotify {
                cols: 1,
                rows: 0xffff_ffff,
            },
        ]
    }

    // ----- round trip: every message type -----

    #[test]
    fn every_message_type_round_trips() {
        for msg in all_sample_messages() {
            let mut buf = Vec::new();
            encode(msg, &mut buf);
            match decode(&buf) {
                Decoded::Message(decoded, consumed) => {
                    assert_eq!(decoded, msg, "round trip mismatch for {msg:?}");
                    assert_eq!(
                        consumed,
                        buf.len(),
                        "consumed must be the whole encoding for {msg:?}"
                    );
                }
                other => panic!("expected a complete message for {msg:?}, got {other:?}"),
            }
        }
    }

    // ----- a message split across chunk boundaries, at every offset -----

    #[test]
    fn split_across_every_chunk_boundary_reports_incomplete_then_decodes() {
        for msg in all_sample_messages() {
            let mut buf = Vec::new();
            encode(msg, &mut buf);
            for offset in 0..buf.len() {
                assert_eq!(
                    decode(&buf[..offset]),
                    Decoded::Incomplete,
                    "prefix of {offset}/{} bytes for {msg:?} must be Incomplete",
                    buf.len(),
                );
            }
            match decode(&buf) {
                Decoded::Message(decoded, consumed) => {
                    assert_eq!(decoded, msg);
                    assert_eq!(consumed, buf.len());
                }
                other => panic!("expected complete at full length for {msg:?}, got {other:?}"),
            }
        }
    }

    // ----- a truncated message: Incomplete, never a false parse -----

    #[test]
    fn truncated_message_is_incomplete_not_a_false_parse() {
        let mut buf = Vec::new();
        encode(Message::WinsizeReply { cols: 80, rows: 24 }, &mut buf);
        buf.pop(); // one byte short of the full frame
        assert_eq!(decode(&buf), Decoded::Incomplete);

        // Only the tag byte of a multi-byte-payload message has arrived.
        let mut buf2 = Vec::new();
        encode(
            Message::TermiosSet {
                modes: sample_modes(),
                discard_input: true,
            },
            &mut buf2,
        );
        assert_eq!(decode(&buf2[..1]), Decoded::Incomplete);

        // An empty buffer (nothing has arrived at all).
        assert_eq!(decode(&[]), Decoded::Incomplete);
    }

    // ----- a garbled/corrupt message: an error, never a panic or misparse -----

    #[test]
    fn unknown_tag_is_an_error_not_a_panic_or_misparse() {
        for &bad_tag in &[0u8, 9, 100, 255] {
            assert_eq!(
                decode(&[bad_tag]),
                Decoded::Error(DecodeError::UnknownTag(bad_tag)),
                "tag {bad_tag:#x}",
            );
            // Trailing garbage after a bad tag changes nothing: the error
            // fires on the tag alone, before any payload is consulted.
            assert_eq!(
                decode(&[bad_tag, 0xaa, 0xbb, 0xcc]),
                Decoded::Error(DecodeError::UnknownTag(bad_tag)),
            );
        }
    }

    #[test]
    fn garbled_modes_flags_byte_is_an_error() {
        let mut buf = Vec::new();
        encode(Message::TermiosReply(sample_modes()), &mut buf);
        buf[1] |= 0x80; // a reserved flags bit, never set by encode_modes
        assert_eq!(decode(&buf), Decoded::Error(DecodeError::InvalidField));
    }

    #[test]
    fn garbled_control_char_byte_is_an_error() {
        let mut buf = Vec::new();
        encode(Message::TermiosReply(sample_modes()), &mut buf);
        buf[2] = 0xff; // the vintr byte, flipped to the reserved value
        assert_eq!(decode(&buf), Decoded::Error(DecodeError::InvalidField));
    }

    #[test]
    fn garbled_discard_input_byte_is_an_error() {
        let mut buf = Vec::new();
        encode(
            Message::TermiosSet {
                modes: sample_modes(),
                discard_input: false,
            },
            &mut buf,
        );
        let last = buf.len() - 1;
        buf[last] = 0x42; // neither 0 nor 1
        assert_eq!(decode(&buf), Decoded::Error(DecodeError::InvalidField));
    }

    #[test]
    fn bit_flipped_tag_is_type_confusion_caught_as_unknown_or_invalid() {
        // A single-bit flip on a real tag either lands on another real
        // message's tag (caught, if at all, by that message's own field
        // validation -- exercised elsewhere) or on a tag this codec never
        // assigned, which must always be an error, never a silent misparse.
        let mut buf = Vec::new();
        encode(Message::Ack, &mut buf); // tag 4 = 0b0000_0100
        buf[0] = 0b0000_1100; // flip bit 3: tag 12, unassigned
        assert_eq!(
            decode(&buf),
            Decoded::Error(DecodeError::UnknownTag(12)),
        );
    }

    // ----- encode_cc's defensive collapse (ask-claude.sh review finding 1) -----

    #[test]
    fn encode_collapses_posix_vdisable_aliases_to_the_same_disabled_marker() {
        // `Modes`'s fields are `pub`, so a caller need not go through
        // `src/terminal.rs`'s own `cc()` (which never builds these) to
        // construct `Some(0)` or `Some(0xff)`. Both must still mean
        // "disabled" on the wire, like `None`, not round-trip-corrupt or
        // be rejected as garbled.
        for cc in [None, Some(0), Some(0xff)] {
            let modes = Modes { vintr: cc, ..sample_modes() };
            let mut buf = Vec::new();
            encode(Message::TermiosReply(modes), &mut buf);
            match decode(&buf) {
                Decoded::Message(Message::TermiosReply(decoded), consumed) => {
                    assert_eq!(decoded.vintr, None, "input {cc:?}");
                    assert_eq!(consumed, buf.len());
                }
                other => panic!("input {cc:?}: expected a complete message, got {other:?}"),
            }
        }
    }

    // ----- back-to-back framing across arbitrary chunk boundaries -----
    // (ask-claude.sh review finding 2: the per-message split test above
    // proves each message decodes once it is whole, but not that a stream
    // carrying several messages back to back -- the real shape of traffic
    // on a pipe or socketpair -- survives being split at an arbitrary
    // point relative to a message boundary, using `decode`'s own
    // `consumed` to drive the caller's buffer the way #131/#132 will.)

    #[test]
    fn concatenated_stream_decodes_back_to_back_at_every_chunk_size() {
        let messages = all_sample_messages();
        let mut stream = Vec::new();
        for &msg in &messages {
            encode(msg, &mut stream);
        }
        for chunk_size in 1..=stream.len() {
            let mut buf: Vec<u8> = Vec::new();
            let mut pos = 0;
            let mut decoded = Vec::new();
            while pos < stream.len() {
                let end = (pos + chunk_size).min(stream.len());
                buf.extend_from_slice(&stream[pos..end]);
                pos = end;
                loop {
                    match decode(&buf) {
                        Decoded::Message(msg, consumed) => {
                            decoded.push(msg);
                            buf.drain(..consumed);
                        }
                        Decoded::Incomplete => break,
                        Decoded::Error(e) => panic!(
                            "chunk_size {chunk_size}: unexpected decode error {e:?} at stream pos {pos}"
                        ),
                    }
                }
            }
            assert!(
                buf.is_empty(),
                "chunk_size {chunk_size}: leftover bytes {buf:?}"
            );
            assert_eq!(
                decoded, messages,
                "chunk_size {chunk_size}: message sequence mismatch"
            );
        }
    }
}
