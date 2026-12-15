// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `reset` applet (#191.3): put the user's terminal back to a sane state after a program left
//! it in a bad one (an editor killed in the alternate screen, `cat` of a binary).
//!
//! psshd plays the terminal's line discipline only (src/terminal.rs); drawing happens in the
//! client's terminal, so reset works by writing the standard escape sequences to stdout:
//! soft reset (`ESC [ ! p`), leave the alternate screen (`ESC [ ? 1049 l`), show the cursor
//! (`ESC [ ? 25 h`), normal attributes and charset (`ESC [ m`, `ESC ( B`), then the full
//! reset (`ESC c`). `reset -q` prints `$TERM` instead and writes nothing else. Other flags
//! of the BSD tool are refused, not ignored. It does not touch psshd's own line discipline
//! (echo, canonical mode): a tty mode broken on the server side is not repaired here.

use std::ffi::OsString;
use std::io::Write;

const USAGE: &str = "usage: reset [-q]";

/// The bytes `reset` writes.
pub const SEQUENCE: &[u8] = b"\x1b[!p\x1b[?1049l\x1b[?25h\x1b[m\x1b(B\x1bc";

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
    match args.as_slice() {
        [] => {
            let mut out = std::io::stdout();
            let _ = out.write_all(SEQUENCE);
            let _ = out.flush();
            0
        }
        [q] if q == "-q" => {
            let _ = writeln!(
                std::io::stdout(),
                "{}",
                std::env::var("TERM").unwrap_or_else(|_| "unknown".to_string())
            );
            0
        }
        _ => {
            eprintln!("{USAGE}");
            1
        }
    }
}
