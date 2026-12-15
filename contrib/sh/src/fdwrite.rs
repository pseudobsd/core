// SPDX-License-Identifier: GPL-3.0-or-later
//
//! `fdwrite` -- the ITEM-105 #105.7 extra-fd evidence instrument,
//! test-only behind the `forkd-test` cargo feature (off by default).
//! Mirrors `pipecount.rs`'s shape (ITEM-065 D4): `fdwrite <fd> <text>`
//! writes `<text>` to descriptor `<fd>` and exits 0, or exits 1 when the
//! `write` fails. 105.8's live run uses this as the evidence that a
//! descriptor the forkd server routed into a forked child was really
//! open there.
//!
//! The whole module is gated at its `mod` declaration in main.rs
//! (`#[cfg(feature = "forkd-test")]`), so it compiles only into live
//! probe/acceptance builds of `sh.elf`. Unlike `pipecount::run`,
//! `fdwrite` takes arguments, so its argument parsing
//! (`parse_args`) is kept free of any `target_vendor` gate -- it is
//! plain Rust over `OsString`s -- so host-tests (ITEM-007) can exercise
//! it directly without a PS5 build. Only the body that actually calls
//! `write(2)` (`run`) is gated `#[cfg(target_vendor = "sie")]`, like
//! `pipecount::run`/`count_pipes`.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;

/// `fdwrite`'s own argv, parsed: the descriptor to write to and the
/// bytes to write.
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub fd: i32,
    pub text: Vec<u8>,
}

/// Why `parse_args` refused `fdwrite`'s argv.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The fd argument is missing, empty, or not a valid `i32`.
    BadFd,
    /// The text argument is missing.
    MissingText,
}

/// Parse `fdwrite <fd> <text>`'s own arguments -- `args` is `argv[1..]`
/// (the applet name itself, `argv[0]`, already stripped by the caller,
/// matching `coreutils::dispatch`'s own convention that `args[0]` is the
/// applet name). Pure and host-tested (ITEM-105 #105.7): a bad/missing
/// fd argument and a missing text argument.
pub fn parse_args(args: &[OsString]) -> Result<Parsed, ParseError> {
    let fd: i32 = args
        .first()
        .and_then(|a| a.to_str())
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse().ok())
        .ok_or(ParseError::BadFd)?;
    let text = args
        .get(1)
        .map(|a| a.as_os_str().as_bytes().to_vec())
        .ok_or(ParseError::MissingText)?;
    Ok(Parsed { fd, text })
}

/// The `fdwrite` applet body (ITEM-105 #105.7): parse `args` (full argv,
/// `args[0]` the applet name, matching `coreutils::dispatch`'s own
/// convention) and write the parsed text to the parsed fd, returning 0
/// on success or 1 when parsing or the `write` itself fails. Runs as a
/// forked applet child in `forkd.rs`'s `applet_child_main`, past the
/// rfork_thread setup window the CLAUDE.md child-process scheme
/// restricts (the ready byte is already written and the fd plan is
/// already applied by this point) -- same as `pipecount::run`, so std
/// allocation here is fine.
#[allow(dead_code)]
#[cfg(target_vendor = "sie")]
pub fn run(args: &[OsString]) -> i32 {
    // ITEM-105 #105.7 review (ask-claude.sh --diff): `args` is this
    // applet's own argv, always carrying argv[0] in production, but
    // nothing proves that against a malformed `Run`. `&args[1..]`
    // would panic on an empty slice; this runs in a forked child,
    // where CLAUDE.md's "Child-process scheme" forbids a panic
    // outright, so `get` + `unwrap_or` degrades to "no arguments"
    // (exit 1 below) instead.
    let parsed = match parse_args(args.get(1..).unwrap_or(&[])) {
        Ok(p) => p,
        Err(_) => return 1,
    };
    let mut off = 0usize;
    while off < parsed.text.len() {
        // SAFETY: the slice from `off` is valid for its own length for
        // the duration of the call.
        let n = unsafe {
            libc::write(
                parsed.fd,
                parsed.text[off..].as_ptr() as *const _,
                parsed.text.len() - off,
            )
        };
        if n <= 0 {
            return 1;
        }
        off += n as usize;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fd_and_text() {
        let args = vec![OsString::from("10"), OsString::from("hi")];
        assert_eq!(
            parse_args(&args),
            Ok(Parsed {
                fd: 10,
                text: b"hi".to_vec(),
            })
        );
    }

    #[test]
    fn missing_fd_is_bad_fd() {
        let args: Vec<OsString> = vec![];
        assert_eq!(parse_args(&args), Err(ParseError::BadFd));
    }

    #[test]
    fn non_numeric_fd_is_bad_fd() {
        let args = vec![OsString::from("abc"), OsString::from("hi")];
        assert_eq!(parse_args(&args), Err(ParseError::BadFd));
    }

    #[test]
    fn empty_fd_is_bad_fd() {
        let args = vec![OsString::from(""), OsString::from("hi")];
        assert_eq!(parse_args(&args), Err(ParseError::BadFd));
    }

    #[test]
    fn missing_text_is_missing_text() {
        let args = vec![OsString::from("10")];
        assert_eq!(parse_args(&args), Err(ParseError::MissingText));
    }
}
