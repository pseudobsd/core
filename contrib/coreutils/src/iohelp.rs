// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Small helpers shared by the hand-written applets (`hexdump`, `strings`, ...).

use std::io;

/// An I/O error as a plain message: Rust's `Display` appends " (os error N)", which no
/// BSD tool prints, so it is cut off.
pub fn os_msg(e: &io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    }
}

/// Parse a decimal count operand; `None` if it is not a non-negative number.
pub fn parse_count(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_msg_drops_the_errno_suffix() {
        let e = io::Error::from_raw_os_error(2);
        let m = os_msg(&e);
        assert!(!m.contains("os error"), "{m}");
        assert!(!m.is_empty());
    }

    #[test]
    fn parse_count_takes_digits_only() {
        assert_eq!(parse_count("16"), Some(16));
        assert_eq!(parse_count(""), None);
        assert_eq!(parse_count("-1"), None);
        assert_eq!(parse_count("1x"), None);
    }
}
