//! `echo` builtin. Child-safe: see `super` (mod.rs) for the rules.

use std::io::Write;

/// `echo`: the arguments separated by single spaces, then `\n`. Status 0,
/// or 1 if a write fails (the reader went away). No `format!`, no
/// allocation: each piece is a `write_all` of bytes that already exist.
pub fn do_echo(out: &mut dyn Write, args: &[&str]) -> i32 {
    for (i, a) in args.iter().enumerate() {
        if i > 0 && out.write_all(b" ").is_err() {
            return 1;
        }
        if out.write_all(a.as_bytes()).is_err() {
            return 1;
        }
    }
    if out.write_all(b"\n").is_err() {
        return 1;
    }
    0
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn echo_joins_args_with_spaces() {
        let mut out = Vec::new();
        assert_eq!(do_echo(&mut out, &["hello", "world"]), 0);
        assert_eq!(out, b"hello world\n");
    }

    #[test]
    fn echo_with_no_args_prints_newline() {
        let mut out = Vec::new();
        assert_eq!(do_echo(&mut out, &[]), 0);
        assert_eq!(out, b"\n");
    }

    /// A writer that always fails, standing in for a closed pipe.
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from_raw_os_error(libc::EPIPE))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn echo_reports_write_failure_as_status_1() {
        assert_eq!(do_echo(&mut Broken, &["x"]), 1);
    }
}
