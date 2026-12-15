// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Applet names for the coreutils multicall binary (ITEM-065 #65.1).
//!
//! This module is pure -- no uutils dependencies -- so `host-tests/` can
//! `#[path]`-include it and test `is_applet` on the host without pulling
//! in the uutils tree (the host-test crate stays small; the applets' behaviour is
//! tested by `contrib/coreutils/tests/applets_host.rs`, #184).

/// Applets linked in, in the order `coreutils --list` prints them.
pub const APPLETS: &[&str] = &[
    "ls",
    "cat",
    "cp",
    "mv",
    "rm",
    "mkdir",
    "rmdir",
    "wc",
    "head",
    "tail",
    "echo",
    "pwd",
    "env",
    "sort",
    "uniq",
    "true",
    "false",
    "uname",
    "date",
    "du",
    "md5sum",
    "sha256sum",
    "stat",
    "touch",
    "whoami",
    "more",
    "chmod",
    "cut",
    "sleep",
    "tr",
    "base64",
    "basename",
    "chgrp",
    "chown",
    "cksum",
    "dd",
    "dirname",
    "expr",
    "ln",
    "mktemp",
    "nohup",
    "od",
    "printenv",
    "readlink",
    "realpath",
    "seq",
    "stty",
    "tee",
    "find",
    "xargs",
    "sed",
    "grep",
    "egrep",
    "fgrep",
    "awk",
    "less",
    "hostname",
    "id",
    "who",
    "cmp",
    "diff",
    "arch",
    "b2sum",
    "comm",
    "csplit",
    "expand",
    "fmt",
    "fold",
    "install",
    "join",
    "link",
    "mkfifo",
    "nl",
    "nproc",
    "paste",
    "pathchk",
    "pr",
    "split",
    "sync",
    "tac",
    "truncate",
    "tsort",
    "unexpand",
    "unlink",
    "yes",
    "sysctl",
    "hexdump",
    "strings",
    "mount",
    "md5",
    "cal",
    "reset",
    "file",
    "gzip",
    "gunzip",
    "zcat",
    "tar",
    "zip",
    "unzip",
    "sha1sum",
    "sha512sum",
    "sum",
    "base32",
    "shuf",
    "numfmt",
    "factor",
    "tty",
    "logname",
    "hostid",
    "printf",
    "test",
    "hd",
    "usleep",
    "mountpoint",
];

/// True when `name` names something the coreutils multicall knows: one of
/// [`APPLETS`] or the multicall name itself (`coreutils`). The fork
/// server's routing rule (ITEM-065 D2) forks an external request whose
/// path basename is a linked applet *or* `coreutils`, so both count here.
pub fn is_applet(name: &str) -> bool {
    name == "coreutils" || APPLETS.contains(&name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_applet_knows_all_linked_names() {
        for name in APPLETS {
            assert!(is_applet(name), "expected {name} to be an applet");
        }
    }

    #[test]
    fn is_applet_knows_the_multicall_name() {
        assert!(is_applet("coreutils"));
    }

    #[test]
    fn is_applet_rejects_a_miss() {
        assert!(!is_applet("definitely-not-an-applet"));
        assert!(!is_applet("sh"));
        assert!(!is_applet(""));
    }
}
