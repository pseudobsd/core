// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-065 row 65.15 `--rfork <applet>` comparison selector (2026-11-22,
//! `forkd-test` only).
//!
//! Parallel to [`forkd_only`]'s `--only` sentinel. When
//! `/data/psshd/forkd-applet-selftest.rfork` is present, its first line
//! names ONE self-test applet that `run_applet_selftest`
//! (contrib/sh/src/forkd.rs) additionally runs N=10 through the proven
//! `rfork_thread(RFPROC | RFCFDG)` child scheme (src/platform/child.rs:
//! own stack, `budget_set(0)`, `rdup` the pipe ends, ready byte, status
//! byte before `_exit`) in place of plain `libc::fork()`, logged as
//! `case <applet>-rfork` alongside the plain-fork row. The two rows
//! sit beside each other in the result file so the residue experiment
//! can tell `forked-rfork` vs `forked-fork` apart: if the rfork-arm
//! applet still crashes on run 2 the mechanism is unaffected by which
//! fork primitive the child comes from; if it stops crashing, the
//! plain-fork path is itself what seeds the residue (and `rfork_thread`
//! is the live-acceptance workaround for the applet path, mirroring
//! what the production builtin spawn already does).
//!
//! This module is pure (no PS5 or `forkd-test` dependencies), so
//! host-tests can `#[path]`-include it and exercise the selector parser
//! on the dev Mac.

use crate::forkd_only::SELFTEST_APPLETS;

/// Parse the `--rfork` sentinel file's content: strip the first line's
/// surrounding whitespace, and validate it against
/// `forkd_only::SELFTEST_APPLETS`. Returns the matched static applet
/// name, or `None` when the content is empty or names something off the
/// matrix.
///
/// Mirrors [`crate::forkd_only::parse_only_sentinel`]'s rules (one-line
/// value; trailing lines ignored), so an operator-written file with an
/// accidental second line parses as the first. A line naming an applet
/// outside the self-test matrix (e.g. `tail`, whose `-f` watcher thread
/// is incompatible with the fork-child rule) returns `None`.
pub fn parse_rfork_sentinel(content: &str) -> Option<&'static str> {
    let name = content.lines().next().unwrap_or("").trim();
    if name.is_empty() {
        return None;
    }
    SELFTEST_APPLETS.iter().copied().find(|a| *a == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_selftest_applet() {
        for name in SELFTEST_APPLETS {
            assert_eq!(
                parse_rfork_sentinel(name),
                Some(*name),
                "{name}: self-test applet must parse",
            );
        }
    }

    #[test]
    fn trims_whitespace_and_takes_first_line() {
        assert_eq!(parse_rfork_sentinel("ls"), Some("ls"));
        assert_eq!(parse_rfork_sentinel("  ls  "), Some("ls"));
        assert_eq!(parse_rfork_sentinel("ls\n"), Some("ls"));
        assert_eq!(parse_rfork_sentinel("\tls\t\n"), Some("ls"));
        assert_eq!(parse_rfork_sentinel("ls\nextra\n"), Some("ls"));
    }

    #[test]
    fn rejects_empty_or_whitespace() {
        assert_eq!(parse_rfork_sentinel(""), None);
        assert_eq!(parse_rfork_sentinel("\n"), None);
        assert_eq!(parse_rfork_sentinel("   \n"), None);
        assert_eq!(parse_rfork_sentinel("\n\n"), None);
    }

    #[test]
    fn rejects_unknown_or_multiword() {
        assert_eq!(parse_rfork_sentinel("tail"), None);
        assert_eq!(parse_rfork_sentinel("notanapplet"), None);
        assert_eq!(parse_rfork_sentinel("ls -la"), None);
        assert_eq!(parse_rfork_sentinel("coreutils"), None);
        assert_eq!(parse_rfork_sentinel("sh"), None);
    }

    #[test]
    fn decisive_rfork_target_is_ls() {
        // Pi's residue rank-1 (ITEM-065 `## 65.14 root-cause analysis
        // (desk, 2026-11-22)`): clap applets fault on heap-GROWTH in a
        // fork child after the first run of a boot has seeded the
        // residue. `ls` is the shortest clap-path applet that reproduces
        // 10/10 on the aged-run and takes no per-iter scratch, so it is
        // the cheapest comparison target. The parser must accept it as
        // a valid rfork selector.
        assert_eq!(parse_rfork_sentinel("ls"), Some("ls"));
    }
}
