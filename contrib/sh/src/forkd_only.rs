// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-065 residue-isolation `--only <applet>` selector (2026-11-22,
//! `forkd-test` only).
//!
//! Generalizes the earlier `--no-sort-env` sentinel. When
//! `/data/psshd/forkd-applet-selftest.only` is present, its first line
//! names ONE self-test applet; `run_applet_selftest` (contrib/sh/src/
//! forkd.rs) then skips every case whose name does not match, AND the
//! timing probe + 100-fork ratchet use the same applet (or skip, when it
//! is not ratchet-safe). The decisive experiment from pi's forest check
//! (scratchpad/forest-65-pi3.txt): with `--only true` (`true` is
//! non-clap and takes no argv), run 1 forks ZERO clap applets, so a
//! run-2 10/10 crash shape proves any clean fork-child `_exit` seeds the
//! residue (clap is only the victim), while 0/10 proves clap-path fork
//! children are required.
//!
//! This module is pure (no PS5 or `forkd-test` dependencies), so
//! host-tests can `#[path]`-include it and exercise the selector parser
//! on the dev Mac.

/// Self-test applet names, in the order they run. Must match the cases
/// in `run_applet_selftest` (contrib/sh/src/forkd.rs): the fixed-cases
/// loop (echo/ls/wc/false/sort/env) followed by the `run_case_n` set
/// (true/pwd/cat/head/uniq/mkdir/rmdir/rm/cp/mv). `tail` is excluded
/// from the matrix (its `-f` watcher thread is incompatible with the
/// fork-child rule, CLAUDE.md "Child-process scheme") and so is not a
/// valid `--only` target either.
pub const SELFTEST_APPLETS: &[&str] = &[
    "echo", "ls", "wc", "false", "sort", "env",
    "true", "pwd", "cat", "head", "uniq",
    "mkdir", "rmdir", "rm", "cp", "mv",
];

/// Applets whose timing/ratchet probe can run with a fixed argv across
/// every iteration -- no per-iteration scratch files, no self-induced
/// crash. A `--only` run that names an applet NOT in this set keeps the
/// matrix restriction but skips the timing probe and the 100-fork
/// ratchet (the forest-check experiment at `--only true` satisfies this
/// set trivially).
///
/// Deliberately excludes `sort` (rayon pool fails 8-10/10 in a fork
/// child, D7) and `env` (`exec` of a payload ELF returns ENOEXEC in a
/// fork child, not a stable ratchet applet).
pub const RATCHET_SAFE_APPLETS: &[&str] = &[
    "echo", "ls", "wc", "false", "true", "pwd",
];

/// Parse the `--only` sentinel file's content: strip the first line's
/// surrounding whitespace, and validate it against [`SELFTEST_APPLETS`].
/// Returns the matched static applet name, or `None` when the content
/// is empty or names something off the matrix.
///
/// Trailing lines after the first are ignored: the self-test treats the
/// sentinel as a one-line value, so an operator-written file with an
/// accidental second line parses as the first.
pub fn parse_only_sentinel(content: &str) -> Option<&'static str> {
    let name = content.lines().next().unwrap_or("").trim();
    if name.is_empty() {
        return None;
    }
    SELFTEST_APPLETS.iter().copied().find(|a| *a == name)
}

/// True when `applet` is a valid timing/ratchet target (fixed argv
/// across iterations and no self-induced crash).
pub fn is_ratchet_safe(applet: &str) -> bool {
    RATCHET_SAFE_APPLETS.contains(&applet)
}

/// Static argv for a ratchet/timing iteration of a ratchet-safe applet.
/// `None` for an applet not in [`RATCHET_SAFE_APPLETS`].
pub fn ratchet_argv(applet: &str) -> Option<&'static [&'static str]> {
    match applet {
        "echo" => Some(&["echo", "hi"]),
        "ls" => Some(&["ls", "/data/psshd"]),
        "wc" => Some(&["wc", "-l"]),
        "false" => Some(&["false"]),
        "true" => Some(&["true"]),
        "pwd" => Some(&["pwd"]),
        _ => None,
    }
}

/// Stdin bytes for a ratchet/timing iteration of a ratchet-safe applet.
/// Empty for every applet that does not consume stdin.
pub fn ratchet_stdin(applet: &str) -> &'static [u8] {
    match applet {
        "wc" => b"one\ntwo\n",
        _ => b"",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_selftest_applet() {
        for name in SELFTEST_APPLETS {
            assert_eq!(
                parse_only_sentinel(name),
                Some(*name),
                "{name}: self-test applet must parse",
            );
        }
    }

    #[test]
    fn trims_whitespace_and_takes_first_line() {
        assert_eq!(parse_only_sentinel("true"), Some("true"));
        assert_eq!(parse_only_sentinel("  true  "), Some("true"));
        assert_eq!(parse_only_sentinel("true\n"), Some("true"));
        assert_eq!(parse_only_sentinel("\ttrue\t\n"), Some("true"));
        assert_eq!(parse_only_sentinel("true\nextra\n"), Some("true"));
    }

    #[test]
    fn rejects_empty_or_whitespace() {
        assert_eq!(parse_only_sentinel(""), None);
        assert_eq!(parse_only_sentinel("\n"), None);
        assert_eq!(parse_only_sentinel("   \n"), None);
        assert_eq!(parse_only_sentinel("\n\n"), None);
    }

    #[test]
    fn rejects_unknown_or_multiword() {
        assert_eq!(parse_only_sentinel("tail"), None);
        assert_eq!(parse_only_sentinel("notanapplet"), None);
        assert_eq!(parse_only_sentinel("ls -la"), None);
        assert_eq!(parse_only_sentinel("coreutils"), None);
        assert_eq!(parse_only_sentinel("sh"), None);
    }

    #[test]
    fn selftest_matrix_matches_known_cases() {
        // Fixed-cases loop in `run_applet_selftest`.
        for name in ["echo", "ls", "wc", "false", "sort", "env"] {
            assert!(SELFTEST_APPLETS.contains(&name));
        }
        // run_case_n cases.
        for name in [
            "true", "pwd", "cat", "head", "uniq",
            "mkdir", "rmdir", "rm", "cp", "mv",
        ] {
            assert!(SELFTEST_APPLETS.contains(&name));
        }
        assert_eq!(SELFTEST_APPLETS.len(), 16);
    }

    #[test]
    fn ratchet_safe_is_subset_of_selftest() {
        for a in RATCHET_SAFE_APPLETS {
            assert!(
                SELFTEST_APPLETS.contains(a),
                "{a}: ratchet-safe applet must be in the self-test matrix",
            );
        }
    }

    #[test]
    fn ratchet_argv_defined_iff_ratchet_safe() {
        for a in SELFTEST_APPLETS {
            assert_eq!(
                ratchet_argv(a).is_some(),
                is_ratchet_safe(a),
                "{a}: ratchet_argv/is_ratchet_safe mismatch",
            );
        }
    }

    #[test]
    fn ratchet_argvs_begin_with_applet_name() {
        for a in RATCHET_SAFE_APPLETS {
            let argv = ratchet_argv(a).expect("ratchet-safe has argv");
            assert!(!argv.is_empty(), "{a}: argv empty");
            assert_eq!(argv[0], *a, "{a}: argv[0] must match applet");
        }
    }

    #[test]
    fn ratchet_stdin_is_empty_except_for_wc() {
        for a in RATCHET_SAFE_APPLETS {
            let expected: &[u8] = if *a == "wc" { b"one\ntwo\n" } else { b"" };
            assert_eq!(ratchet_stdin(a), expected, "{a}: ratchet_stdin mismatch");
        }
    }

    #[test]
    fn forest_check_experiment_target_is_ratchet_safe() {
        // Pi's forest check (forest-65-pi3.txt) names `--only true` as
        // the cheapest decisive experiment because `true` is non-clap
        // and takes no argv -- so run 1 forks ZERO clap applets even
        // with the ratchet + timing probe forking the same applet N+101
        // times.
        assert_eq!(parse_only_sentinel("true"), Some("true"));
        assert!(is_ratchet_safe("true"));
        let argv = ratchet_argv("true").expect("true ratchet argv");
        assert_eq!(argv, &["true"]);
        assert_eq!(ratchet_stdin("true"), b"");
    }

    #[test]
    fn sort_and_env_parse_but_are_not_ratchet_safe() {
        // D7: sort crashes in a fork child (rayon pool), env ENOEXECs.
        // `--only sort` or `--only env` is accepted (the matrix row
        // still runs) but the timing/ratchet probe must skip to avoid
        // confounding the residue signal.
        assert_eq!(parse_only_sentinel("sort"), Some("sort"));
        assert_eq!(parse_only_sentinel("env"), Some("env"));
        assert!(!is_ratchet_safe("sort"));
        assert!(!is_ratchet_safe("env"));
        assert_eq!(ratchet_argv("sort"), None);
        assert_eq!(ratchet_argv("env"), None);
    }
}
