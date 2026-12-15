// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-184 #184.3: host tests for sysutils's applet dispatch, through the
//! `#[path]` include of `contrib/sysutils/src/applets.rs` in the host-tests
//! lib. Pins `clear`'s bytes, `--list`, and the two usage paths.

use psshd_host_tests::sysutils_applets::{run, APPLETS};

fn run_s(argv: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let rc = run(&argv, &mut out, &mut err);
    (rc, out, err)
}

#[test]
fn clear_by_subcommand_writes_erase_and_home() {
    let (rc, out, err) = run_s(&["sysutils", "clear"]);
    assert_eq!(rc, 0);
    assert_eq!(out, b"\x1b[2J\x1b[H");
    assert!(err.is_empty());
}

#[test]
fn clear_by_bare_name_writes_erase_and_home() {
    let (rc, out, err) = run_s(&["clear"]);
    assert_eq!(rc, 0);
    assert_eq!(out, b"\x1b[2J\x1b[H");
    assert!(err.is_empty());
}

#[test]
fn list_prints_applets_one_per_line() {
    let want: String = APPLETS.iter().map(|a| format!("{a}\n")).collect();
    for argv0 in ["sysutils", "sysutils.elf"] {
        let (rc, out, err) = run_s(&[argv0, "--list"]);
        assert_eq!(rc, 0, "{argv0}");
        assert_eq!(String::from_utf8(out).unwrap(), want, "{argv0}");
        assert!(err.is_empty(), "{argv0}");
    }
}

#[test]
fn unknown_applet_prints_usage_and_returns_1() {
    for argv in [&["sysutils", "nope"][..], &["nope"][..]] {
        let (rc, out, err) = run_s(argv);
        assert_eq!(rc, 1, "{argv:?}");
        assert!(out.is_empty(), "{argv:?}");
        let err = String::from_utf8(err).unwrap();
        assert!(err.starts_with("sysutils: unknown applet 'nope'\nusage: "), "{err}");
        assert!(err.ends_with('\n'), "{err}");
        for a in APPLETS {
            assert!(err.contains(&format!(" {a}")), "{a} missing from {err}");
        }
    }
}

#[test]
fn bare_sysutils_is_missing_applet_name_usage() {
    let (rc, out, err) = run_s(&["sysutils"]);
    assert_eq!(rc, 1);
    assert!(out.is_empty());
    let err = String::from_utf8(err).unwrap();
    assert!(err.starts_with("sysutils: missing applet name\nusage: "), "{err}");
}

// #186: the host has no FreeBSD process table (`do_ps` says so), so the real applets report that
// and exit 2; the matching itself is tested over `do_ps`-format text in applets.rs's unit tests.
#[test]
fn pgrep_pkill_killall_report_an_unreadable_table_rc_2_on_the_host() {
    for name in ["pgrep", "pkill", "killall", "pidof"] {
        let (rc, out, err) = run_s(&["sysutils", name, "sh"]);
        assert_eq!(rc, 2, "{name}");
        assert_eq!(
            String::from_utf8(out).unwrap(),
            format!("{name}: cannot read the process table: ps: not supported on this host\n"),
            "{name}"
        );
        assert!(err.is_empty(), "{name}");
    }
}

// #191.6: no utmp, no session list: uptime summary with 0 users, then FreeBSD's header; -h drops it.
#[test]
fn w_prints_uptime_zero_users_and_the_header() {
    let (rc, out, err) = run_s(&["sysutils", "w"]);
    assert_eq!(rc, 0);
    let out = String::from_utf8(out).unwrap();
    let mut l = out.lines();
    let first = l.next().unwrap();
    assert!(first.starts_with("up ") && first.ends_with(", 0 users"), "{out}");
    assert_eq!(l.next(), Some("USER       TTY      FROM              LOGIN@  IDLE WHAT"));
    assert_eq!(l.next(), None);
    assert!(err.is_empty());
    let (rc, out, _) = run_s(&["sysutils", "w", "-h"]);
    assert_eq!(rc, 0);
    assert_eq!(String::from_utf8(out).unwrap().lines().count(), 1);
    let (rc, out, _) = run_s(&["sysutils", "w", "-x"]);
    assert_eq!((rc, out.as_slice()), (1, b"w: usage: w [-h]\n".as_slice()));
}
