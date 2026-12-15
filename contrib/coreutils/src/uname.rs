// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `uname` applet: print system identification from libc `uname(3)`.
//!
//! Written from the documented behaviour of BSD/POSIX `uname`, not from any
//! other implementation's source. Flags (short ones combine, e.g. `-sn`):
//!
//! - `-s` / `--kernel-name`        sysname
//! - `-o` / `--operating-system`   sysname (as on FreeBSD, where `-o` is `-s`)
//! - `-n` / `--nodename`           nodename
//! - `-r` / `--kernel-release`     release
//! - `-v` / `--kernel-version`     version
//! - `-m` / `--machine`            machine
//! - `-p` / `--processor`          machine (no separate processor field in
//!   `struct utsname`)
//! - `-a` / `--all`                `-s -n -r -v -m` (FreeBSD's `-a` set)
//!
//! No flag means `-s`. Selected fields print once each, space-separated, in
//! the fixed order sysname, nodename, release, version, machine, processor,
//! whatever order the flags came in. An unknown flag or any operand is a
//! usage error (status 1). The parse and format halves are pure so
//! `host-tests/` can `#[path]`-include this file and test them on the host.

use std::ffi::OsString;
use std::io::Write;

/// The `struct utsname` fields `uname` prints, as text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fields {
    pub sysname: String,
    pub nodename: String,
    pub release: String,
    pub version: String,
    pub machine: String,
}

/// Which fields to print.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Selection {
    pub sysname: bool,
    pub nodename: bool,
    pub release: bool,
    pub version: bool,
    pub machine: bool,
    pub processor: bool,
}

const USAGE: &str = "usage: uname [-amnoprsv]";

/// Parse `args` (args[0] is the program name). `Err` carries the message
/// for stderr (usage line included).
pub fn parse(args: &[String]) -> Result<Selection, String> {
    let mut sel = Selection::default();
    let mut any = false;
    let mut flags_done = false;
    for arg in args.iter().skip(1) {
        if !flags_done && arg == "--" {
            flags_done = true;
            continue;
        }
        if !flags_done && arg.starts_with("--") {
            match arg.as_str() {
                "--all" => set_all(&mut sel),
                "--kernel-name" | "--operating-system" => sel.sysname = true,
                "--nodename" => sel.nodename = true,
                "--kernel-release" => sel.release = true,
                "--kernel-version" => sel.version = true,
                "--machine" => sel.machine = true,
                "--processor" => sel.processor = true,
                _ => return Err(format!("uname: unrecognized option '{arg}'\n{USAGE}")),
            }
            any = true;
            continue;
        }
        if !flags_done && arg.len() > 1 && arg.starts_with('-') {
            for c in arg.chars().skip(1) {
                match c {
                    'a' => set_all(&mut sel),
                    's' | 'o' => sel.sysname = true,
                    'n' => sel.nodename = true,
                    'r' => sel.release = true,
                    'v' => sel.version = true,
                    'm' => sel.machine = true,
                    'p' => sel.processor = true,
                    _ => return Err(format!("uname: invalid option -- '{c}'\n{USAGE}")),
                }
            }
            any = true;
            continue;
        }
        return Err(format!("uname: extra operand '{arg}'\n{USAGE}"));
    }
    if !any {
        sel.sysname = true;
    }
    Ok(sel)
}

fn set_all(sel: &mut Selection) {
    sel.sysname = true;
    sel.nodename = true;
    sel.release = true;
    sel.version = true;
    sel.machine = true;
}

/// The output line (with its trailing newline) for `sel` over `f`.
pub fn format(sel: Selection, f: &Fields) -> String {
    let picked = [
        (sel.sysname, &f.sysname),
        (sel.nodename, &f.nodename),
        (sel.release, &f.release),
        (sel.version, &f.version),
        (sel.machine, &f.machine),
        (sel.processor, &f.machine),
    ];
    let mut line = picked
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    line.push('\n');
    line
}

/// One `utsname` field: up to its NUL, lossily decoded, with control
/// characters (the kernel version string can carry newlines and tabs)
/// turned into spaces and the ends trimmed.
pub fn field_text(raw: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = raw.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect();
    let text = String::from_utf8_lossy(&bytes);
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Read the running system's fields with libc `uname(3)`.
pub fn read_fields() -> std::io::Result<Fields> {
    // SAFETY: utsname is plain C data; all-zero is a valid value, and
    // uname() only writes into the buffer it is handed.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    // SAFETY: `u` is a valid, writable utsname.
    if unsafe { libc::uname(&mut u) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(Fields {
        sysname: field_text(&u.sysname),
        nodename: field_text(&u.nodename),
        release: field_text(&u.release),
        version: field_text(&u.version),
        machine: field_text(&u.machine),
    })
}

/// The applet entry point (args[0] is the applet name); returns the status.
pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let sel = match parse(&args) {
        Ok(sel) => sel,
        Err(msg) => {
            let _ = writeln!(std::io::stderr(), "{msg}");
            return 1;
        }
    };
    let fields = match read_fields() {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "uname: cannot get system name: {e}");
            return 1;
        }
    };
    let mut out = std::io::stdout().lock();
    if out.write_all(format(sel, &fields).as_bytes()).and_then(|_| out.flush()).is_err() {
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(a: &[&str]) -> Vec<String> {
        std::iter::once("uname").chain(a.iter().copied()).map(String::from).collect()
    }

    fn fields() -> Fields {
        Fields {
            sysname: "FreeBSD".into(),
            nodename: "ps5".into(),
            release: "11.0-RELEASE".into(),
            version: "FreeBSD 11.0 #0".into(),
            machine: "amd64".into(),
        }
    }

    fn out(a: &[&str]) -> String {
        format(parse(&argv(a)).expect("parse"), &fields())
    }

    #[test]
    fn no_flag_is_sysname() {
        assert_eq!(out(&[]), "FreeBSD\n");
    }

    #[test]
    fn each_single_flag() {
        assert_eq!(out(&["-s"]), "FreeBSD\n");
        assert_eq!(out(&["-o"]), "FreeBSD\n");
        assert_eq!(out(&["-n"]), "ps5\n");
        assert_eq!(out(&["-r"]), "11.0-RELEASE\n");
        assert_eq!(out(&["-v"]), "FreeBSD 11.0 #0\n");
        assert_eq!(out(&["-m"]), "amd64\n");
        assert_eq!(out(&["-p"]), "amd64\n");
    }

    #[test]
    fn all_is_snrvm() {
        assert_eq!(out(&["-a"]), "FreeBSD ps5 11.0-RELEASE FreeBSD 11.0 #0 amd64\n");
        assert_eq!(out(&["--all"]), out(&["-a"]));
        assert_eq!(out(&["-snrvm"]), out(&["-a"]));
    }

    #[test]
    fn combined_and_repeated_flags_print_in_fixed_order_once() {
        assert_eq!(out(&["-ms"]), "FreeBSD amd64\n");
        assert_eq!(out(&["-m", "-s"]), "FreeBSD amd64\n");
        assert_eq!(out(&["-s", "-o", "-s"]), "FreeBSD\n");
        assert_eq!(out(&["-a", "-p"]), "FreeBSD ps5 11.0-RELEASE FreeBSD 11.0 #0 amd64 amd64\n");
    }

    #[test]
    fn long_options() {
        assert_eq!(out(&["--kernel-name"]), "FreeBSD\n");
        assert_eq!(out(&["--operating-system"]), "FreeBSD\n");
        assert_eq!(out(&["--nodename", "--machine"]), "ps5 amd64\n");
        assert_eq!(out(&["--kernel-release", "--kernel-version"]), "11.0-RELEASE FreeBSD 11.0 #0\n");
        assert_eq!(out(&["--processor"]), "amd64\n");
    }

    #[test]
    fn double_dash_ends_flags() {
        assert_eq!(out(&["-n", "--"]), "ps5\n");
        assert!(parse(&argv(&["--", "-n"])).unwrap_err().contains("extra operand '-n'"));
    }

    #[test]
    fn usage_errors() {
        let e = parse(&argv(&["-x"])).unwrap_err();
        assert!(e.contains("invalid option -- 'x'") && e.contains(USAGE), "{e}");
        let e = parse(&argv(&["-sx"])).unwrap_err();
        assert!(e.contains("invalid option -- 'x'"), "{e}");
        let e = parse(&argv(&["--bogus"])).unwrap_err();
        assert!(e.contains("unrecognized option '--bogus'"), "{e}");
        let e = parse(&argv(&["foo"])).unwrap_err();
        assert!(e.contains("extra operand 'foo'"), "{e}");
    }

    #[test]
    fn lone_dash_is_an_operand() {
        assert!(parse(&argv(&["-"])).unwrap_err().contains("extra operand '-'"));
    }

    #[test]
    fn field_text_stops_at_nul_and_cleans_control_chars() {
        let raw: Vec<libc::c_char> =
            b"FreeBSD 11.0\n\troot@x \0junk".iter().map(|&b| b as libc::c_char).collect();
        assert_eq!(field_text(&raw), "FreeBSD 11.0  root@x");
        let empty: Vec<libc::c_char> = vec![0; 4];
        assert_eq!(field_text(&empty), "");
    }

    #[test]
    fn read_fields_matches_the_host() {
        // The real libc call on the host: sysname and machine are never empty.
        let f = read_fields().expect("uname(3)");
        assert!(!f.sysname.is_empty() && !f.machine.is_empty(), "{f:?}");
        let line = format(parse(&argv(&["-a"])).unwrap(), &f);
        assert!(line.starts_with(&f.sysname) && line.ends_with(&format!("{}\n", f.machine)));
    }
}
