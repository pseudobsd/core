// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! #184.2: command behaviour at the desk. Runs the built `coreutils` binary by applet
//! name (`coreutils <applet> ...`, then once through an argv[0] link) and asserts exact
//! stdout, stderr and exit code for platform-neutral applets, so a regression in an
//! applet's output or errors is seen on the host before any console run. The console
//! run then answers only "does it link and run there".

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_coreutils")
}

fn run(args: &[&str], stdin: &str) -> Out {
    run_in(None, args, stdin)
}

fn run_in(cwd: Option<&Path>, args: &[&str], stdin: &str) -> Out {
    use std::io::Write;
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd.spawn().expect("spawn coreutils");
    // An applet that exits without reading its stdin gives BrokenPipe; not a failure here.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = child.wait_with_output().unwrap();
    Out {
        code: o.status.code().expect("exit code, not a signal"),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

/// Like `run_in` but with byte stdin and byte stdout (gzip and tar streams are binary).
fn run_raw(cwd: Option<&Path>, args: &[&str], stdin: &[u8]) -> (i32, Vec<u8>, String) {
    use std::io::Write;
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    let mut child = cmd.spawn().expect("spawn coreutils");
    let _ = child.stdin.take().unwrap().write_all(stdin);
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().expect("exit code, not a signal"),
        o.stdout,
        String::from_utf8(o.stderr).unwrap(),
    )
}

/// A scratch directory under the temp dir, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("coreutils-184-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn applets_source() -> Vec<String> {
    let src = include_str!("../src/applets.rs");
    let start = src.find("pub const APPLETS: &[&str] = &[").unwrap();
    let body = &src[start..];
    let end = body.find("];").unwrap();
    body[..end]
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix('"')
                .and_then(|r| r.strip_suffix("\","))
                .map(str::to_string)
        })
        .collect()
}

#[test]
fn list_equals_the_applets_table() {
    let o = run(&["--list"], "");
    assert_eq!(o.code, 0);
    assert_eq!(o.stderr, "");
    let got: Vec<&str> = o.stdout.lines().collect();
    let want = applets_source();
    assert!(want.len() >= 60, "parsed only {} applets", want.len());
    assert_eq!(got, want.iter().map(String::as_str).collect::<Vec<_>>());
}

#[test]
fn echo_prints_its_arguments() {
    let o = run(&["echo", "hi", "there"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "hi there\n", ""));
}

#[test]
fn cat_of_a_temp_file() {
    let s = Scratch::new("cat");
    let f = s.0.join("a.txt");
    std::fs::write(&f, "one\ntwo\n").unwrap();
    let o = run(&["cat", f.to_str().unwrap()], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "one\ntwo\n", ""));
}

#[test]
fn cat_of_a_missing_file_prints_text_not_a_message_id() {
    // psshd #177: without embedded locales a uu_* error printed its Fluent id.
    // The prefix is the name the binary was called by: `coreutils` for
    // `coreutils cat`, `cat` for the installed link form.
    let s = Scratch::new("catmiss");
    let f = s.0.join("nope");
    let o = run(&["cat", f.to_str().unwrap()], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stdout, "");
    assert_eq!(o.stderr, format!("coreutils: {}: No such file or directory\n", f.display()));

    let link = s.0.join("cat");
    std::os::unix::fs::symlink(bin(), &link).unwrap();
    let o = Command::new(&link).env("LC_ALL", "C").arg(&f).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), "");
    assert_eq!(
        String::from_utf8(o.stderr).unwrap(),
        format!("cat: {}: No such file or directory\n", f.display())
    );
}

#[test]
fn wc_counts_lines() {
    let o = run(&["wc", "-l"], "a\nb\nc\n");
    assert_eq!((o.code, o.stdout.trim(), o.stderr.as_str()), (0, "3", ""));
}

#[test]
fn sort_orders_lines() {
    let o = run(&["sort"], "b\na\nc\n");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "a\nb\nc\n", ""));
}

#[test]
fn head_n_takes_the_first_lines() {
    let o = run(&["head", "-n", "2"], "1\n2\n3\n");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "1\n2\n", ""));
}

#[test]
fn tr_translates() {
    let o = run(&["tr", "a-z", "A-Z"], "abc\n");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "ABC\n", ""));
}

#[test]
fn seq_counts() {
    let o = run(&["seq", "3"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "1\n2\n3\n", ""));
}

#[test]
fn basename_strips_the_directory() {
    let o = run(&["basename", "/a/b/c.txt"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "c.txt\n", ""));
}

#[test]
fn expr_adds() {
    let o = run(&["expr", "2", "+", "3"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "5\n", ""));
}

#[test]
fn ls_of_a_temp_dir_lists_its_files() {
    let s = Scratch::new("ls");
    std::fs::write(s.0.join("b"), "").unwrap();
    std::fs::write(s.0.join("a"), "").unwrap();
    let o = run(&["ls", "-1", s.0.to_str().unwrap()], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "a\nb\n", ""));
}

#[test]
fn ls_into_a_pipe_prints_one_name_per_line_and_a_later_format_flag_wins() {
    // #207: stdout here is a pipe, so `ls` with no format flag gives one name per line
    // (the console's is_terminal() lied for pipes, so the applet decides by fstat). A later
    // `-C` still gives columns (several names on one line); `-m` gives a comma list.
    let s = Scratch::new("ls207");
    for n in ["a", "b", "c"] {
        std::fs::write(s.0.join(n), "").unwrap();
    }
    let d = s.0.to_str().unwrap();
    let o = run(&["ls", d], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "a\nb\nc\n", ""));
    let o = run(&["ls", "-C", d], "");
    assert_eq!(o.code, 0);
    assert_eq!(o.stdout.lines().count(), 1, "-C on a pipe is columns: {:?}", o.stdout);
    let o = run(&["ls", "-m", d], "");
    assert_eq!(o.stdout, "a, b, c\n");
    // A name with a space prints literally (no shell quotes) into a pipe.
    std::fs::write(s.0.join("d e"), "").unwrap();
    let o = run(&["ls", d], "");
    assert_eq!(o.stdout, "a\nb\nc\nd e\n");
}

#[test]
fn an_argv0_link_dispatches_by_name() {
    // The installed form: a file named after the applet (`ls` -> coreutils).
    let s = Scratch::new("argv0");
    let link = s.0.join("echo");
    std::os::unix::fs::symlink(bin(), &link).unwrap();
    let o = Command::new(&link).env("LC_ALL", "C").arg("via-link").output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(String::from_utf8(o.stdout).unwrap(), "via-link\n");
    assert_eq!(String::from_utf8(o.stderr).unwrap(), "");
}

#[test]
fn an_unknown_applet_is_127() {
    let o = run(&["no-such-applet"], "");
    assert_eq!(o.code, 127);
    assert_eq!(o.stdout, "");
    assert_eq!(o.stderr, "coreutils: unknown applet 'no-such-applet'\n");
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn arch_help_exits_zero() {
    let o = run(&["arch", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn b2sum_help_exits_zero() {
    let o = run(&["b2sum", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn comm_help_exits_zero() {
    let o = run(&["comm", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn csplit_help_exits_zero() {
    let o = run(&["csplit", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn expand_help_exits_zero() {
    let o = run(&["expand", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn fmt_help_exits_zero() {
    let o = run(&["fmt", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn fold_help_exits_zero() {
    let o = run(&["fold", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn install_help_exits_zero() {
    let o = run(&["install", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn join_help_exits_zero() {
    let o = run(&["join", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn link_help_exits_zero() {
    let o = run(&["link", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn mkfifo_help_exits_zero() {
    let o = run(&["mkfifo", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn nl_help_exits_zero() {
    let o = run(&["nl", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn nproc_help_exits_zero() {
    let o = run(&["nproc", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn paste_help_exits_zero() {
    let o = run(&["paste", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn pathchk_help_exits_zero() {
    let o = run(&["pathchk", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn pr_help_exits_zero() {
    let o = run(&["pr", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn split_help_exits_zero() {
    let o = run(&["split", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn sync_help_exits_zero() {
    let o = run(&["sync", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn tac_help_exits_zero() {
    let o = run(&["tac", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn truncate_help_exits_zero() {
    let o = run(&["truncate", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn tsort_help_exits_zero() {
    let o = run(&["tsort", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn unexpand_help_exits_zero() {
    let o = run(&["unexpand", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn unlink_help_exits_zero() {
    let o = run(&["unlink", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn yes_help_exits_zero() {
    let o = run(&["yes", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// #189: every batch applet answers --version with text and exit 0 (the live check's shape).
#[test]
fn batch_189_version_exits_zero() {
    for n in [
        "arch", "b2sum", "comm", "csplit", "expand", "fmt", "fold", "install", "join", "link",
        "mkfifo", "nl", "nproc", "paste", "pathchk", "pr", "split", "sync", "tac", "truncate",
        "tsort", "unexpand", "unlink", "yes",
    ] {
        let o = run(&[n, "--version"], "");
        assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{n}");
        assert!(o.stdout.contains(n), "{n}: {}", o.stdout);
    }
}

#[test]
fn batch_189_real_output() {
    assert_eq!(run(&["tac"], "a\nb\n").stdout, "b\na\n");
    assert_eq!(run(&["paste", "-s", "-d,"], "a\nb\n").stdout, "a,b\n");
    assert_eq!(run(&["fold", "-w", "2"], "abcd\n").stdout, "ab\ncd\n");
    assert_eq!(run(&["tsort"], "a b\nb c\n").stdout, "a\nb\nc\n");
    assert_eq!(run(&["expand"], "a\tb\n").stdout, "a       b\n");
    assert_eq!(run(&["nl"], "x\n").stdout, "     1\tx\n");
}

// #187: hexdump, strings, sysctl and mount (hand-written applets in contrib/coreutils/src).
#[test]
fn hexdump_c_of_a_known_file() {
    let d = Scratch::new("hexdump");
    let f = d.0.join("k.bin");
    std::fs::write(&f, b"\x7fELF\x02\x01\x01\x00hello, world\n").unwrap();
    let o = run(&["hexdump", "-C", f.to_str().unwrap()], "");
    assert_eq!(
        (o.code, o.stderr.as_str(), o.stdout.as_str()),
        (
            0,
            "",
            "00000000  7f 45 4c 46 02 01 01 00  68 65 6c 6c 6f 2c 20 77  |.ELF....hello, w|\n\
             00000010  6f 72 6c 64 0a                                    |orld.|\n\
             00000015\n"
        )
    );
}

#[test]
fn hexdump_reads_stdin_and_collapses_repeats() {
    let o = run(&["hexdump", "-C"], &"A".repeat(48));
    assert_eq!(o.code, 0);
    assert_eq!(
        o.stdout,
        "00000000  41 41 41 41 41 41 41 41  41 41 41 41 41 41 41 41  |AAAAAAAAAAAAAAAA|\n*\n00000030\n"
    );
    let v = run(&["hexdump", "-Cv"], &"A".repeat(48));
    assert_eq!(v.stdout.lines().count(), 4, "{}", v.stdout);
}

#[test]
fn hexdump_missing_file_and_bad_option() {
    let o = run(&["hexdump", "-C", "/nonexistent-187"], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stderr, "hexdump: /nonexistent-187: No such file or directory\n");
    assert_eq!(o.stdout, "");
    let o = run(&["hexdump", "-q"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("hexdump: unknown option -- q"), "{}", o.stderr);
}

#[test]
fn strings_on_a_binary_file() {
    let d = Scratch::new("strings");
    let f = d.0.join("elf");
    std::fs::write(&f, b"\x7fELF\x00\x00abc\x00libc.so.7\x00\x01ok\x00_start\x02").unwrap();
    let o = run(&["strings", f.to_str().unwrap()], "");
    assert_eq!((o.code, o.stderr.as_str(), o.stdout.as_str()), (0, "", "libc.so.7\n_start\n"));
    let o = run(&["strings", "-n", "2", f.to_str().unwrap()], "");
    assert_eq!(o.stdout, "ELF\nabc\nlibc.so.7\nok\n_start\n");
    let o = run(&["strings", "-t", "d", f.to_str().unwrap()], "");
    assert_eq!(o.stdout, "     10 libc.so.7\n     24 _start\n");
}

#[test]
fn strings_reads_stdin_and_reports_a_missing_file() {
    assert_eq!(run(&["strings"], "xx\0hello\0").stdout, "hello\n");
    let o = run(&["strings", "/nonexistent-187"], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stderr, "strings: /nonexistent-187: No such file or directory\n");
}

// The host's own kernel answers: macOS and FreeBSD both have kern.ostype and hw.ncpu.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn sysctl_reads_by_name() {
    let o = run(&["sysctl", "-n", "kern.ostype"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    let os = o.stdout.trim_end().to_string();
    assert!(!os.is_empty() && !os.contains(':'), "{os:?}");
    let o = run(&["sysctl", "kern.ostype"], "");
    assert_eq!(o.stdout, format!("kern.ostype: {os}\n"));
    let o = run(&["sysctl", "-n", "hw.ncpu"], "");
    assert!(o.stdout.trim().parse::<u32>().unwrap() >= 1, "{}", o.stdout);
    // By number (#192): CTL_KERN.KERN_OSTYPE = 1.1 on both hosts.
    let o = run(&["sysctl", "1.1"], "");
    assert_eq!((o.code, o.stdout), (0, format!("1.1: {os}\n")));
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn sysctl_node_walk_and_errors() {
    let o = run(&["sysctl", "kern"], "");
    assert_eq!(o.code, 0);
    assert!(o.stdout.lines().any(|l| l.starts_with("kern.ostype: ")), "{}", o.stdout);
    let a = run(&["sysctl", "-a"], "");
    assert_eq!(a.code, 0);
    assert!(a.stdout.lines().any(|l| l.starts_with("kern.ostype: ")));
    assert!(a.stdout.lines().any(|l| l.starts_with("hw.ncpu: ")));
    let o = run(&["sysctl", "no.such.oid"], "");
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert_eq!(o.stderr, "sysctl: unknown oid 'no.such.oid'\n");
}

#[test]
fn sysctl_refuses_a_set_and_no_operand() {
    let o = run(&["sysctl", "kern.ostype=x"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("read-only"), "{}", o.stderr);
    let o = run(&["sysctl"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("sysctl: usage: sysctl"), "{}", o.stderr);
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn mount_lists_the_root_filesystem() {
    let o = run(&["mount"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.lines().any(|l| l.contains(" on / (") && l.ends_with(')')), "{}", o.stdout);
    let o = run(&["mount", "/dev/x", "/mnt"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("read-only"), "{}", o.stderr);
}

#[test]
fn md5_prints_freebsd_shapes() {
    let s = Scratch::new("md5");
    let f = s.0.join("a.txt");
    std::fs::write(&f, "abc").unwrap();
    let fs = f.to_str().unwrap();
    let h = "900150983cd24fb0d6963f7d28e17f72";
    let o = run(&["md5", fs], "");
    assert_eq!((o.code, o.stdout, o.stderr), (0, format!("MD5 ({fs}) = {h}\n"), String::new()));
    let o = run(&["md5", "-r", fs], "");
    assert_eq!(o.stdout, format!("{h} {fs}\n"));
    let o = run(&["md5", "-q", fs], "");
    assert_eq!(o.stdout, format!("{h}\n"));
    let o = run(&["md5", "-s", "abc"], "");
    assert_eq!((o.code, o.stdout), (0, format!("MD5 (\"abc\") = {h}\n")));
    let o = run(&["md5"], "abc");
    assert_eq!(o.stdout, format!("{h}\n"));
    let o = run(&["md5", "-p"], "abc");
    assert_eq!(o.stdout, format!("abc{h}\n"));
    let o = run(&["md5", "/no/such/file.191"], "");
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert_eq!(o.stderr, "md5: /no/such/file.191: No such file or directory\n");
    let o = run(&["md5", "-z"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("md5: illegal option -- z"), "{}", o.stderr);
}

#[test]
fn cal_prints_a_month_and_a_year() {
    let o = run(&["cal", "12", "2026"], "");
    assert_eq!(o.code, 0);
    assert_eq!(
        o.stdout,
        "   December 2026\nSu Mo Tu We Th Fr Sa\n       1  2  3  4  5\n \
         6  7  8  9 10 11 12\n13 14 15 16 17 18 19\n20 21 22 23 24 25 26\n27 28 29 30 31\n"
    );
    let o = run(&["cal", "-m", "2", "2024"], "");
    assert_eq!(
        o.stdout,
        "   February 2024\nMo Tu We Th Fr Sa Su\n          1  2  3  4\n \
         5  6  7  8  9 10 11\n12 13 14 15 16 17 18\n19 20 21 22 23 24 25\n26 27 28 29\n"
    );
    let o = run(&["cal", "2026"], "");
    assert_eq!(o.code, 0);
    let first = o.stdout.lines().nth(2).unwrap();
    assert_eq!(first, "      January               February               March");
    assert!(o.stdout.lines().next().unwrap().trim() == "2026");
    assert_eq!(o.stdout.lines().filter(|l| l.starts_with("Su Mo Tu")).count(), 4);
    let o = run(&["cal"], "");
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("Su Mo Tu We Th Fr Sa"), "{}", o.stdout);
    let o = run(&["cal", "8", "2026"], "");
    assert!(o.stdout.ends_with("30 31\n"), "{}", o.stdout);
    assert_eq!(o.stdout.lines().count(), 8, "{}", o.stdout);
    let o = run(&["cal", "-\u{e9}"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("cal: illegal option -- \u{e9}"), "{}", o.stderr);
    let o = run(&["cal", "13", "2026"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "cal: illegal month value: use 1-12\n"));
    let o = run(&["cal", "0"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "cal: illegal year value: use 1-9999\n"));
}

#[test]
fn reset_writes_the_reset_sequence() {
    let o = run(&["reset"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!(o.stdout, "\x1b[!p\x1b[?1049l\x1b[?25h\x1b[m\x1b(B\x1bc");
    assert!(o.stdout.ends_with("\x1bc"));
    let o = run(&["reset", "-q"], "");
    assert_eq!(o.code, 0);
    assert!(o.stdout.ends_with('\n') && !o.stdout.contains('\x1b'), "{:?}", o.stdout);
    let o = run(&["reset", "-x"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "usage: reset [-q]\n"));
}

#[test]
fn file_classifies_paths() {
    let s = Scratch::new("file");
    let d = &s.0;
    let p = |n: &str| d.join(n).to_str().unwrap().to_string();
    std::fs::write(d.join("empty"), "").unwrap();
    std::fs::write(d.join("t.txt"), "hello\n").unwrap();
    std::fs::write(d.join("run.sh"), "#!/bin/sh\necho hi\n").unwrap();
    std::fs::write(d.join("bin"), [0u8, 1, 2, 3]).unwrap();
    let mut elf = vec![0u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[6] = 1;
    elf[16] = 2;
    elf[18] = 0x3e;
    std::fs::write(d.join("prog"), &elf).unwrap();
    std::os::unix::fs::symlink("t.txt", d.join("lnk")).unwrap();
    std::fs::create_dir(d.join("sub")).unwrap();
    for (n, want) in [
        ("empty", "empty"),
        ("t.txt", "ASCII text"),
        ("run.sh", "a /bin/sh script, ASCII text executable"),
        ("bin", "data"),
        ("prog", "ELF 64-bit LSB executable, x86-64, version 1"),
        ("lnk", "symbolic link to t.txt"),
        ("sub", "directory"),
    ] {
        let o = run(&["file", &p(n)], "");
        assert_eq!((o.code, o.stdout), (0, format!("{}: {want}\n", p(n))), "{n}");
    }
    let o = run(&["file", "-b", &p("t.txt")], "");
    assert_eq!(o.stdout, "ASCII text\n");
    let o = run(&["file", &p("nope")], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stdout, format!("{}: cannot open `{}' (No such file or directory)\n", p("nope"), p("nope")));
    let o = run(&["file"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "usage: file [-bh] file ...\n"));
}

#[test]
fn gzip_gunzip_zcat_round_trip() {
    let s = Scratch::new("gzip");
    let d = s.0.as_path();
    let text = "hello gzip\n".repeat(500);
    std::fs::write(d.join("a.txt"), &text).unwrap();
    // gzip replaces the file with a.txt.gz; -k keeps it.
    let o = run_in(Some(d), &["gzip", "a.txt"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    assert!(!d.join("a.txt").exists() && d.join("a.txt.gz").exists());
    let gz = std::fs::read(d.join("a.txt.gz")).unwrap();
    assert_eq!(&gz[..2], &[0x1f, 0x8b]);
    assert!(gz.len() < text.len() / 4);
    // zcat prints the text and leaves the file.
    let o = run_in(Some(d), &["zcat", "a.txt.gz"], "");
    assert_eq!((o.code, o.stdout), (0, text.clone()));
    assert!(d.join("a.txt.gz").exists());
    // gunzip -k restores a.txt and keeps the .gz; a second gunzip refuses to overwrite.
    let o = run_in(Some(d), &["gunzip", "-k", "a.txt.gz"], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap(), text);
    let o = run_in(Some(d), &["gunzip", "a.txt.gz"], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stderr, "gunzip: a.txt already exists; not overwritten\n");
    assert!(d.join("a.txt.gz").exists());
    // -f overwrites and, without -k, removes the .gz.
    let o = run_in(Some(d), &["gzip", "-df", "a.txt.gz"], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!d.join("a.txt.gz").exists());
    // -c writes to stdout and keeps the file.
    let (code, out, _) = run_raw(Some(d), &["gzip", "-c", "a.txt"], b"");
    assert_eq!(code, 0);
    assert_eq!(&out[..2], &[0x1f, 0x8b]);
    assert!(d.join("a.txt").exists());
    // -t checks a stream without writing; a symlink is refused and left alone.
    run_in(Some(d), &["gzip", "-k", "a.txt"], "");
    let o = run_in(Some(d), &["gzip", "-t", "a.txt.gz"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    let o = run_in(Some(d), &["gzip", "-t", "a.txt"], "");
    assert_eq!(o.code, 1);
    std::os::unix::fs::symlink("a.txt", d.join("lnk")).unwrap();
    let o = run_in(Some(d), &["gzip", "lnk"], "");
    assert_eq!((o.code, o.stderr.as_str()), (2, "gzip: lnk is not a regular file -- ignored\n"));
    assert!(d.join("lnk").exists() && !d.join("lnk.gz").exists());
    // .tgz becomes .tar.
    std::fs::rename(d.join("a.txt.gz"), d.join("b.tgz")).unwrap();
    assert_eq!(run_in(Some(d), &["gunzip", "b.tgz"], "").code, 0);
    assert_eq!(std::fs::read_to_string(d.join("b.tar")).unwrap(), text);
    // stdin to stdout both ways.
    let (code, gz, _) = run_raw(None, &["gzip", "-9"], b"abc");
    assert_eq!(code, 0);
    let (code, back, _) = run_raw(None, &["gunzip"], &gz);
    assert_eq!((code, back.as_slice()), (0, &b"abc"[..]));
    let (code, back, _) = run_raw(None, &["zcat"], &gz);
    assert_eq!((code, back.as_slice()), (0, &b"abc"[..]));
}

#[test]
fn gzip_errors_and_warnings() {
    let s = Scratch::new("gziperr");
    let d = s.0.as_path();
    std::fs::write(d.join("plain"), "x").unwrap();
    let o = run_in(Some(d), &["gunzip", "plain"], "");
    assert_eq!((o.code, o.stderr.as_str()), (2, "gunzip: plain: unknown suffix -- ignored\n"));
    run_in(Some(d), &["gzip", "plain"], "");
    let o = run_in(Some(d), &["gzip", "plain.gz"], "");
    assert_eq!((o.code, o.stderr.as_str()), (2, "gzip: plain.gz already has .gz suffix -- unchanged\n"));
    let o = run_in(Some(d), &["gzip", "nope"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "gzip: nope: No such file or directory\n"));
    let o = run_in(Some(d), &["gunzip", "-c"], "this is not gzip data");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("gunzip: stdin: "), "{}", o.stderr);
    let o = run_in(Some(d), &["gzip", "-z"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("gzip: illegal option -- z"), "{}", o.stderr);
}

#[test]
fn gzip_interoperates_with_the_host_gzip() {
    // Skipped where the desk has no gzip. Both directions: ours -> host, host -> ours.
    let have = Command::new("gzip").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    if !have {
        return;
    }
    let s = Scratch::new("gzipx");
    let d = s.0.as_path();
    let text = "interop line\n".repeat(300);
    std::fs::write(d.join("o.txt"), &text).unwrap();
    run_in(Some(d), &["gzip", "-k", "o.txt"], "");
    let host = Command::new("gzip").args(["-dc", "o.txt.gz"]).current_dir(d).output().unwrap();
    assert_eq!(String::from_utf8(host.stdout).unwrap(), text);
    std::fs::write(d.join("h.txt"), &text).unwrap();
    assert!(Command::new("gzip").arg("h.txt").current_dir(d).status().unwrap().success());
    let o = run_in(Some(d), &["zcat", "h.txt.gz"], "");
    assert_eq!((o.code, o.stdout), (0, text));
}

fn tree_for_tar(d: &Path) {
    std::fs::create_dir_all(d.join("src/sub")).unwrap();
    std::fs::write(d.join("src/a.txt"), "alpha\n").unwrap();
    std::fs::write(d.join("src/sub/b.txt"), "beta\n".repeat(200)).unwrap();
    std::os::unix::fs::symlink("a.txt", d.join("src/lnk")).unwrap();
}

#[test]
fn tar_create_list_extract_round_trip() {
    let s = Scratch::new("tar");
    let d = s.0.as_path();
    tree_for_tar(d);
    for (flags, gz) in [("cf", false), ("czf", true)] {
        let ar = if gz { "t.tgz" } else { "t.tar" };
        let o = run_in(Some(d), &["tar", flags, ar, "src"], "");
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""), "{flags}");
        let bytes = std::fs::read(d.join(ar)).unwrap();
        assert_eq!(bytes.starts_with(&[0x1f, 0x8b]), gz);
        // Listing needs no -z: gzip is found by its magic bytes.
        let o = run_in(Some(d), &["tar", "-tf", ar], "");
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stdout, "src\nsrc/a.txt\nsrc/lnk\nsrc/sub\nsrc/sub/b.txt\n");
        let o = run_in(Some(d), &["tar", "tvf", ar, "src/sub"], "");
        assert!(o.stdout.starts_with("drwx"), "{}", o.stdout);
        assert!(o.stdout.contains(" 1000 src/sub/b.txt\n"), "{}", o.stdout);
        // Extract into another directory with -C; contents and the symlink survive.
        let out = format!("out-{ar}");
        std::fs::create_dir(d.join(&out)).unwrap();
        let o = run_in(Some(d), &["tar", "-xf", ar, "-C", &out], "");
        assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{flags}");
        assert_eq!(std::fs::read_to_string(d.join(&out).join("src/a.txt")).unwrap(), "alpha\n");
        assert_eq!(std::fs::read_to_string(d.join(&out).join("src/sub/b.txt")).unwrap().len(), 1000);
        assert_eq!(std::fs::read_link(d.join(&out).join("src/lnk")).unwrap(), Path::new("a.txt"));
    }
    // The archive is not stored in itself.
    let o = run_in(Some(d), &["tar", "-cf", "self.tar", "."], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = run_in(Some(d), &["tar", "-tf", "self.tar"], "");
    assert!(o.stdout.lines().any(|l| l == "src/a.txt") && !o.stdout.contains("self.tar"), "{}", o.stdout);
    // Only the named member comes out.
    std::fs::create_dir(d.join("one")).unwrap();
    let o = run_in(Some(d), &["tar", "-xf", "t.tar", "-C", "one", "src/a.txt"], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(d.join("one/src/a.txt").exists() && !d.join("one/src/sub").exists());
    // Through stdout and stdin.
    let (code, bytes, _) = run_raw(Some(d), &["tar", "-cz", "-f", "-", "src/a.txt"], b"");
    assert_eq!(code, 0);
    let (code, list, _) = run_raw(Some(d), &["tar", "-t"], &bytes);
    assert_eq!((code, list.as_slice()), (0, &b"src/a.txt\n"[..]));
}

#[test]
fn tar_errors() {
    let s = Scratch::new("tarerr");
    let d = s.0.as_path();
    let o = run_in(Some(d), &["tar", "-cf", "x.tar", "nope"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "tar: nope: No such file or directory\n"));
    let o = run_in(Some(d), &["tar", "-tf", "missing.tar"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "tar: missing.tar: No such file or directory\n"));
    let o = run_in(Some(d), &["tar", "-tf", "-"], "this is not a tar file");
    assert_eq!(o.code, 1);
    let o = run_in(Some(d), &["tar", "-f", "x"], "");
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("tar: Must specify one of"), "{}", o.stderr);
    let o = run_in(Some(d), &["tar", "-cx"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "tar: Can't specify both -c, -t and -x\n"));
}

#[test]
fn tar_refuses_members_that_escape_the_target() {
    let s = Scratch::new("tarescape");
    let d = s.0.as_path();
    // A hand-built archive with one good member and one "../evil" member.
    let mut raw = Vec::new();
    for (name, body) in [("good.txt", "ok"), ("../evil.txt", "bad")] {
        let mut h = tar::Header::new_gnu();
        h.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        h.set_size(body.len() as u64);
        h.set_mode(0o644);
        h.set_entry_type(tar::EntryType::Regular);
        h.set_cksum();
        raw.extend_from_slice(h.as_bytes());
        raw.extend_from_slice(body.as_bytes());
        raw.resize(raw.len().div_ceil(512) * 512, 0);
    }
    raw.extend_from_slice(&[0u8; 1024]);
    std::fs::write(d.join("bad.tar"), &raw).unwrap();
    std::fs::create_dir(d.join("dest")).unwrap();
    let o2 = run_in(Some(d), &["tar", "-xf", "bad.tar", "-C", "dest"], "");
    assert_eq!(o2.code, 1);
    assert!(o2.stderr.contains("../evil.txt: path is outside the target directory -- skipped"), "{}", o2.stderr);
    assert_eq!(std::fs::read_to_string(d.join("dest/good.txt")).unwrap(), "ok");
    assert!(!d.join("evil.txt").exists());
}

#[test]
fn tar_interoperates_with_the_host_tar() {
    let have = Command::new("tar").arg("--version").output().map(|o| o.status.success()).unwrap_or(false);
    if !have {
        return;
    }
    let s = Scratch::new("tarx");
    let d = s.0.as_path();
    tree_for_tar(d);
    // Ours -> host: the host lists and unpacks a .tar.gz we made.
    assert_eq!(run_in(Some(d), &["tar", "-czf", "ours.tgz", "src"], "").code, 0);
    let host = Command::new("tar").args(["-tzf", "ours.tgz"]).current_dir(d).output().unwrap();
    assert!(host.status.success(), "{}", String::from_utf8_lossy(&host.stderr));
    let names = String::from_utf8(host.stdout).unwrap();
    assert!(names.contains("src/sub/b.txt"), "{names}");
    std::fs::create_dir(d.join("h1")).unwrap();
    assert!(Command::new("tar").args(["-xzf", "ours.tgz", "-C", "h1"]).current_dir(d).status().unwrap().success());
    assert_eq!(std::fs::read_to_string(d.join("h1/src/a.txt")).unwrap(), "alpha\n");
    // Host -> ours.
    assert!(Command::new("tar").args(["-czf", "theirs.tgz", "src"]).current_dir(d).status().unwrap().success());
    std::fs::create_dir(d.join("h2")).unwrap();
    let o = run_in(Some(d), &["tar", "-xzf", "theirs.tgz", "-C", "h2"], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(d.join("h2/src/sub/b.txt")).unwrap().len(), 1000);
    assert_eq!(std::fs::read_link(d.join("h2/src/lnk")).unwrap(), Path::new("a.txt"));
}

/// #189: `du` runs without a printing thread (vendored uu_du), prints the tree total and every
/// directory in order, and exits. It guards the output shape; the hang itself is console-only
/// and is proven by the shared run's `du -s` line.
#[test]
fn du_prints_totals_without_a_printing_thread() {
    let d = std::env::temp_dir().join(format!("du189-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("sub/deep")).unwrap();
    fs::write(d.join("a"), vec![7u8; 5000]).unwrap();
    fs::write(d.join("sub/b"), vec![7u8; 5000]).unwrap();
    let root = d.to_str().unwrap();
    let s = run(&["du", "-s", root], "");
    assert_eq!(s.code, 0, "{}", s.stderr);
    assert_eq!(s.stdout.lines().count(), 1, "{}", s.stdout);
    assert!(s.stdout.trim_end().ends_with(root), "{}", s.stdout);
    let all = run(&["du", root], "");
    assert_eq!(all.code, 0, "{}", all.stderr);
    let names: Vec<&str> = all.stdout.lines().map(|l| l.split('\t').nth(1).unwrap()).collect();
    assert_eq!(names.last(), Some(&root), "{names:?}");
    assert!(names.iter().any(|n| n.ends_with("sub/deep")), "{names:?}");
    let m = run(&["du", "-s", &format!("{root}/nope")], "");
    assert_eq!(m.code, 1, "{}", m.stderr);
    assert!(m.stderr.contains("nope"), "{}", m.stderr);
    let _ = fs::remove_dir_all(&d);
}

/// `less`/`more` as on the console: no controlling terminal (setsid, so `/dev/tty` cannot
/// open), stdout a pipe, no `tput` on PATH. uu_more then failed with a bare
/// `<name>: <errno text>` from crossterm's `terminal::size()`; now the files are copied.
fn run_pager(args: &[&str], stdin: &str) -> Out {
    use std::io::Write;
    use std::os::unix::process::CommandExt;
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .env_clear()
        .env("PATH", "/nonexistent")
        .env("LC_ALL", "C")
        .env("TERM", "xterm")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn coreutils");
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let o = child.wait_with_output().unwrap();
    Out {
        code: o.status.code().expect("exit code, not a signal"),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

#[test]
fn less_and_more_without_a_terminal_print_the_files() {
    let s = Scratch::new("pager");
    let a = s.0.join("a.txt");
    let b = s.0.join("b.txt");
    std::fs::write(&a, "one\ntwo\n").unwrap();
    std::fs::write(&b, "three\n").unwrap();
    let (a, b) = (a.to_str().unwrap(), b.to_str().unwrap());
    for name in ["less", "more"] {
        let o = run_pager(&[name, a], "");
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "one\ntwo\n", ""), "{name}");
        let o = run_pager(&[name, "-s", "-n", "5", a, b], "");
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "one\ntwo\nthree\n", ""));
        let o = run_pager(&[name], "piped\n");
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "piped\n", ""));
    }
}

#[test]
fn less_without_a_terminal_reports_missing_files_and_directories() {
    let s = Scratch::new("pagermiss");
    let a = s.0.join("a.txt");
    std::fs::write(&a, "one\n").unwrap();
    let miss = s.0.join("nope");
    let o = run_pager(&["less", miss.to_str().unwrap(), a.to_str().unwrap()], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stdout, "one\n");
    assert_eq!(o.stderr, format!("less: cannot open {}: No such file or directory\n", miss.display()));
    let o = run_pager(&["more", s.0.to_str().unwrap()], "");
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert_eq!(o.stderr, format!("more: {}: Is a directory\n", s.0.display()));
}

#[test]
fn less_version_still_goes_to_uu_more() {
    let o = run_pager(&["less", "--version"], "");
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("(uutils coreutils) 0.13.0"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn sha1sum_help_exits_zero() {
    let o = run(&["sha1sum", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn sha512sum_help_exits_zero() {
    let o = run(&["sha512sum", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn sum_help_exits_zero() {
    let o = run(&["sum", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn base32_help_exits_zero() {
    let o = run(&["base32", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn shuf_help_exits_zero() {
    let o = run(&["shuf", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn numfmt_help_exits_zero() {
    let o = run(&["numfmt", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn factor_help_exits_zero() {
    let o = run(&["factor", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn logname_help_exits_zero() {
    let o = run(&["logname", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn hostid_help_exits_zero() {
    let o = run(&["hostid", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// Seeded by tools/new-applet.sh (#185): the applet is linked and answers --help. Replace with
// assertions on its real output, errors and exit code (docs/adding-commands.md "Host assertion").
#[test]
fn printf_help_exits_zero() {
    let o = run(&["printf", "--help"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("Usage"), "{}", o.stdout);
}

// `test --help` prints nothing and exits 0 (uutils: a one-argument test is a string test), so no
// seeded --help test; batch_238_printf_test_tty_ids checks it, and the rollcall override checks `test`.


// #238: real output checks for the batch (the seeded --help tests above prove only linkage).
#[test]
fn batch_238_hashes_and_sum() {
    let o = run(&["sha1sum"], "abc");
    assert_eq!(o.code, 0);
    assert!(o.stdout.starts_with("a9993e364706816aba3e25717850c26c9cd0d89d"), "{}", o.stdout);
    let o = run(&["sha512sum"], "abc");
    assert_eq!(o.code, 0);
    assert!(o.stdout.starts_with("ddaf35a193617aba"), "{}", o.stdout);
    let o = run(&["sum"], "abc");
    assert_eq!(o.code, 0);
    assert!(!o.stdout.trim().is_empty(), "{}", o.stdout);
}

#[test]
fn batch_238_base32_factor_numfmt_shuf() {
    let o = run(&["base32"], "hi");
    assert_eq!((o.code, o.stdout.as_str()), (0, "NBUQ====\n"));
    let o = run(&["factor", "360"], "");
    assert_eq!((o.code, o.stdout.as_str()), (0, "360: 2 2 2 3 3 5\n"));
    let o = run(&["numfmt", "--to=iec", "2048"], "");
    assert_eq!((o.code, o.stdout.as_str()), (0, "2.0K\n"));
    let o = run(&["shuf", "-i", "5-5"], "");
    assert_eq!((o.code, o.stdout.as_str()), (0, "5\n"));
    let o = run(&["shuf", "-i", "1-5"], "");
    let mut lines: Vec<&str> = o.stdout.lines().collect();
    lines.sort();
    assert_eq!((o.code, lines), (0, vec!["1", "2", "3", "4", "5"]));
}

#[test]
fn batch_238_printf_test_tty_ids() {
    let o = run(&["printf", "%s-%d\\n", "a", "7"], "");
    assert_eq!((o.code, o.stdout.as_str()), (0, "a-7\n"));
    assert_eq!(run(&["test", "1", "-lt", "2"], "").code, 0);
    assert_eq!(run(&["test", "2", "-lt", "1"], "").code, 1);
    // stdin is a pipe here: not a terminal.
    let o = run(&["tty"], "");
    assert_eq!((o.code, o.stdout.as_str()), (1, "not a tty\n"));
    assert_eq!(run(&["tty", "-s"], "").stdout, "");
    assert_eq!(run(&["tty", "-x"], "").code, 2);
    for n in ["logname", "hostid"] {
        let o = run(&[n, "--version"], "");
        assert_eq!(o.code, 0, "{n}");
        assert!(o.stdout.contains("0.13.0"), "{}", o.stdout);
    }
}

// #239: hd (hexdump under a second name), usleep, mountpoint.
#[test]
fn hd_is_hexdump_and_names_itself_in_messages() {
    let o = run(&["hd"], "hello\n");
    assert_eq!(
        (o.code, o.stderr.as_str(), o.stdout.as_str()),
        (0, "", "00000000  68 65 6c 6c 6f 0a                                 |hello.|\n00000006\n")
    );
    let o = run(&["hd", "-q"], "");
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert_eq!(
        o.stderr,
        "hd: unknown option -- q\nusage: hd [-C] [-v] [-n length] [-s skip] [file ...]\n"
    );
    let o = run(&["hd", "/nonexistent-239"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "hd: /nonexistent-239: No such file or directory\n"));
}

#[test]
fn usleep_sleeps_the_microseconds_and_refuses_a_bad_operand() {
    let t = std::time::Instant::now();
    let o = run(&["usleep", "200000"], "");
    assert!(t.elapsed() >= std::time::Duration::from_millis(200), "{:?}", t.elapsed());
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    assert_eq!(run(&["usleep", "0"], "").code, 0);
    for bad in ["x", "-1", "1.5", ""] {
        let o = run(&["usleep", bad], "");
        assert_eq!(o.code, 1, "{bad}");
        assert_eq!(o.stderr, format!("usleep: bad number: {bad}\nusage: usleep microseconds\n"));
    }
    for args in [&["usleep"][..], &["usleep", "1", "2"][..]] {
        let o = run(args, "");
        assert_eq!((o.code, o.stderr.as_str()), (1, "usage: usleep microseconds\n"), "{args:?}");
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
#[test]
fn mountpoint_tells_a_mount_point_from_a_plain_directory() {
    let o = run(&["mountpoint", "/"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "/ is a mountpoint\n", ""));
    let d = Scratch::new("mountpoint");
    let p = d.0.to_str().unwrap();
    let o = run(&["mountpoint", p], "");
    assert_eq!((o.code, o.stdout), (1, format!("{p} is not a mountpoint\n")));
    // A symlink to a mount point is followed; -q prints nothing either way.
    let link = d.0.join("root");
    std::os::unix::fs::symlink("/", &link).unwrap();
    assert_eq!(run(&["mountpoint", link.to_str().unwrap()], "").code, 0);
    for (args, code) in [(["-q", "/"], 0), (["-q", p], 1), (["-q", "/nonexistent-239"], 1)] {
        let o = run(&["mountpoint", args[0], args[1]], "");
        assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (code, "", ""), "{args:?}");
    }
    let o = run(&["mountpoint", "/nonexistent-239"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "mountpoint: /nonexistent-239: No such file or directory\n"));
    for args in [&["mountpoint"][..], &["mountpoint", "/", "/"][..]] {
        let o = run(args, "");
        assert_eq!((o.code, o.stderr.as_str()), (1, "usage: mountpoint [-q] dir\n"), "{args:?}");
    }
    let o = run(&["mountpoint", "-x", "/"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "mountpoint: unknown option -x\nusage: mountpoint [-q] dir\n"));
}

// #235: zip and unzip.

fn tree_for_zip(d: &Path) {
    std::fs::create_dir_all(d.join("src/sub")).unwrap();
    std::fs::write(d.join("src/a.txt"), "alpha\n").unwrap();
    std::fs::write(d.join("src/sub/b.txt"), "b".repeat(1000)).unwrap();
    std::fs::write(d.join("src/empty"), "").unwrap();
}

/// The Mac's own `tool`, run in `d`; `None` when it is not there.
fn host_tool(d: &Path, tool: &str, args: &[&str]) -> Option<std::process::Output> {
    Command::new(tool).args(args).current_dir(d).output().ok()
}

fn read(p: std::path::PathBuf) -> String {
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn zip_unzip_round_trip_list_and_members() {
    use std::os::unix::fs::PermissionsExt;
    let s = Scratch::new("zip");
    let d = s.0.as_path();
    tree_for_zip(d);
    std::fs::set_permissions(d.join("src/a.txt"), std::fs::Permissions::from_mode(0o750)).unwrap();
    // No `.` in the name: `.zip` is added, and unzip finds it under either name.
    let o = run_in(Some(d), &["zip", "-r", "t", "src"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("  adding: src/sub/b.txt\n"), "{}", o.stdout);
    let o = run_in(Some(d), &["unzip", "-l", "t"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.starts_with("Archive:  t.zip\n"), "{}", o.stdout);
    assert!(o.stdout.contains("     1000  ") && o.stdout.contains("   src/sub/b.txt\n"), "{}", o.stdout);
    assert!(o.stdout.ends_with("     1006                     5 files\n"), "{}", o.stdout);
    let o = run_in(Some(d), &["unzip", "t.zip", "-d", "out"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert!(o.stdout.contains("  inflating: out/src/a.txt\n"), "{}", o.stdout);
    assert_eq!(read(d.join("out/src/a.txt")), "alpha\n");
    assert_eq!(read(d.join("out/src/sub/b.txt")), "b".repeat(1000));
    assert_eq!(read(d.join("out/src/empty")), "");
    let meta = std::fs::metadata(d.join("out/src/a.txt")).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o750);
    // The stored time has 2 s resolution.
    let age = |p: &str| std::fs::metadata(d.join(p)).unwrap().modified().unwrap();
    let (was, now) = (age("src/sub/b.txt"), age("out/src/sub/b.txt"));
    let off = was.duration_since(now).unwrap_or_else(|e| e.duration());
    assert!(off.as_secs() <= 2, "{off:?}");
    // Members by name and by directory, quietly; an operand that matches nothing is rc 11.
    let o = run_in(Some(d), &["unzip", "-q", "-d", "one", "t", "src/sub", "nope"], "");
    assert_eq!((o.code, o.stdout.as_str()), (11, ""), "{}", o.stderr);
    assert!(o.stderr.contains("filename not matched:  nope"), "{}", o.stderr);
    assert!(d.join("one/src/sub/b.txt").exists() && !d.join("one/src/a.txt").exists());
}

#[test]
fn unzip_overwrites_only_with_o() {
    let s = Scratch::new("zipover");
    let d = s.0.as_path();
    std::fs::write(d.join("f"), "new\n").unwrap();
    assert_eq!(run_in(Some(d), &["zip", "-q", "t.zip", "f"], "").code, 0);
    std::fs::write(d.join("f"), "mine\n").unwrap();
    let o = run_in(Some(d), &["unzip", "-q", "t.zip"], "");
    assert_eq!(o.code, 1);
    assert_eq!(o.stderr, "unzip: f: already exists, not overwritten (use -o)\n");
    assert_eq!(read(d.join("f")), "mine\n");
    // -o replaces a symlink itself, never the file it points at.
    std::fs::write(d.join("victim"), "keep\n").unwrap();
    std::fs::remove_file(d.join("f")).unwrap();
    std::os::unix::fs::symlink("victim", d.join("f")).unwrap();
    let o = run_in(Some(d), &["unzip", "-qo", "t.zip"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((read(d.join("f")), read(d.join("victim"))), ("new\n".into(), "keep\n".into()));
    assert!(std::fs::symlink_metadata(d.join("f")).unwrap().is_file());
}

#[test]
fn zip_updates_an_existing_archive_and_skips_itself() {
    let s = Scratch::new("zipupd");
    let d = s.0.as_path();
    std::fs::write(d.join("keep"), "kept\n").unwrap();
    std::fs::write(d.join("f"), "one\n").unwrap();
    assert_eq!(run_in(Some(d), &["zip", "-q", "t.zip", "keep", "f"], "").code, 0);
    std::fs::write(d.join("f"), "two\n").unwrap();
    let o = run_in(Some(d), &["zip", "t.zip", "f"], "");
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "updating: f\n", ""));
    let o = run_in(Some(d), &["unzip", "-q", "t.zip", "-d", "out"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!((read(d.join("out/keep")), read(d.join("out/f"))), ("kept\n".into(), "two\n".into()));
    // `zip -r t.zip .` stores neither the archive nor its temporary file.
    let o = run_in(Some(d), &["zip", "-r", "t.zip", "."], "");
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stdout.contains("t.zip"), "{}", o.stdout);
    let left: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn zip_errors_leave_the_archive_alone() {
    let s = Scratch::new("ziperr");
    let d = s.0.as_path();
    let o = run_in(Some(d), &["zip", "t.zip", "nope"], "");
    assert_eq!(o.code, 12, "{}", o.stderr);
    assert!(o.stderr.contains("name not matched: nope"), "{}", o.stderr);
    assert_eq!(std::fs::read_dir(d).unwrap().count(), 0);
    std::fs::write(d.join("f"), "x").unwrap();
    let o = run_in(Some(d), &["zip", "t.zip", "f", "nope"], "");
    assert_eq!(o.code, 18, "{}", o.stderr);
    assert!(d.join("t.zip").exists());
    std::fs::write(d.join("bad.zip"), "not a zip").unwrap();
    let o = run_in(Some(d), &["zip", "bad.zip", "f"], "");
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert_eq!(read(d.join("bad.zip")), "not a zip");
    let o = run_in(Some(d), &["unzip", "bad.zip"], "");
    assert_eq!(o.code, 9);
    assert!(o.stderr.starts_with("unzip: bad.zip: "), "{}", o.stderr);
    for name in ["zip", "unzip"] {
        let o = run_in(Some(d), &[name], "");
        assert_eq!(o.code, 10);
        assert!(o.stderr.starts_with(&format!("usage: {name} ")), "{}", o.stderr);
    }
}

#[test]
fn unzip_refuses_paths_that_escape_the_target() {
    use std::io::Write;
    let s = Scratch::new("zipescape");
    let d = s.0.as_path();
    std::fs::create_dir_all(d.join("outside")).unwrap();
    std::fs::create_dir_all(d.join("out")).unwrap();
    // A link already in the target, and one the archive makes itself.
    std::os::unix::fs::symlink("../outside", d.join("out/there")).unwrap();
    let mut w = zip::ZipWriter::new(std::fs::File::create(d.join("evil.zip")).unwrap());
    let o = zip::write::SimpleFileOptions::default();
    let abs = d.join("outside/abs").to_str().unwrap().to_string();
    w.add_symlink("made", "../outside", o).unwrap();
    for name in ["../outside/up", abs.as_str(), "made/through", "there/through", "good"] {
        w.start_file(name, o).unwrap();
        w.write_all(b"evil").unwrap();
    }
    w.finish().unwrap();
    let o = run_in(Some(d), &["unzip", "evil.zip", "-d", "out"], "");
    assert_eq!(o.code, 1, "{}", o.stderr);
    for name in ["../outside/up", abs.as_str()] {
        assert!(o.stderr.contains(&format!("unzip: {name}: refused: the path leaves")), "{}", o.stderr);
    }
    for name in ["made/through", "there/through"] {
        assert!(o.stderr.contains(&format!("unzip: {name}: refused: the path goes through the symlink")), "{}", o.stderr);
    }
    assert_eq!(std::fs::read_dir(d.join("outside")).unwrap().count(), 0);
    assert_eq!(read(d.join("out/good")), "evil");
    assert_eq!(std::fs::read_link(d.join("out/made")).unwrap(), Path::new("../outside"));
}

#[test]
fn zip_interoperates_with_the_host_tools() {
    let s = Scratch::new("zipx");
    let d = s.0.as_path();
    tree_for_zip(d);
    std::os::unix::fs::symlink("a.txt", d.join("src/lnk")).unwrap();
    let have = |t: &str| host_tool(d, t, &["-v"]).is_some_and(|o| o.status.success());
    if !have("zip") || !have("unzip") {
        return;
    }
    // Ours -> host: the host's unzip tests and unpacks what we made (the link as its contents).
    assert_eq!(run_in(Some(d), &["zip", "-r", "ours.zip", "src"], "").code, 0);
    let t = host_tool(d, "unzip", &["-t", "ours.zip"]).unwrap();
    assert!(t.status.success(), "{}", String::from_utf8_lossy(&t.stdout));
    assert!(host_tool(d, "unzip", &["-q", "ours.zip", "-d", "h1"]).unwrap().status.success());
    assert_eq!(read(d.join("h1/src/a.txt")), "alpha\n");
    assert_eq!(read(d.join("h1/src/lnk")), "alpha\n");
    assert_eq!(read(d.join("h1/src/sub/b.txt")), "b".repeat(1000));
    // Host -> ours; `-y` stores the link as a link.
    assert!(host_tool(d, "zip", &["-qry", "theirs.zip", "src"]).unwrap().status.success());
    let o = run_in(Some(d), &["unzip", "theirs.zip", "-d", "h2"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    assert_eq!(read(d.join("h2/src/sub/b.txt")), "b".repeat(1000));
    assert_eq!(std::fs::read_link(d.join("h2/src/lnk")).unwrap(), Path::new("a.txt"));
    // An encrypted entry is an error that names the entry.
    assert!(host_tool(d, "zip", &["-q", "-P", "x", "enc.zip", "src/a.txt"]).unwrap().status.success());
    let o = run_in(Some(d), &["unzip", "enc.zip", "-d", "h3"], "");
    assert_eq!((o.code, o.stderr.as_str()), (1, "unzip: src/a.txt: encrypted entry, not supported\n"));
    assert!(!d.join("h3/src/a.txt").exists());
}

#[test]
fn unzip_names_an_entry_in_a_method_it_does_not_have() {
    let s = Scratch::new("zipmethod");
    let d = s.0.as_path();
    std::fs::write(d.join("f"), "").unwrap();
    std::fs::write(d.join("g"), "ok\n").unwrap();
    assert_eq!(run_in(Some(d), &["zip", "-q", "t.zip", "f", "g"], "").code, 0);
    // `f` is stored; make its headers claim bzip2 (method 12). The method field is 8 bytes into
    // the local header and 10 into the central one, and `f` comes first in both.
    let mut raw = std::fs::read(d.join("t.zip")).unwrap();
    for (sig, at) in [(*b"PK\x03\x04", 8), (*b"PK\x01\x02", 10)] {
        let p = raw.windows(4).position(|w| w == sig).unwrap();
        raw[p + at] = 12;
    }
    std::fs::write(d.join("t.zip"), raw).unwrap();
    let o = run_in(Some(d), &["unzip", "t.zip", "-d", "out"], "");
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.starts_with("unzip: f: unsupported compression method "), "{}", o.stderr);
    assert!(!d.join("out/f").exists());
    assert_eq!(read(d.join("out/g")), "ok\n");
    // With -o too, the file already there survives an entry that cannot be written.
    std::fs::write(d.join("out/f"), "old\n").unwrap();
    assert_eq!(run_in(Some(d), &["unzip", "-qo", "t.zip", "-d", "out"], "").code, 1);
    assert_eq!(read(d.join("out/f")), "old\n");
    // One file named twice is stored once, quietly; two files under one member name are not.
    let o = run_in(Some(d), &["zip", "-q", "two.zip", "g", "./g"], "");
    assert_eq!((o.code, o.stderr.as_str()), (0, ""));
    std::fs::create_dir_all(d.join("x/sub")).unwrap();
    std::fs::write(d.join("x/g"), "other\n").unwrap();
    std::os::unix::fs::symlink("x/sub", d.join("l")).unwrap();
    let o = run_in(Some(d), &["zip", "-q", "two.zip", "g", "l/../g"], "");
    assert_eq!((o.code, o.stderr.as_str()), (18, "zip warning: name already taken, skipped: l/../g\n"));
}
