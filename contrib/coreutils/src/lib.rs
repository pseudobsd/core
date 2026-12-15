// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! coreutils -- uutils multicall, as a library (ITEM-065 #65.1).
//!
//! The `coreutils` binary (src/main.rs) is a thin wrapper over this crate
//! so `sh` (and, from ITEM-065 #65.4, the fork server) can link the
//! applets into one ELF and run them in-process instead of loader-spawning
//! a separate `coreutils.elf` per command.

// Link the std runtime glue on the PS5 target (see Cargo.toml). Any binary
// that links this library -- the standalone `coreutils.elf` today, `sh.elf`
// from #65.2 -- gets the glue through this reference.
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

pub mod applets;
pub mod cal;
pub mod file;
pub mod gzip;
pub mod hexdump;
pub mod hostname;
pub mod id;
pub mod iohelp;
pub mod md5;
pub mod mount;
pub mod pager;
pub mod reset;
pub mod strings;
pub mod sysctl;
pub mod tar;
pub mod tty;
pub mod uname;
pub mod unzip;
pub mod usleep;
pub mod who;
pub mod zip;

pub use applets::{is_applet, APPLETS};

use std::ffi::OsString;

/// #207: `ls` prints columns only when stdout is a character device (FreeBSD `ls`
/// decides the same way). uu_ls asks `is_terminal()`, which answered yes for a pipe on
/// the console, so `ls | wc -l` counted rows. A pipe or regular file gets `-1` placed
/// right after argv[0], with `--quoting-style=literal --color=never`: uu_ls also asks
/// `is_terminal()` for shell quoting and `--color=auto` (config.rs:471,546). A later `-C`,
/// `-l`, `--color=always`, `-Q` ... still wins (last flag wins).
fn ls_args(args: impl Iterator<Item = OsString>) -> impl Iterator<Item = OsString> {
    let mut v: Vec<OsString> = args.collect();
    if !stdout_is_chr() && !v.is_empty() {
        for (i, f) in ["-1", "--quoting-style=literal", "--color=never"].iter().enumerate() {
            v.insert(1 + i, OsString::from(*f));
        }
    }
    v.into_iter()
}

/// True when fd 1 is a character device (a tty); false for a pipe, file or socket,
/// and when fstat fails.
fn stdout_is_chr() -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(1, &mut st) } != 0 {
        return false;
    }
    (st.st_mode as u32 & libc::S_IFMT as u32) == libc::S_IFCHR as u32
}

/// `more`/`less`: uu_more on a terminal, `pager::run_as_cat` otherwise.
fn more_main(applet: &str, args: impl Iterator<Item = OsString>) -> i32 {
    let v: Vec<OsString> = args.collect();
    if !stdout_is_chr() {
        if let Some(rc) = pager::run_as_cat(applet, &v) {
            return rc;
        }
    }
    uu_more::uumain(v.into_iter())
}

/// Run `applet` with `args` (args[0] is the applet name); None if unknown.
pub fn dispatch(applet: &str, args: impl Iterator<Item = OsString>) -> Option<i32> {
    // psshd #177: a uu_* crate's own `uumain` never sets up localization (upstream's
    // per-utility `main` and multicall `main` do), so `translate!` found no bundle and
    // every user-facing string printed as its message id (`ls-total`,
    // `ln-failed-to-create-symbolic-link`). The utility's strings are embedded in uucore
    // (contrib/uucore-0.13.0/locales/utils); an applet with none keeps the common bundle.
    let _ = uucore::locale::setup_localization(match applet {
        // `less` is uu_more under a second name (165.4); its strings are `more`'s.
        "less" => "more",
        other => other,
    });
    Some(match applet {
        "ls" => uu_ls::uumain(ls_args(args)),
        "cat" => uu_cat::uumain(args),
        "cp" => uu_cp::uumain(args),
        "mv" => uu_mv::uumain(args),
        "rm" => uu_rm::uumain(args),
        "mkdir" => uu_mkdir::uumain(args),
        "rmdir" => uu_rmdir::uumain(args),
        "wc" => uu_wc::uumain(args),
        "head" => uu_head::uumain(args),
        "tail" => uu_tail::uumain(args),
        "echo" => uu_echo::uumain(args),
        "pwd" => uu_pwd::uumain(args),
        "env" => uu_env::uumain(args),
        "sort" => uu_sort::uumain(args),
        "uniq" => uu_uniq::uumain(args),
        "true" => uu_true::uumain(args),
        "false" => uu_false::uumain(args),
        "uname" => uname::uumain(args),
        "hostname" => hostname::uumain(args),
        "id" => id::uumain(args),
        "who" => who::uumain(args),
        "sysctl" => sysctl::uumain(args),
        "hexdump" => hexdump::uumain(args),
        "strings" => strings::uumain(args),
        "mount" => mount::uumain(args),
        "md5" => md5::uumain(args),
        "cal" => cal::uumain(args),
        "reset" => reset::uumain(args),
        "file" => file::uumain(args),
        "gzip" | "gunzip" | "zcat" => gzip::uumain(args),
        "tar" => tar::uumain(args),
        "zip" => zip::uumain(args),
        "unzip" => unzip::uumain(args),
        "date" => uu_date::uumain(args),
        "du" => uu_du::uumain(args),
        "md5sum" => uu_md5sum::uumain(args),
        "sha256sum" => uu_sha256sum::uumain(args),
        "stat" => uu_stat::uumain(args),
        "touch" => uu_touch::uumain(args),
        "whoami" => uu_whoami::uumain(args),
        // `less` is the same pager under a second name (165.4); uu_more's
        // clap command takes its name from argv[0]. Without a terminal on stdout the
        // files are copied as `cat` (pager.rs: uu_more needs a terminal size).
        "more" | "less" => more_main(applet, args),
        "chmod" => uu_chmod::uumain(args),
        "cut" => uu_cut::uumain(args),
        "sleep" => uu_sleep::uumain(args),
        "tr" => uu_tr::uumain(args),
        "base64" => uu_base64::uumain(args),
        "basename" => uu_basename::uumain(args),
        "chgrp" => uu_chgrp::uumain(args),
        "chown" => uu_chown::uumain(args),
        "cksum" => uu_cksum::uumain(args),
        "dd" => uu_dd::uumain(args),
        "dirname" => uu_dirname::uumain(args),
        "expr" => uu_expr::uumain(args),
        "ln" => uu_ln::uumain(args),
        "mktemp" => uu_mktemp::uumain(args),
        "nohup" => uu_nohup::uumain(args),
        "od" => uu_od::uumain(args),
        "printenv" => uu_printenv::uumain(args),
        "readlink" => uu_readlink::uumain(args),
        "realpath" => uu_realpath::uumain(args),
        "seq" => uu_seq::uumain(args),
        "stty" => uu_stty::uumain(args),
        "tee" => uu_tee::uumain(args),
        "find" => find_main(args),
        "xargs" => xargs_main(args),
        "sed" => sed::sed::uumain(args),
        "grep" => uu_grep::uumain(args),
        "egrep" => grep_with_flag(args, "-E"),
        "fgrep" => grep_with_flag(args, "-F"),
        "awk" => awk_main(args),
        "cmp" => diffutilslib::cmp::main(args.peekable()),
        "diff" => diffutilslib::diff::main(args.peekable()),
        "arch" => uu_arch::uumain(args),
        "b2sum" => uu_b2sum::uumain(args),
        "comm" => uu_comm::uumain(args),
        "csplit" => uu_csplit::uumain(args),
        "expand" => uu_expand::uumain(args),
        "fmt" => uu_fmt::uumain(args),
        "fold" => uu_fold::uumain(args),
        "install" => uu_install::uumain(args),
        "join" => uu_join::uumain(args),
        "link" => uu_link::uumain(args),
        "mkfifo" => uu_mkfifo::uumain(args),
        "nl" => uu_nl::uumain(args),
        "nproc" => uu_nproc::uumain(args),
        "paste" => uu_paste::uumain(args),
        "pathchk" => uu_pathchk::uumain(args),
        "pr" => uu_pr::uumain(args),
        "split" => uu_split::uumain(args),
        "sync" => uu_sync::uumain(args),
        "tac" => uu_tac::uumain(args),
        "truncate" => uu_truncate::uumain(args),
        "tsort" => uu_tsort::uumain(args),
        "unexpand" => uu_unexpand::uumain(args),
        "unlink" => uu_unlink::uumain(args),
        "yes" => uu_yes::uumain(args),
        "sha1sum" => uu_sha1sum::uumain(args),
        "sha512sum" => uu_sha512sum::uumain(args),
        "sum" => uu_sum::uumain(args),
        "base32" => uu_base32::uumain(args),
        "shuf" => uu_shuf::uumain(args),
        "numfmt" => uu_numfmt::uumain(args),
        "factor" => uu_factor::uumain(args),
        "tty" => tty::uumain(args),
        "logname" => uu_logname::uumain(args),
        "hostid" => uu_hostid::uumain(args),
        "printf" => uu_printf::uumain(args),
        "test" => uu_test::uumain(args),
        // `hd` is `hexdump` under a second name (#239); its messages use the typed name.
        "hd" => hexdump::uumain(args),
        "usleep" => usleep::uumain(args),
        "mountpoint" => mount::mountpoint_main(args),
        _ => return None,
    })
}

/// The findutils entry points take `&[&str]`; mirror its own `main`: a
/// non-UTF-8 argument is an error, not a panic.
fn utf8_args(args: impl Iterator<Item = OsString>, name: &str) -> Result<Vec<String>, i32> {
    match args.map(OsString::into_string).collect::<Result<Vec<_>, _>>() {
        Ok(v) => Ok(v),
        Err(bad) => {
            eprintln!("{name}: invalid (non-UTF-8) argument: {}", bad.to_string_lossy());
            Err(1)
        }
    }
}

fn find_main(args: impl Iterator<Item = OsString>) -> i32 {
    let args = match utf8_args(args, "find") {
        Ok(v) => v,
        Err(code) => return code,
    };
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    let deps = findutils::find::StandardDependencies::new();
    findutils::find::find_main(&strs, &deps)
}

fn xargs_main(args: impl Iterator<Item = OsString>) -> i32 {
    let args = match utf8_args(args, "xargs") {
        Ok(v) => v,
        Err(code) => return code,
    };
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    findutils::xargs::xargs_main(&strs)
}

/// `egrep` / `fgrep` are `grep -E` / `grep -F`: insert the flag right after
/// argv[0].
fn grep_with_flag(mut args: impl Iterator<Item = OsString>, flag: &str) -> i32 {
    let mut v: Vec<OsString> = Vec::new();
    if let Some(first) = args.next() {
        v.push(first);
    }
    v.push(OsString::from(flag));
    v.extend(args);
    uu_grep::uumain(v.into_iter())
}

const AWK_USAGE: &str = "usage: awk [-F fs] [-v var=value] [-f progfile | 'prog'] [file ...]";

/// `awk` over the `awk` crate's engine (`awk::parser::parse_full` +
/// `awk::interp::Interp`). The crate's own `main.rs` is the only place that
/// reads argv, so this mirrors its option handling (165.4): `-F fs`, `-v
/// var=value`, `-f progfile`, `--version`, `--`; options end at the program
/// (or the first operand with `-f`), as gawk does.
fn awk_main(args: impl Iterator<Item = OsString>) -> i32 {
    let args = match utf8_args(args, "awk") {
        Ok(v) => v,
        Err(code) => return code,
    };
    let mut fs: Option<String> = None;
    let mut assigns: Vec<(String, String)> = Vec::new();
    let mut prog_file: Option<String> = None;
    let mut prog_src: Option<String> = None;
    let mut operands: Vec<String> = Vec::new();
    let mut only_operands = false;
    let mut it = args.into_iter().skip(1);
    while let Some(a) = it.next() {
        if only_operands {
            operands.push(a);
        } else if a == "--version" {
            println!("awk 0.1.2 (awk crate)");
            return 0;
        } else if a == "-h" || a == "--help" {
            eprintln!("{AWK_USAGE}");
            return 1;
        } else if a == "--" {
            operands.extend(it.by_ref());
            break;
        } else if let Some(rest) = a.strip_prefix("-F") {
            fs = Some(if rest.is_empty() {
                match it.next() {
                    Some(v) => v,
                    None => return awk_usage(),
                }
            } else {
                rest.to_string()
            });
        } else if let Some(rest) = a.strip_prefix("-v") {
            let assign = if rest.is_empty() {
                match it.next() {
                    Some(v) => v,
                    None => return awk_usage(),
                }
            } else {
                rest.to_string()
            };
            match assign.split_once('=') {
                Some((k, v)) => assigns.push((k.to_string(), v.to_string())),
                None => return awk_usage(),
            }
        } else if let Some(rest) = a.strip_prefix("-f") {
            prog_file = Some(if rest.is_empty() {
                match it.next() {
                    Some(v) => v,
                    None => return awk_usage(),
                }
            } else {
                rest.to_string()
            });
        } else if a.starts_with('-') && a.len() > 1 {
            eprintln!("awk: unrecognized option {a}");
            return 1;
        } else if prog_file.is_none() && prog_src.is_none() {
            prog_src = Some(a);
            only_operands = true;
        } else {
            operands.push(a);
            only_operands = true;
        }
    }
    // `awk -- 'prog' file`: with no program yet, the first operand is the program.
    if prog_file.is_none() && prog_src.is_none() && !operands.is_empty() {
        prog_src = Some(operands.remove(0));
    }
    let source = if let Some(f) = prog_file {
        match std::fs::read_to_string(&f) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("awk: cannot read {f}: {e}");
                return 2;
            }
        }
    } else if let Some(p) = prog_src {
        p
    } else {
        return awk_usage();
    };
    let (funcs, prog) = match ::awk::parser::parse_full(&source) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("awk: {e}");
            return 1;
        }
    };
    let ::awk::ast::Program::Rules(rules) = prog;
    let mut interp = ::awk::interp::Interp::new(funcs, rules);
    if let Some(f) = fs {
        interp.fs = ::awk::value::unescape(&f);
    }
    for (k, v) in assigns {
        // -v values look like input fields: numeric ones become strnum.
        interp.set_var(
            &k,
            ::awk::Value::Scalar(::awk::value::Scalar::from_input(::awk::value::unescape(&v))),
        );
    }
    let code = interp.run(&operands);
    let _ = std::io::Write::flush(&mut std::io::stdout());
    code
}

fn awk_usage() -> i32 {
    eprintln!("{AWK_USAGE}");
    1
}
