// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! The applets `forkd-probe` runs in a forked child, in-process: `sh`
//! (brush, on a current-thread tokio runtime), `echo`/`ls`/`true`
//! (uutils), and the probe-only `crash` (null write) and `spin` (busy
//! loop) applets.
//!
//! Only `forkd_probe.rs` includes this module; `forkd-client` never
//! links brush/uutils/tokio.
//!
//! The child runs normal Rust std (allocation, locks, `println!`), so
//! nothing here is bound by CLAUDE.md "Child-process scheme"'s child-side
//! rules -- those bind psshd's own `rfork_thread` builtins because psshd
//! is multi-threaded. The server that forks these children is
//! single-threaded at the fork point (no tokio, no std thread).

use std::ffi::OsString;
use std::io::Write as _;

use brush_builtins::ShellBuilderExt as _;

/// Dispatch `argv` (argv[0] is the applet name) to its applet and return
/// its exit code. `crash` and `spin` never return.
pub fn dispatch(argv: &[String]) -> i32 {
    let name = match argv.first() {
        Some(n) => basename(n),
        None => return 127,
    };
    match name {
        "sh" => run_sh(argv),
        "echo" => uu_echo::uumain(args_iter(argv)),
        "ls" => uu_ls::uumain(args_iter(argv)),
        "true" => uu_true::uumain(args_iter(argv)),
        "crash" => crash(),
        "spin" => spin(),
        other => {
            let _ = writeln!(std::io::stderr(), "forkd-probe: unknown applet '{other}'");
            127
        }
    }
}

fn basename(argv0: &str) -> &str {
    argv0.rsplit('/').next().unwrap_or(argv0)
}

fn args_iter(argv: &[String]) -> impl Iterator<Item = OsString> + '_ {
    argv.iter().map(OsString::from)
}

/// brush `sh` on a current-thread tokio runtime. Handles the probe's one
/// shape, `sh -c <command>` (plus `-l`/`--login`, ignored `-i`); any
/// other shape is a usage error (status 2). The runtime is built here, in
/// the child, after the fork -- the server itself never builds one.
fn run_sh(argv: &[String]) -> i32 {
    let mut login = argv.first().is_some_and(|a| a.starts_with('-'));
    let mut command: Option<String> = None;
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            break;
        }
        if a == "--login" {
            login = true;
            i += 1;
            continue;
        }
        if a == "-c" {
            command = argv.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if a.starts_with('-') && a != "-" {
            // Accept -l (and bundled -lc/-cl) but nothing else; the probe
            // only ever drives `sh -c`.
            for ch in a[1..].chars() {
                match ch {
                    'l' => login = true,
                    'c' => {
                        command = argv.get(i + 1).cloned();
                        i += 1;
                    }
                    'i' => {}
                    other => {
                        let _ = writeln!(std::io::stderr(), "sh: -{other}: invalid option");
                        return 2;
                    }
                }
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    let Some(cmd) = command else {
        let _ = writeln!(std::io::stderr(), "sh: -c: option requires an argument");
        return 2;
    };

    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sh: cannot start the async runtime: {e}");
            return 1;
        }
    };
    rt.block_on(async {
        let built = brush_core::Shell::builder()
            .login(login)
            .command_string_mode(true)
            .profile(brush_core::ProfileLoadBehavior::Skip)
            .rc(brush_core::RcLoadBehavior::Skip)
            .disable_option("monitor")
            .shell_name("sh".to_string())
            .default_builtins(brush_builtins::BuiltinSet::BashMode)
            .build()
            .await;
        let mut shell = match built {
            Ok(s) => s,
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "sh: cannot create the shell: {e}");
                return 1;
            }
        };
        match shell.run_dash_c_command(cmd).await {
            Ok(_) => shell.last_exit_status(),
            Err(e) => {
                let _ = writeln!(std::io::stderr(), "sh: {e}");
                1
            }
        }
    }) as i32
}

/// Probe-only: deliberate null write to force a SIGSEGV in the child.
fn crash() -> ! {
    // SAFETY: deliberate null dereference to force SIGSEGV.
    unsafe { core::ptr::write_volatile(core::ptr::null_mut::<u8>(), 0x1) };
    // SAFETY: the fault should have killed us; _exit keeps this total.
    unsafe { libc::_exit(0) };
}

/// Probe-only: busy loop; the client kills it by pid (SIGKILL).
fn spin() -> ! {
    loop {
        std::hint::spin_loop();
    }
}
