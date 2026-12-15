// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-226, end to end on the host: a real `brush_core::Shell` built with
//! psshd's own `SpawnLauncher` (the `sigint_forward_213.rs` shape). A
//! background external started through the launcher has a pid brush can
//! show: `$!` is that pid, `jobs -p` lists it, and `kill $!` ends it.
//!
//! Discriminating power (checked when the row was built): with
//! `.with_reported_pid(..)` removed from `SpawnLauncher::spawn`, `$!` expands
//! to nothing and every case here fails.

use std::time::{Duration, Instant};

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

type TestExtensions = ShellExtensionsImpl<DefaultErrorFormatter, SpawnLauncher>;

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime")
}

async fn build_shell() -> brush_core::Shell<TestExtensions> {
    brush_core::Shell::builder_with_extensions::<TestExtensions>()
        .login(false)
        .interactive(false)
        .command_string_mode(true)
        .read_commands_from_stdin(false)
        .profile(brush_core::ProfileLoadBehavior::Skip)
        .rc(brush_core::RcLoadBehavior::Skip)
        .disable_option("monitor")
        .shell_name("sh".to_string())
        .default_builtins(brush_builtins::BuiltinSet::BashMode)
        .builtin("exec", Registration::of::<ExecCommand>().special())
        .build()
        .await
        .expect("build a minimal test shell")
}

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("psshd-226-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// True while `pid` names a live process (signal 0 probe).
fn alive(pid: libc::pid_t) -> bool {
    // SAFETY: kill(2) with signal 0 only checks the pid.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// `$!` is the pid of the background `sleep`, and `kill $!` ends it: the
/// script's `wait` (all jobs; brush's `wait <pid>` is unimplemented upstream,
/// status 99) returns well before the 30 s sleep would have ended, and the
/// pid is gone.
#[test]
fn dollar_bang_is_the_pid_and_kill_ends_it() {
    let dir = scratch_dir("kill");
    let pidfile = dir.join("pid");
    let script = format!(
        "/bin/sleep 30 & echo $! > {p}; kill $!; wait",
        p = pidfile.display(),
    );
    let started = Instant::now();
    rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command(script).await.expect("script runs");
    });
    let took = started.elapsed();
    let pid: libc::pid_t = std::fs::read_to_string(&pidfile)
        .unwrap_or_default()
        .trim()
        .parse()
        .expect("`$!` printed a pid (it was empty before #226)");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(pid > 1, "pid {pid}");
    assert!(took < Duration::from_secs(20), "kill $! did not end the sleep (took {took:?})");
    // Reaped by the launcher's wait: no longer a live process.
    assert!(!alive(pid), "pid {pid} still alive after kill $!");
}

/// `jobs -p` lists the same pid `$!` gave.
#[test]
fn jobs_p_lists_the_pid() {
    let dir = scratch_dir("jobs");
    let out = dir.join("out");
    let script = format!(
        "/bin/sleep 30 & echo \"bang=$!\" > {o}; jobs -p >> {o}; kill $!; wait",
        o = out.display(),
    );
    rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command(script).await.expect("script runs");
    });
    let got = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let mut lines = got.lines();
    let bang = lines.next().unwrap_or_default().trim_start_matches("bang=").to_string();
    assert!(!bang.is_empty(), "`$!` empty: {got:?}");
    assert!(
        lines.any(|l| l.trim() == bang),
        "`jobs -p` did not list {bang}: {got:?}"
    );
}
