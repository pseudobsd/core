// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #229, on the host: `kill $p` with no signal named sends SIGTERM (POSIX,
//! FreeBSD `sh`), not SIGKILL as brush's stock builtin does. A background
//! `sh` traps TERM and records it; a SIGKILL cannot be trapped, so the
//! record is missing.
//!
//! Discriminating power: with the `kill` registration below removed (brush's
//! stock builtin), `default_kill_sends_sigterm` fails (no record file).

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::kill_builtin::KillCommand;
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
        .builtin("kill", Registration::of::<KillCommand>())
        .build()
        .await
        .expect("build a minimal test shell")
}

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("psshd-229-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Runs `body` in a fresh shell; the background child is `sh -c` that traps
/// the signals named in `traps`, writes `ready`, and loops.
fn run(dir: &std::path::Path, kill_cmd: &str) -> String {
    let (ready, rec) = (dir.join("ready"), dir.join("rec"));
    let script = format!(
        "/bin/sh -c 'trap \"echo TERM > {rec}; exit 0\" TERM; : > {ready}; while :; do /bin/sleep 0.1; done' & \
         b=$!; n=0; while [ ! -e {ready} ] && [ $n -lt 100 ]; do /bin/sleep 0.1; n=$((n+1)); done; \
         {kill_cmd} $b; wait",
        rec = rec.display(),
        ready = ready.display(),
    );
    rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command(script).await.expect("script runs");
    });
    std::fs::read_to_string(&rec).unwrap_or_default()
}

#[test]
fn default_kill_sends_sigterm() {
    let dir = scratch_dir("default");
    let got = run(&dir, "kill");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got.trim(), "TERM", "plain `kill $pid` did not deliver SIGTERM: {got:?}");
}

#[test]
fn named_signal_still_goes_as_named() {
    // `kill -s TERM` and `kill -TERM` are the same as the default.
    for cmd in ["kill -s TERM", "kill -TERM", "kill -n 15"] {
        let dir = scratch_dir("named");
        let got = run(&dir, cmd);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got.trim(), "TERM", "`{cmd}`: {got:?}");
    }
}

#[test]
fn kill_9_is_not_trapped() {
    let dir = scratch_dir("nine");
    let got = run(&dir, "kill -9");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, "", "`kill -9` ran the TERM trap: {got:?}");
}

/// Known gap (#229 follow-up): a pipeline stage is a subshell, and brush-core's
/// `Shell::clone` gives it an empty job table, so `jobs -p | grep -x "$p"` (the
/// 2026-12-10 shared-run line) prints nothing, here on the host too. This is why
/// `tools/user-session-cmds.d/229.txt` runs `jobs -p` in the shell itself. When
/// the clone keeps the parent's jobs (bash lists them in a pipeline), this test
/// fails: flip it to assert the pid is listed.
#[test]
fn jobs_p_in_a_pipeline_stage_is_empty_known_gap() {
    let dir = scratch_dir("pipe");
    let out = dir.join("out");
    let script = format!(
        "/bin/sleep 30 & p=$!; jobs -p | /bin/cat > {o}; kill $p; wait",
        o = out.display(),
    );
    rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command(script).await.expect("script runs");
    });
    let got = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, "", "a pipeline stage listed jobs now; flip this test: {got:?}");
}
