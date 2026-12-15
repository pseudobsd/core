// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-245, on the host: a pipeline whose left side runs inside `sh` (a
//! builtin, a shell function) and whose right side is an external started
//! through psshd's own `SpawnLauncher` (the `bg_pid_226.rs` shape). The
//! external must see the left side's output and then EOF; each case is
//! bounded, so a hang fails the test instead of stalling the suite.
//!
//! A regression guard, not a repro: the #245 hang is console-only (this passes on main;
//! docs/records/pipe-eof-245.md). On a timeout the shell thread and its external are left
//! running until the test binary exits.

use std::sync::mpsc;
use std::time::Duration;

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

type TestExtensions = ShellExtensionsImpl<DefaultErrorFormatter, SpawnLauncher>;

/// How long one case may take before it counts as the #245 hang.
const LIMIT: Duration = Duration::from_secs(10);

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

/// Runs `script` (which writes its result to `$OUT`) on a current-thread
/// runtime in a thread of its own; returns what it wrote, or panics when it
/// did not finish within `LIMIT`.
fn run_bounded(tag: &str, script: &str) -> String {
    let dir = std::env::temp_dir().join(format!("psshd-245-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    let script = script.replace("$OUT", &out.display().to_string());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build a current-thread tokio runtime");
        rt.block_on(async {
            let mut shell = build_shell().await;
            let _ = shell.run_dash_c_command(script).await.expect("script runs");
        });
        let _ = tx.send(());
    });
    let done = rx.recv_timeout(LIMIT);
    let got = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(done.is_ok(), "{tag}: pipeline did not finish within {LIMIT:?} (#245 hang); wrote {got:?}");
    got
}

/// `echo a | sed s/a/b/`: a builtin left side into an external that reads to EOF.
#[test]
fn builtin_into_external_sees_eof_245() {
    let got = run_bounded("builtin", "echo a | /usr/bin/sed s/a/b/ > $OUT");
    assert_eq!(got, "b\n");
}

/// A shell function's stderr, merged into the pipe, into `grep -q` (the
/// `watch -n 0` line): grep sees the text, so the `&&` arm runs.
#[test]
fn function_into_external_sees_output_245() {
    let got = run_bounded(
        "function",
        "f() { echo 'f: bad interval' >&2; return 2; }; \
         f 2>&1 | /usr/bin/grep -q 'f: bad interval' && echo ok-245 > $OUT",
    );
    assert_eq!(got, "ok-245\n");
}

/// A function left side into an external that reads to EOF.
#[test]
fn function_into_external_sees_eof_245() {
    let got = run_bounded("fn-eof", "f() { echo a; }; f | /usr/bin/sed s/a/b/ > $OUT");
    assert_eq!(got, "b\n");
}
