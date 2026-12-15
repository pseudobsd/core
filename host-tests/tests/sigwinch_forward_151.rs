// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-151 #151.1, end to end on the host: a real `brush_core::Shell`
//! built with psshd's own `SpawnLauncher` (the `ambient_control_fd_134.rs`
//! harness shape) runs a host child that traps `WINCH`; the test raises
//! `SIGWINCH` in its own process (standing in for psshd signalling `sh`)
//! and asserts the child got it, i.e. `SpawnLauncher::spawn`'s wait
//! forwarded it. This is the non-forked route (`forkd::external_client()`
//! is unset in this binary, so the child is a `std::process` child and the
//! wait is the yielding `wait_timeout(ZERO)` poll); the fork route is
//! #151.2's own test binary.
//!
//! Discriminating power, checked when the row was built: with the
//! `child.kill(libc::SIGWINCH)` line removed, the child never sees the
//! signal, runs out its bounded loop and exits 3, and
//! `sigwinch_reaches_the_running_external` fails.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

/// Serializes this file's tests: a `SIGWINCH` raised by one would reach
/// the other's listener (signals are process-wide).
static SERIAL: Mutex<()> = Mutex::new(());

/// A `current_thread` runtime per test, built after `SERIAL` is held
/// (`ambient_control_fd_134.rs`'s reason), the same flavor `sh` runs.
fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime")
}

type TestExtensions = ShellExtensionsImpl<DefaultErrorFormatter, SpawnLauncher>;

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
    let dir = std::env::temp_dir().join(format!("psshd-151-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The child traps `WINCH` (writes a marker, exits 0), says it is ready,
/// then sleeps in short steps for at most ~5 s and exits 3 if no
/// `SIGWINCH` came. A helper thread waits for the ready file and raises
/// `SIGWINCH` in this test process, as psshd does to `sh`.
#[test]
fn sigwinch_reaches_the_running_external() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let dir = scratch_dir("fwd");
    let ready = dir.join("ready");
    let marker = dir.join("winch");
    let script = format!(
        "/bin/sh -c 'trap \"echo winch > {m}; exit 0\" WINCH; echo ready > {r}; \
         i=0; while [ $i -lt 100 ]; do sleep 0.05; i=$((i+1)); done; exit 3'",
        m = marker.display(),
        r = ready.display(),
    );

    let ready_for_thread = ready.clone();
    let raiser = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready_for_thread.exists() {
            assert!(Instant::now() < deadline, "the child never wrote its ready file");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: plain kill(2) of this process with a signal whose
        // disposition is tokio's handler (installed by the spawner).
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGWINCH) }, 0);
    });

    let (status, result) = rt().block_on(async {
        let mut shell = build_shell().await;
        let result = shell.run_dash_c_command(script).await;
        (shell.last_exit_status(), result)
    });
    raiser.join().expect("raiser thread");
    let _ = result.expect("script runs");
    let got = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, "winch\n", "the child's WINCH trap must have run (forwarded SIGWINCH)");
    assert_eq!(status, 0, "the child exits 0 from its trap, 3 when no SIGWINCH arrived");
}

/// A child that exits on its own (no signal) still returns its own
/// status, promptly: the yielding poll does not hang or lose the status.
#[test]
fn a_child_that_exits_on_its_own_returns_promptly() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let started = Instant::now();
    let status = rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command("/bin/sh -c 'exit 7'".to_string()).await;
        shell.last_exit_status()
    });
    let took = started.elapsed();
    assert_eq!(status, 7, "the external's own exit status");
    assert!(took < Duration::from_secs(3), "took {took:?}; the wait must not stall");
}
