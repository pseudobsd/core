// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-213 #213.4, end to end on the host: a real `brush_core::Shell`
//! built with psshd's own `SpawnLauncher` (the `sigwinch_forward_151.rs`
//! shape, non-forked route: `forkd::external_client()` is unset, so the
//! child is a `std::process` child). The test process sets SIGINT to
//! `SIG_IGN` first, as `sh` does (`contrib/sh/src/main.rs` `run()`), and
//! raises SIGINT in itself to stand in for psshd signalling `sh`.
//!
//! Cases: (i) after an external ran, SIGINT/SIGTSTP/SIGCHLD have no handler;
//! (ii) a SIGINT raised while a child that traps INT runs reaches it (it can
//! trap only because `spawn_host` reset SIGINT to `SIG_DFL`); (iii) the
//! record's (e) shape `(sleep 1; kill -INT $$) & <child>`: the forward
//! survives a concurrent background wait ending first; (iv) a SIGINT with no
//! command running leaves the process alive and is not forwarded to the
//! next command.
//!
//! Discriminating power, checked when the row was built (each mutation run,
//! then reverted; `docs/records/sh-sigint-213.md` "213.4 results"):
//! - the `child.kill(..)` forward of SIGINT in `wait_forwarding_signals`
//!   removed: (ii) and (iii) fail (the child's INT trap never runs, exit 3);
//! - brush patch reverted (`contrib/brush-core-fbd1eb3/src/sys/unix/signal.rs`
//!   cfg narrowed to freebsd only, i.e. upstream tokio listeners on macOS):
//!   (i) fails (a handler is installed for SIGINT/SIGTSTP/SIGCHLD);
//! - `spawn_host`'s SIGINT reset (`src/platform/process.rs`) removed: (ii)
//!   and (iii) fail (the child inherits SIG_IGN and cannot trap INT);
//! - per-wait kqueue put back to one per process (one fd shared by every
//!   wait): (iii) fails (the background wait's end deregisters the shared
//!   knote) and so does (iv) (the shared kqueue keeps the prompt's SIGINT and
//!   forwards it to the next command).

use std::sync::Mutex;
use std::time::{Duration, Instant};

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

/// Serializes this file's tests: a SIGINT raised by one would reach the
/// other's watch (signals are process-wide).
static SERIAL: Mutex<()> = Mutex::new(());

/// A `current_thread` runtime per test, built after `SERIAL` is held, the
/// same flavor `sh` runs.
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
    let dir = std::env::temp_dir().join(format!("psshd-213-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// What `sh` does at the top of `run()`: ignore SIGINT (a disposition, not
/// a handler).
fn ignore_sigint() {
    // SAFETY: signal(2) with SIG_IGN installs no handler.
    let prev = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    assert_ne!(prev, libc::SIG_ERR, "signal(SIGINT, SIG_IGN)");
}

/// The current disposition of `sig`, read with a null new action.
fn disposition(sig: libc::c_int) -> libc::sighandler_t {
    // SAFETY: sigaction(2) with a null new action only reads.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        assert_eq!(libc::sigaction(sig, std::ptr::null(), &mut old), 0);
        old.sa_sigaction
    }
}

fn assert_no_handler(sig: libc::c_int, name: &str) {
    let d = disposition(sig);
    assert!(
        d == libc::SIG_DFL || d == libc::SIG_IGN,
        "{name} has a handler installed (sa_sigaction={d:#x}); on the console it would be entered at address 0"
    );
}

fn raise_sigint() {
    // SAFETY: plain kill(2) of this process; SIGINT is SIG_IGN, so only
    // sh's kqueue watch records it.
    assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
}

fn wait_for_file(path: &std::path::Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !path.exists() {
        assert!(Instant::now() < deadline, "{} never appeared", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A child that traps INT (writes `marker`, exits 0), says it is ready,
/// then loops for at most `steps` x 50 ms and exits 3 if no SIGINT came.
fn trap_int_child(marker: &std::path::Path, ready: &std::path::Path, steps: u32) -> String {
    format!(
        "/bin/sh -c 'trap \"echo int > {m}; exit 0\" INT; echo ready > {r}; \
         i=0; while [ $i -lt {steps} ]; do sleep 0.05; i=$((i+1)); done; exit 3'",
        m = marker.display(),
        r = ready.display(),
    )
}

/// (i) After an external has run under `SpawnLauncher`, nothing installed a
/// handler for SIGINT, SIGTSTP or SIGCHLD: brush's listeners are the
/// patched-out ones (`contrib/brush-core-fbd1eb3`), and SIGINT is still the
/// `SIG_IGN` `sh` set.
#[test]
fn no_signal_handler_after_an_external_ran() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ignore_sigint();
    let status = rt().block_on(async {
        let mut shell = build_shell().await;
        let _ = shell.run_dash_c_command("/bin/sh -c 'exit 5'".to_string()).await;
        shell.last_exit_status()
    });
    assert_eq!(status, 5, "the external ran");
    assert_eq!(disposition(libc::SIGINT), libc::SIG_IGN, "SIGINT must stay SIG_IGN");
    assert_no_handler(libc::SIGINT, "SIGINT");
    assert_no_handler(libc::SIGTSTP, "SIGTSTP");
    assert_no_handler(libc::SIGCHLD, "SIGCHLD");
}

/// (ii) A SIGINT raised while the child runs reaches it. The child can trap
/// INT only if it started with SIGINT at `SIG_DFL` (`SIG_IGN` is inherited
/// across exec, and a shell cannot trap a signal ignored on entry), which
/// is `spawn_host`'s reset.
#[test]
fn sigint_reaches_the_running_external() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ignore_sigint();
    let dir = scratch_dir("fwd");
    let ready = dir.join("ready");
    let marker = dir.join("int");
    let script = trap_int_child(&marker, &ready, 100);

    let ready_for_thread = ready.clone();
    let raiser = std::thread::spawn(move || {
        wait_for_file(&ready_for_thread);
        raise_sigint();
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
    assert_eq!(got, "int\n", "the child's INT trap must have run (forwarded SIGINT)");
    assert_eq!(status, 0, "the child exits 0 from its trap, 3 when no SIGINT arrived");
}

/// (iii) The record's (e) shape: a background `sleep 1` wait ends first,
/// then its `kill -INT $$` raises SIGINT in this process while the
/// foreground child is still being waited on. The foreground wait has its
/// own kqueue, so the background wait's end does not deafen it.
#[test]
fn sigint_forward_survives_a_concurrent_background_wait() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ignore_sigint();
    let dir = scratch_dir("bg");
    let ready = dir.join("ready");
    let marker = dir.join("int");
    let script = format!(
        "(/bin/sleep 1; kill -INT $$) & {child}",
        child = trap_int_child(&marker, &ready, 100),
    );

    let (status, result) = rt().block_on(async {
        let mut shell = build_shell().await;
        let result = shell.run_dash_c_command(script).await;
        (shell.last_exit_status(), result)
    });
    let _ = result.expect("script runs");
    let got = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, "int\n", "the foreground child's INT trap must have run");
    assert_eq!(status, 0, "the child exits 0 from its trap, 3 when no SIGINT arrived");
}

/// (iv) A SIGINT with no command running leaves this process alive, and a
/// command started afterwards does not see it (a new kqueue records only
/// signals sent after it was made).
#[test]
fn sigint_at_the_prompt_is_survived_and_not_forwarded_later() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ignore_sigint();
    let dir = scratch_dir("idle");
    let ready = dir.join("ready");
    let marker = dir.join("int");
    let script = trap_int_child(&marker, &ready, 40);

    raise_sigint();
    std::thread::sleep(Duration::from_millis(100));

    let (status, result) = rt().block_on(async {
        let mut shell = build_shell().await;
        // No SIGINT comes: the child runs out its ~2 s loop and exits 3.
        let result = shell.run_dash_c_command(script).await;
        (shell.last_exit_status(), result)
    });
    let _ = result.expect("script runs");
    let got = std::fs::read_to_string(&marker).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, "", "a SIGINT sent before the command started must not be forwarded to it");
    assert_eq!(status, 3, "no SIGINT reached the child, so it ran out its loop");
}
