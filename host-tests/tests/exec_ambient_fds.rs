// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-048 #48.5c, end to end on the host: a real `brush_core::Shell`,
//! built with psshd's own `SpawnLauncher` and the custom `exec` builtin
//! (`exec_builtin::ExecCommand`) that main.rs registers in production,
//! runs the DoD's own script shapes and the result is read back from a
//! file -- not a hand-built `LaunchRequest` (its own type is
//! `#[non_exhaustive]`, with no public constructor outside
//! `commands::compose_launch_request`, which itself needs a live
//! `ExecutionContext`; going through the real shell is the only way to
//! get one honestly).
//!
//! Maintainer decision (2026-12-01 14:07 PST): a descriptor an earlier bare
//! `exec N>` left open is not passed to a child unless the child's own
//! command names it. All three cases below run entirely on the host (no
//! PS5 target, no console): `process.rs`'s own host tests already cover
//! extra-fd delivery mechanics; what is new here is whether an *ambient*
//! descriptor ever reaches `Command::extra_fds` at all for a command
//! that never named it, and whether an *explicit* one still does even
//! when it reuses an already-ambient shell fd number.

// SERIAL is held across each test's awaits on purpose: it keeps the tests from
// interleaving, and no task it guards waits on another test.
#![allow(clippy::await_holding_lock)]

use std::io::Read as _;
use std::sync::Mutex;

use psshd_host_tests::exec_builtin::ExecCommand;
use psshd_host_tests::spawner::SpawnLauncher;

/// `exec_builtin`'s ambient-fd set is a process-wide static with no
/// per-test isolation (ITEM-048 #48.5c: it is meant to be process-wide
/// in production, one shell session per process). `cargo test` runs
/// both of this file's tests in the same process, by default on
/// separate threads: this lock keeps them from interleaving, so a bare
/// run (no `--test-threads=1`) cannot see one test's `exec` leak into
/// the other's assertions.
static SERIAL: Mutex<()> = Mutex::new(());

use brush_builtins::ShellBuilderExt as _;
use brush_core::builtins::Registration;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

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

fn read_file(path: &std::path::Path) -> String {
    let mut f = std::fs::File::open(path).unwrap_or_else(|e| panic!("open {path:?}: {e}"));
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    s
}

/// DoD case (a), made DISCRIMINATING (ask-claude.sh --diff review,
/// 2026-12-01: the original used fd 10, which is in
/// `launcher::SAFE_EXTRA_FDS` and so would have passed even on the
/// pre-#48.5c code on the host -- the asserted `hi\n` was written by
/// the `echo` builtin through the PERSISTENT fd regardless of whether
/// `cat`'s own spawn succeeded or was refused, so that version of this
/// test could not fail). fd 3 is in neither safe set: before #48.5c,
/// `cat`'s spawn would carry fd 3 in `Command::extra_fds` (ambient, not
/// yet dropped), hit `launcher::unsafe_extra_fd` and refuse outright,
/// which `brush_core::extensions::ProcessLauncher`'s own contract
/// turns into exit status 126 for `cat` -- the script's last command,
/// so `shell.last_exit_status()` would be 126, not 0. After #48.5c, fd
/// 3 is dropped as merely ambient before that check ever runs, so
/// `cat` runs normally and exits 0.
#[tokio::test]
async fn case_a_cat_after_exec_prints_hi() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    let mut shell = build_shell().await;
    let dir = std::env::temp_dir().join(format!("psshd-48-5c-a-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("x");
    let script = format!(
        "exec 3>{p}; echo hi >&3; cat {p}",
        p = f.display()
    );
    let _ = shell
        .run_dash_c_command(script)
        .await
        .expect("script runs");
    assert_eq!(
        shell.last_exit_status(),
        0,
        "cat's own spawn must not be refused just because fd 3 is merely ambient"
    );
    assert_eq!(read_file(&f), "hi\n");
    let _ = std::fs::remove_dir_all(&dir);
}

/// ITEM-048 #48.5c regression (ask-claude.sh --diff review, 2026-12-01):
/// an explicit redirect that reuses an already-ambient SHELL fd NUMBER,
/// with a genuinely different underlying file, must still be passed
/// through -- `exec 10>a` makes shell fd 10 ambient (pointing at `a`),
/// then the nested `sh -c 'echo hi >&10'`'s OWN `10>b` redirect opens a
/// different file and must still reach that child. A number-only
/// ambient check would have wrongly dropped this.
#[tokio::test]
async fn explicit_redirect_reusing_an_ambient_number_still_gets_the_fd() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    let mut shell = build_shell().await;
    let dir = std::env::temp_dir().join(format!("psshd-48-5c-collision-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let a = dir.join("a");
    let b = dir.join("b");
    let script = format!(
        "exec 10>{a}; /bin/sh -c 'echo hi >&10' 10>{b}",
        a = a.display(),
        b = b.display()
    );
    let _ = shell
        .run_dash_c_command(script)
        .await
        .expect("script runs");
    assert_eq!(shell.last_exit_status(), 0);
    assert_eq!(
        read_file(&b),
        "hi\n",
        "an explicit redirect reusing fd 10's NUMBER, with a different file, must still pass through"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// DoD-style case (b), redefined for #48.5c/48.6 (2026-12-01 14:08 PST,
/// orchestrator): an EXPLICIT redirect naming the safe fd 1023 on an
/// EXTERNAL command (not merely ambient from an earlier `exec`) still
/// gets it delivered through to that child. `/bin/sh` is a path, not a
/// bare name, so brush dispatches it as an external (never a builtin
/// lookup) through `SpawnLauncher`, carrying `Command::extra_fds`; the
/// nested `sh -c 'echo hi >&1023'` can only produce "hi" in `out` if
/// its OWN inherited fd 1023 actually arrived, proving the explicit
/// path is untouched by #48.5c's ambient-dropping (no `exec` runs in
/// this script at all, so `AMBIENT_EXTRA_FDS` stays empty throughout).
#[tokio::test]
async fn explicit_redirect_on_an_external_still_gets_the_fd() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    psshd_host_tests::exec_builtin::clear_ambient_extra_fds_for_test();
    let mut shell = build_shell().await;
    let dir = std::env::temp_dir().join(format!("psshd-48-5c-b-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("out");
    let script = format!(
        "/bin/sh -c 'echo hi >&1023' 1023>{p}",
        p = out.display()
    );
    let _ = shell
        .run_dash_c_command(script)
        .await
        .expect("script runs");
    assert_eq!(shell.last_exit_status(), 0);
    assert_eq!(read_file(&out), "hi\n");
    let _ = std::fs::remove_dir_all(&dir);
}
