// SPDX-License-Identifier: GPL-3.0-or-later
//
//! contrib/etc/profile is sourced by brush at every login, so it must load
//! under brush, not only under bash/dash (tools/commands-table-check-test.sh).
//! 2026-12-10: #234's `shutdown()` had a nested-case arm
//! `cmd || { ...; return 127; } ;;` that made brush never finish sourcing the
//! profile, and every port-22 login on the console hung with no output.
//!
//! This sources the real profile in a brush shell (same patched brush-core as
//! the PS5 build) and requires it to finish within 10 s and define the
//! profile's functions. PROFILE_UNDER_TEST overrides the path (used to check
//! the test against the old profile: `git show aeb226a:contrib/etc/profile`).

use std::time::Duration;

use psshd_host_tests::spawner::SpawnLauncher;

use brush_builtins::ShellBuilderExt as _;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

type TestExtensions = ShellExtensionsImpl<DefaultErrorFormatter, SpawnLauncher>;

fn source_profile(profile: String, out: std::path::PathBuf) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build a current-thread tokio runtime");
    rt.block_on(async {
        let mut shell = brush_core::Shell::builder_with_extensions::<TestExtensions>()
            .login(false)
            .interactive(false)
            .command_string_mode(true)
            .read_commands_from_stdin(false)
            .profile(brush_core::ProfileLoadBehavior::Skip)
            .rc(brush_core::RcLoadBehavior::Skip)
            .disable_option("monitor")
            .shell_name("sh".to_string())
            .default_builtins(brush_builtins::BuiltinSet::BashMode)
            .build()
            .await
            .expect("build a minimal test shell");
        let script = format!(
            ". '{profile}' >/dev/null 2>&1; \
             for f in watch shutdown whereis cmdinfo; do type \"$f\" >/dev/null 2>&1 && echo \"def=$f\"; done > '{o}'; \
             shutdown -x now 2>/dev/null; echo \"usage-rc=$?\" >> '{o}'",
            o = out.display(),
        );
        let _ = shell.run_dash_c_command(script).await;
    });
}

#[test]
fn profile_loads_under_brush_and_defines_its_functions() {
    let profile = std::env::var("PROFILE_UNDER_TEST").unwrap_or_else(|_| {
        format!("{}/../contrib/etc/profile", env!("CARGO_MANIFEST_DIR"))
    });
    let out = std::env::temp_dir().join(format!("psshd-profile-234-{}", std::process::id()));
    let _ = std::fs::remove_file(&out);
    let (tx, rx) = std::sync::mpsc::channel();
    let o = out.clone();
    std::thread::spawn(move || {
        source_profile(profile, o);
        let _ = tx.send(());
    });
    let finished = rx.recv_timeout(Duration::from_secs(10)).is_ok();
    let got = std::fs::read_to_string(&out).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    assert!(finished, "brush did not finish sourcing the profile in 10 s (output so far: {got:?})");
    for f in ["watch", "shutdown", "whereis", "cmdinfo"] {
        assert!(got.lines().any(|l| l == format!("def={f}")), "{f} not defined: {got:?}");
    }
    assert!(got.lines().any(|l| l == "usage-rc=2"), "shutdown -x now did not return 2: {got:?}");
}
