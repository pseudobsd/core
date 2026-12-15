// SPDX-License-Identifier: GPL-3.0-or-later
//
//! sh -- brush (https://github.com/reubeno/brush) built as PseudoBSD's
//! `sh` contrib ELF (ITEM-027 #27.3), with a `ProcessLauncher` on psshd's
//! spawn library so every external command is its own loader-spawned
//! process. Design: `docs/shell.md` "brush as a separate `sh` ELF:
//! spawn points and prior art (#27.1)".
//!
//! `sh -c cmd`, `sh -l`, `sh` (commands from stdin) and `sh script`
//! (`args.rs`). Bash-mode builtins; job control off; no rc file. A login shell
//! sources `PREFIX/etc/profile` and then `$HOME/.profile` itself
//! (ITEM-027 #27.6): brush's own system profile path is a hard-coded
//! `/etc/profile` with no way to move it, so brush's loader stays off.
//!
//! GPL-3.0-or-later while it links psshd's platform code (the vendored
//! GPL-3 PS5 runtime), like `init/`; it relicenses with ITEM-021.

mod args;
mod exec_builtin;
mod kill_builtin;
mod forkd;
mod panic_hook;
#[cfg(feature = "forkd-test")]
mod forkd_only;
#[cfg(feature = "forkd-test")]
mod forkd_rfork;
#[cfg(feature = "forkd-test")]
mod foundation_probe;
#[cfg(feature = "forkd-test")]
mod panic_capture;
// ITEM-079 #79.13: write-protect HOOK's page in the fork child.
// Gated on `hook-wp`, which itself depends on `forkd-test` so the
// capture pipe + foundation_probe::hook_addr_resolved are available.
#[cfg(feature = "hook-wp")]
mod hook_wp;
mod launcher;
#[cfg(feature = "forkd-test")]
mod pipecount;
// ITEM-105 #105.7: fdwrite lives beside pipecount (same gating), the
// evidence that an extra descriptor reached a forked child.
#[cfg(feature = "forkd-test")]
mod fdwrite;
// ITEM-079 #79.21: default-on fork-child heap-reuse mitigation
// (`#[global_allocator]`). A small FIFO quarantine (256 blocks, no
// poison fill, allocation-free, spin lock) wrapping
// `std::alloc::System`; freed blocks are parked until the ring is
// full, then the oldest evicts and only then goes back to System.
// A quarantined block is never returned by `alloc`, so the 256
// most-recently-freed blocks are never reissued -- the Box::pin
// reuse window the #79.17/79.18/79.19/79.20 crash depends on is
// broken by 256 allocs of dilution. This is a MITIGATION, not a
// root-cause fix; the real fix lives in brush/tokio post-fork
// cleanup (filed as a deferred follow-up). Default-on: compiled
// in unless one of the ITEM-079 probe features overrides the
// `#[global_allocator]`.
#[cfg(not(any(feature = "poison-quarantine", feature = "alloc-trace")))]
mod fork_quarantine;
// ITEM-079 #79.19: poison-quarantine global allocator (probe only).
// Installs `#[global_allocator]` at crate root when the feature is on,
// so EVERY allocation in `sh` -- including those made before `main()`
// -- goes through the quarantine. Off by default; the 79.19 live
// probe builds turn it on with
// `make FEATURES=sh/forkd-test,sh/poison-quarantine`.
#[cfg(feature = "poison-quarantine")]
mod poison_quarantine;
// ITEM-079 #79.20: alloc/free trace global allocator (probe only).
// Pass-through to System so reuse stays immediate; every event lands
// in an mmap'd 2 MiB ring the Syscore core dumps. Mutually exclusive
// with `poison-quarantine` (only one `#[global_allocator]`).
#[cfg(feature = "alloc-trace")]
pub mod alloc_trace;
#[cfg(all(feature = "poison-quarantine", feature = "alloc-trace"))]
compile_error!("ITEM-079 #79.20: features `poison-quarantine` and `alloc-trace` are mutually exclusive (both install a `#[global_allocator]`)");
mod spawner;
#[cfg(target_vendor = "sie")]
mod stubs;

// launcher.rs names the spawn library as `crate::platform::process` (the
// host-tests crate provides the same path).
use psshd::platform;

use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::Arc;

use brush_builtins::ShellBuilderExt as _;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

type ShExtensions = ShellExtensionsImpl<DefaultErrorFormatter, spawner::SpawnLauncher>;

fn main() {
    // #64.13 externals probe (2026-11-21): when the sentinel file is
    // present, run the loader-spawn self-test and exit (see forkd.rs).
    if forkd::run_loader_spawn_selftest_if_requested() {
        std::process::exit(0);
    }

    // #65.2 applet probe (forkd-test builds): when the sentinel file is
    // present, run the in-process applet self-test and exit (see forkd.rs).
    if forkd::run_applet_selftest_if_requested() {
        std::process::exit(0);
    }

    // #65.8 / D8 forkspawn probe (forkd-test builds): when the sentinel
    // file is present, run the N=10 fork-then-loader-spawn self-test and
    // exit (see forkd.rs).
    if forkd::run_forkspawn_selftest_if_requested() {
        std::process::exit(0);
    }

    // ITEM-066 #66.11 init-shape probe (forkd-test builds): when the
    // sentinel file is present, run the 10-generation init supervisor
    // probe and exit (see forkd.rs).
    if forkd::run_init_shape_selftest_if_requested() {
        std::process::exit(0);
    }

    let argv: Vec<String> = std::env::args_os()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();

    // `sh --forkd [<sh_path>]`: the fork-server mode (ITEM-064 #64.7,
    // extended for ITEM-065 #65.3-#65.4). The control channel is fd 0,
    // handed over by the spawn library through the loader (Decision
    // D1). argv[2], when present, is this `sh`'s own path (lifecycle
    // passes it so the server can learn its bin dir); without it the
    // server routes every external to the loader (per
    // `plan::external_route`'s "no bin_dir" semantics, which match
    // pre-65.4 behaviour for non-`sh` commands). This runs before any
    // runtime is built.
    if argv.get(1).map(|a| a == "--forkd").unwrap_or(false) {
        let bin_dir = argv.get(2).and_then(|p| {
            std::path::PathBuf::from(p)
                .parent()
                .map(|p| p.to_path_buf())
        });
        #[cfg(target_vendor = "sie")]
        forkd::server(bin_dir);
        #[cfg(not(target_vendor = "sie"))]
        {
            let _ = bin_dir; // host build does not run the server
            eprintln!("sh --forkd: host build does not run the fork server");
            std::process::exit(0);
        }
    }

    let inv = match args::parse(&argv) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("sh: {e}");
            eprintln!("usage: sh [-l] [-c command [name [arg...]] | -s [arg...] | script [arg...]]");
            std::process::exit(i32::from(args::USAGE_STATUS));
        }
    };
    let rt = match build_current_thread_runtime() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("sh: cannot start the async runtime: {e}");
            std::process::exit(1);
        }
    };
    let status = rt.block_on(run(inv));
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(i32::from(status));
}

/// The one runtime both paths use: a current-thread runtime (the server
/// forks a single-threaded process, and each forked child builds this
/// same shape after the fork). #64.7 moved `sh` off `rt-multi-thread` so
/// both the standalone and the forked command run one brush
/// configuration.
fn build_current_thread_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()
}

/// The system profile a login shell sources (repo source:
/// `contrib/etc/profile`; docs/decisions/0002-filesystem-layout.md).
const SYSTEM_PROFILE: &str = concat!(psshd::pseudobsd_prefix!(), "/etc/profile");

/// Source `SYSTEM_PROFILE`, then `$HOME/.profile`, each only when it exists.
/// A failing file is reported on stderr and never stops the shell: a login
/// shell with a broken profile is still a way in.
async fn source_login_profiles<SE: brush_core::extensions::ShellExtensions>(
    shell: &mut brush_core::Shell<SE>,
) {
    let mut files = vec![std::path::PathBuf::from(SYSTEM_PROFILE)];
    if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        files.push(std::path::PathBuf::from(home).join(".profile"));
    }
    for f in files {
        if !f.is_file() {
            continue;
        }
        let params = shell.default_exec_params();
        if let Err(e) = shell.source_script(&f, std::iter::empty::<String>(), &params).await {
            eprintln!("sh: {}: {e}", f.display());
        }
    }
}

async fn run(inv: args::Invocation) -> u8 {
    use args::Run;

    // ITEM-213 #213.3: every `sh` ignores SIGINT; the external it is
    // waiting on gets it instead (`spawner.rs` `wait_forwarding_signals`).
    // `SIG_IGN` is a disposition, not a handler, so it is safe in a
    // fork-server-forked `sh` (`docs/rust.md` "Child-side constraints").
    // Both the login `sh` (`main`) and a forked one (`forkd.rs`
    // `run_brush`) come through here; the `--forkd` server never does.
    // Children start at `SIG_DFL` again: `procspawn/child.rs` and
    // `process.rs` `spawn_host` reset it (`docs/records/sh-sigint-213.md`).
    // SAFETY: a plain syscall that installs no handler.
    unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };

    let reads_stdin = matches!(inv.run, Run::Stdin);
    // Script mode passes its arguments to run_script instead.
    let shell_args = match inv.run {
        Run::Script(_) => None,
        _ => Some(inv.positional.clone()),
    };
    let built = brush_core::Shell::builder_with_extensions::<ShExtensions>()
        .login(inv.login)
        .interactive(reads_stdin && std::io::stdin().is_terminal())
        .command_string_mode(matches!(inv.run, Run::Command(_)))
        .read_commands_from_stdin(reads_stdin)
        .profile(brush_core::ProfileLoadBehavior::Skip)
        .rc(brush_core::RcLoadBehavior::Skip)
        // Job control off: this sh's children have no pid for brush.
        .disable_option("monitor")
        .shell_name(inv.name.clone())
        .maybe_shell_args(shell_args)
        .default_builtins(brush_builtins::BuiltinSet::BashMode)
        // ITEM-048 #48.5c: replace brush's stock `exec` (which is
        // `pub(crate)` in brush-builtins, so it cannot be reused here)
        // with one that also tracks which descriptors above 2 a bare
        // `exec N>` just made ambient -- see exec_builtin.rs's module
        // doc for why this is the only way to drop them from a later
        // command's own extra_fds without passing them through.
        .builtin(
            "exec",
            brush_core::builtins::Registration::of::<exec_builtin::ExecCommand>().special(),
        )
        // #229: brush's stock `kill` defaults to SIGKILL; POSIX and FreeBSD
        // `sh` send SIGTERM. See kill_builtin.rs.
        .builtin(
            "kill",
            brush_core::builtins::Registration::of::<kill_builtin::KillCommand>(),
        )
        .build()
        .await;
    let mut shell = match built {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sh: cannot create the shell: {e}");
            return 1;
        }
    };

    // brush's own line editor, history and Tab completion (ITEM-144). It reads
    // plain lines by itself when stdin is not a terminal. Key bindings are
    // installed before the profiles so their `bind` calls take effect.
    // Highlighting stays off: it looks commands up on every keystroke.
    let mut input = brush_interactive::VtInputBackend::default().with_ui_options(
        &brush_interactive::UIOptions::builder()
            .disable_highlighting(true)
            .build(),
    );
    if reads_stdin {
        input.install_key_bindings(&mut shell);
    }

    if inv.login {
        source_login_profiles(&mut shell).await;
    }

    match inv.run {
        Run::Command(command) => {
            if let Err(e) = shell.run_dash_c_command(command).await {
                eprintln!("sh: {e}");
                return 1;
            }
            shell.last_exit_status()
        }
        Run::Script(path) => {
            if let Err(e) = shell.run_script(Path::new(&path), inv.positional.iter()).await {
                eprintln!("sh: {e}");
                return 1;
            }
            shell.last_exit_status()
        }
        Run::Stdin => {
            let shell_ref = Arc::new(tokio::sync::Mutex::new(shell));
            let options = brush_interactive::InteractiveOptions::default();
            let result = match brush_interactive::InteractiveShell::new(&shell_ref, &mut input, &options) {
                Ok(mut s) => s.run_interactively().await,
                Err(e) => Err(e),
            };
            if let Err(e) = result {
                eprintln!("sh: {e}");
                return 1;
            }
            let status = shell_ref.lock().await.last_exit_status();
            status
        }
    }
}
