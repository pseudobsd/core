// ITEM-082 82.5 (brush-included ASan gate): run the ITEM-079 #74 for-loop
// through a REAL brush shell under `SpawnLauncher` (contrib/sh's
// `ProcessLauncher` impl) in a forked child under tokio current-thread
// on FreeBSD. This is the closer-to-console reproduction: same brush
// rev (contrib/sh/Cargo.toml), same SpawnLauncher impl
// (`psshd_host_tests::spawner::SpawnLauncher`, via `#[path]` include of
// `contrib/sh/src/spawner.rs`), same `launcher::compose_command` +
// `process::spawn` behind the trait. The PS5 path is `sh --forkd` server
// -> forked `sh` child -> this code; the host test replaces the server
// with a plain `libc::fork()` and drives one forked child through the
// same brush + SpawnLauncher loop.
//
// 82.4b's minimal version (no brush) ran ASan silent (50/50 iters OK,
// zero reports); 82.5's verdict then narrowed the reader to a
// brush-or-tokio-on-AsyncFd mechanism absent from that minimal gate.
// This file extends the gate accordingly.
//
// What's STILL missing from the PS5 shape: (a) the fork server itself,
// (b) `budget_set` / `rdup` / RFCFDG post-fork cleanup, (c) Sony libc
// internals, (d) PS5 allocator reissue schedule. See
// `docs/console-testing.md` "Pre-console gate: FreeBSD VM +
// AddressSanitizer" for the full limits list. Built with host-tests'
// `ps5-emul` feature (ITEM-215), (d) and the crash-as-exit-0 wait status
// are modelled: the immediate-reuse allocator is the global allocator and
// the parent sees a crash only as a missing status byte (fork_quarantine,
// which lives in sh's own binary, is not linked here: quarantine off).

use std::io::Write as _;

use brush_builtins::ShellBuilderExt as _;
use brush_core::extensions::{DefaultErrorFormatter, ShellExtensionsImpl};

use psshd_host_tests::spawner;

type ShExtensions = ShellExtensionsImpl<DefaultErrorFormatter, spawner::SpawnLauncher>;

const CMD: &str = "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 \
                   21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 \
                   41 42 43 44 45 46 47 48 49 50; do \
                   echo IT=$i start; ls /tmp >/dev/null; echo IT=$i end; done";

async fn run() -> u8 {
    let built = brush_core::Shell::builder_with_extensions::<ShExtensions>()
        .login(false)
        .interactive(false)
        .command_string_mode(true)
        .read_commands_from_stdin(false)
        .profile(brush_core::ProfileLoadBehavior::Skip)
        .rc(brush_core::RcLoadBehavior::Skip)
        .disable_option("monitor")
        .shell_name("forkd-freebsd-brush".to_string())
        .maybe_shell_args(Some(Vec::new()))
        .default_builtins(brush_builtins::BuiltinSet::BashMode)
        .build()
        .await;
    let mut shell = match built {
        Ok(s) => s,
        Err(e) => {
            eprintln!("forkd-freebsd: build shell failed: {e}");
            return 1;
        }
    };
    if let Err(e) = shell.run_dash_c_command(CMD.to_string()).await {
        eprintln!("forkd-freebsd: run_dash_c_command failed: {e}");
        return 1;
    }
    shell.last_exit_status()
}

fn child_main() -> i32 {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("forkd-freebsd: tokio runtime build failed: {e}");
            return 2;
        }
    };
    let status = rt.block_on(run());
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    i32::from(status)
}

// ITEM-215: the parent learns the child's result from a status byte on a
// pipe, as psshd's console children report (CLAUDE.md "Child-process
// scheme"): under `ps5-emul` a crashed child reaps as a clean `exited 0`
// (src/platform/emul.rs), so the missing byte is the only crash signal.
const EMUL: &str = if cfg!(feature = "ps5-emul") {
    "on (crash reads as exit 0, immediate-reuse allocator)"
} else {
    "off"
};

/// Whether the global allocator hands a freed `freed`-byte block straight
/// back to the next `next`-byte request: a direct read of the reuse order
/// this binary actually runs with (ITEM-215), not a claim about it.
fn reissued(freed: usize, next: usize) -> bool {
    let a = std::hint::black_box(vec![0u8; freed]);
    let pa = a.as_ptr() as usize;
    drop(a);
    let b = std::hint::black_box(vec![0u8; next]);
    b.as_ptr() as usize == pa
}

fn main() {
    println!("forkd-freebsd: ps5-emul={EMUL}");
    println!(
        "forkd-freebsd: reuse-probe 40->40 reissued={} 40->48 reissued={} 40->64 reissued={}",
        reissued(40, 40),
        reissued(40, 48),
        reissued(40, 64)
    );
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        eprintln!("forkd-freebsd: pipe failed: {}", std::io::Error::last_os_error());
        std::process::exit(2);
    }
    let (st_r, st_w) = (fds[0], fds[1]);
    // Fork once; the child is where SpawnLauncher's shape lives on PS5
    // (the nested forked sh child). The parent only reaps.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!(
            "forkd-freebsd: fork failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(2);
    }
    if pid == 0 {
        unsafe { libc::close(st_r) };
        let rc = child_main();
        let b = [rc.clamp(0, 255) as u8];
        unsafe {
            libc::write(st_w, b.as_ptr() as *const libc::c_void, 1);
            libc::_exit(rc)
        };
    }
    unsafe { libc::close(st_w) };

    // Parent: the status byte (or EOF), then a blocking waitpid through
    // the shared decode.
    let mut b = [0u8; 1];
    let n = unsafe { libc::read(st_r, b.as_mut_ptr() as *mut libc::c_void, 1) };
    let byte = if n == 1 { Some(b[0]) } else { None };
    let mut status: libc::c_int = 0;
    let r = psshd_host_tests::emul::waitpid(pid, &mut status, 0);
    if r < 0 {
        eprintln!(
            "forkd-freebsd: waitpid failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(3);
    }
    match byte {
        Some(0) => {
            println!("forkd-freebsd: child exited OK (brush 50-iter loop clean; status byte 0, wait=0x{status:x})");
            std::process::exit(0);
        }
        Some(rc) => {
            eprintln!("forkd-freebsd: child exited rc={rc} (status byte; wait=0x{status:x})");
            std::process::exit(i32::from(rc));
        }
        None => {
            // The console shape: no status byte. Name what waitpid said too.
            if libc::WIFSIGNALED(status) {
                eprintln!(
                    "forkd-freebsd: child CRASHED: no status byte; killed by signal {}",
                    libc::WTERMSIG(status)
                );
            } else {
                eprintln!(
                    "forkd-freebsd: child CRASHED: no status byte; wait=0x{status:x} (exit {}{})",
                    libc::WEXITSTATUS(status),
                    if status == 0 { ", the console's crash shape" } else { "" }
                );
            }
            std::process::exit(139);
        }
    }
}
