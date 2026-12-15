//! The psshd::platform module is the ONLY place in this crate that may
//! import ps5-rust.
//!
//! All PS5-specific runtime pieces (klog, `rfork_thread` FFI binding,
//! `budget_set`, `rdup`, SDK syscall wrappers) live here, behind a
//! plain-Rust interface the rest of the crate calls. This boundary
//! exists so the relicense from GPL (v3 or later) to dual MIT OR
//! Apache-2.0 at the end of zsshd-side meta-item #105's spike has only
//! one module to rewrite.
//!
//! Enforced by `.gitea/workflows/platform-grep.yml`: a push that names
//! `ps5_rust` or `ps5-rust` anywhere outside the allowlist (this
//! module plus Cargo/.cargo/rust-toolchain/vendor/README/CLAUDE/docs/
//! workflows) fails CI.
//!
//! ITEM-001 populates this with just klog and a boot banner; ITEM-004
//! adds the child-process scheme.

// Reference the std runtime glue once so the linker keeps it. ps5-rust's
// ps5-std-rt crate covers the FreeBSD 11-vs-12 gaps Rust std assumes
// away on the PS5 target; without this reference its symbols are
// dropped and the link fails. On the host (cargo check against the
// default target) ps5-std-rt is not pulled, so the `cfg` keeps host
// builds working too.
#[cfg(target_vendor = "sie")]
use ps5_std_rt as _;

/// Write one line to the console kernel log (readable through klogsrv
/// on port 3232; see zsshd `docs/console-testing.md`). Truncated at
/// 1023 bytes by ps5-rust's own `Buf<1024>`. On non-PS5 builds (host
/// `cargo check`), the line goes to stderr so the shape of the call
/// stays testable.
pub fn klog(line: &str) {
    #[cfg(target_vendor = "sie")]
    ps5::klog::log(line);

    #[cfg(not(target_vendor = "sie"))]
    eprintln!("{}", line);
}

/// Announce the daemon on klog once at startup, naming its listen port
/// (ITEM-155: a run-time setting; the default prints the same line as
/// before, `psshd: starting (tcp/2222)`). The listener loop uses `klog`
/// directly for per-accept lines.
pub fn boot_banner(port: u16) {
    klog(&format!("psshd: starting (tcp/{})", port));
}

/// FreeBSD `SYS_thr_set_name` (the PS5 SDK's `sys/syscall.h:389`).
#[cfg(target_vendor = "sie")]
const SYS_THR_SET_NAME: libc::c_int = 464;

/// Name the calling thread (ITEM-155 `name` setting), as zsshd does
/// (`main.c:26`). This sets the thread name (`ki_tdname`); whether `ps`
/// (which prints `ki_comm`) or klog's `[name]` tag show it is unchecked
/// (#161 Stage A, `docs/records/run-time-settings-155.md`). `name` is at most 19 printable ASCII bytes
/// (`config::parse` checks). A failure is returned for the caller to log;
/// it never stops the daemon. No-op on non-PS5 builds.
pub fn set_thread_name(name: &str) -> std::io::Result<()> {
    let c = std::ffi::CString::new(name)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    #[cfg(target_vendor = "sie")]
    {
        // SAFETY: id -1 is the calling thread; `c` is a valid
        // NUL-terminated string that outlives the call.
        let r = unsafe { libc::syscall(SYS_THR_SET_NAME, -1 as libc::c_long, c.as_ptr()) };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    #[cfg(not(target_vendor = "sie"))]
    let _ = c;
    Ok(())
}

pub mod budget;
pub mod crash_close;
pub mod instance;
pub mod builtins;
pub mod child;
pub mod emul;
pub mod firmware;
pub mod fork;
pub mod forkd;
pub mod kmem;
pub mod notify;
pub mod process;
pub mod procspawn;
pub mod rdup;

// PTY runtime shim, termios half (slave side; ITEM-132 #132.1). This
// `pub mod` line is itself the "link-keep reference" the sub-item asks
// for: without a `mod` declaration somewhere reachable from the crate
// root, `pty/mod.rs` would never be compiled in at all, so its
// `#[no_mangle]` symbols (gated `target_vendor = "sie"` inside the
// module) would not exist in the final ELF.
pub mod pty;

mod fds;
pub use fds::open_fd_count;

mod host_key;
pub use host_key::host_key_load_or_generate;

mod credentials;
pub use credentials::{load_credentials_from, load_or_generate_from, Credentials};

mod authorized_keys;
pub use authorized_keys::{advertised_methods, authorize, load_authorized_keys_from};

/// Load the daemon's credentials (ITEM-003 #3.1; ITEM-155: the path comes
/// from `config::Settings::password_path`, default
/// `PREFIX/etc/psshd/password`): the credential at `password_path`, or,
/// when it is missing and `authorized_keys_path` is missing or holds no key
/// line, generate `psbsd:<password>` there (create-new, mode 0600; #257.5)
/// and return it with `generated: true` for the caller to show on the
/// console; `first_login_marker` is made before the password file appears
/// (#257.13, `load_or_generate_from`). Refuses to
/// start otherwise: on any error it logs the reason via klog (`password
/// file missing`, `password file world-readable`, ...) and exits the
/// process non-zero. The password itself is never logged. The parsing,
/// permission checks and generation live in the portable `credentials`
/// module so they are host-testable.
pub fn load_or_generate_credentials(
    password_path: &std::path::Path,
    authorized_keys_path: &std::path::Path,
    first_login_marker: &std::path::Path,
) -> Credentials {
    match load_or_generate_from(password_path, authorized_keys_path, first_login_marker) {
        Ok(c) => {
            if c.generated {
                // User name only: never the password.
                klog(&format!("psshd: no credential found, generated a first-login password for user={}", c.user));
            }
            c
        }
        Err(e) => {
            klog(&format!("psshd: {}", e));
            std::process::exit(1);
        }
    }
}

/// Load the keys allowed to log in as the configured user from `path`
/// (ITEM-022; ITEM-155: `config::Settings::authorized_keys_path`, default
/// `PREFIX/etc/psshd/authorized_keys`). Never exits: a missing,
/// group/world-writable or unreadable file is logged via klog
/// (`psshd: authorized_keys missing, key auth off`, ...) and authorizes
/// nothing, so password auth stays available as the recovery path.
pub fn load_authorized_keys(path: &std::path::Path) -> Vec<russh::keys::PublicKey> {
    match load_authorized_keys_from(path) {
        Ok(keys) => keys,
        Err(e) => {
            klog(&format!("psshd: {}", e));
            Vec::new()
        }
    }
}
