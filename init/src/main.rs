// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init -- keeps psshd running (ITEM-046). Design: docs/pseudobsd.md "The first
//! init (#46, design 2026-11-19)".
//!
//! Start: resolve psshd's path, klog a banner, write the marker
//! `PREFIX/run/init.pid`. Then spawn psshd, wait, restart it with backoff
//! (`policy.rs`), one klog line per restart (`supervise.rs`). On a crash loop:
//! klog the give-up, remove the marker, exit 1. Nothing else.

mod bootenv;
#[cfg(feature = "bundle")]
mod bundle;
mod marker;
mod policy;
mod supervise;
#[cfg(feature = "bundle")]
mod unpack;

// supervise.rs names these as `crate::platform` / `crate::exec` (the
// host-tests crate provides the same paths).
use psshd::exec;
// unpack.rs names the prefix tree as `crate::layout` (host-tests has it at its root).
#[cfg(feature = "bundle")]
use psshd::layout;
// Makes `crate::pseudobsd_prefix!` resolve in init's modules (host-tests defines it at its root).
use psshd::pseudobsd_prefix;
use psshd::platform;

use std::path::Path;

fn main() {
    let mut log = |s: &str| platform::klog(s);
    let path = supervise::resolve_psshd_path(Path::new(supervise::OVERRIDE_FILE), &mut log);
    let m = marker::Marker {
        pid: std::process::id(),
        boot: marker::boot_time(),
    };
    // ITEM-096 96.2: install the SIGHUP handler before the first spawn
    // (Decision 1/4) -- the flag it sets (`supervise::RESTART_REQUESTED`)
    // is read by `supervise`'s own 1 s poll below. Installed before the
    // banner below (pi review of 96.2): the banner names the signal as
    // live, so it should not print that claim before the handler is
    // actually in place.
    supervise::install_restart_handler(&mut log);

    platform::klog(&format!(
        "init: up pid={} boot={} supervising {} restart-on {}",
        m.pid,
        m.boot,
        path.display(),
        supervise::RESTART_SIGNAL_NAME,
    ));

    // #257 hardening (257.9 review): a bundled init holds an flock on PREFIX/run/init.lock for its
    // whole life (unpack.rs `lock_single_instance`), taken before the run marker, so a second init
    // started meanwhile touches nothing: no marker, no unpack, no second psshd. Any lock error
    // fails closed the same way (provisional call, revisit). Plain init: no lock.
    #[cfg(feature = "bundle")]
    let _instance_lock = match unpack::lock_single_instance(Path::new(layout::PREFIX)) {
        Ok(unpack::Lock::Held(f)) => f,
        Ok(unpack::Lock::Busy) => {
            platform::klog(&format!(
                "init: another init holds {}/{}, exiting (no unpack, no psshd)",
                layout::PREFIX,
                unpack::LOCK
            ));
            std::process::exit(1);
        }
        Err(e) => {
            platform::klog(&format!("init: SINGLE-INSTANCE LOCK FAILED, psshd not started: {}", e));
            std::process::exit(1);
        }
    };

    let dir = Path::new(marker::MARKER_DIR);
    if let Err(e) = marker::write_atomic(dir, &m) {
        // Keep supervising: without a marker reactor does not defer, which
        // is the pre-init behavior, not a reason to leave psshd down.
        platform::klog(&format!("init: marker {}/{} not written: {}", marker::MARKER_DIR, marker::MARKER_NAME, e));
    }

    // #257.9: a bundled init (`make bundle`) unpacks its archive into the prefix when the prefix
    // does not hold this bundle yet (unpack.rs). After the run marker, so reactor sees init during
    // a long first unpack; before psshd starts. Fails closed: on any error klog it, remove the run
    // marker and exit 1 without starting psshd (the next send of init retries the unpack).
    #[cfg(feature = "bundle")]
    let pkg_job = {
        let prefix = Path::new(layout::PREFIX);
        platform::klog(&format!("init: bundle archive {} bytes, checking {}", bundle::archive().len(), prefix.display()));
        let res = bundle::reader().and_then(|r| unpack::unpack_listing(r, prefix, &mut |s: &str| platform::klog(s)));
        let (outcome, bundled) = match res {
            Ok(r) => r,
            Err(e) => {
                platform::klog(&format!("init: BUNDLE UNPACK FAILED, psshd not started: {}", e));
                if let Err(e) = marker::remove(dir) {
                    platform::klog(&format!("init: marker not removed: {}", e));
                }
                std::process::exit(1);
            }
        };
        match &outcome {
            unpack::Outcome::UpToDate { hash } => {
                platform::klog(&format!("init: bundle {} already unpacked", &hash[..12]))
            }
            unpack::Outcome::Unpacked { hash, written, same, kept } => platform::klog(&format!(
                "init: bundle {} unpacked: written={} unchanged={} kept={}",
                &hash[..12],
                written,
                same,
                kept
            )),
        }
        // #257.10: install the bundled packages (pkg itself, nano, vi) once per bundle. Fails OPEN,
        // unlike the unpack: packages are not needed to log in, so a failure is klogged, no
        // marker is written (the next start retries) and psshd starts (provisional call,
        // revisit). Root `/`: the packages carry /data/pseudobsd paths, so a test-prefix
        // init skips (unpack.rs `install_packages`); see #257.17 below.
        // #257.17: the skipping test-prefix init spawns the bundled pkg read-only (#257.18: `help`,
        // its usage line checked in the log) instead, a second klog line, ok or FAILED.
        // #257.18: on its own thread, so supervise starts psshd now and a slow or hung pkg (up to
        // PKG_TIMEOUT) never delays the first login (provisional call, revisit).
        unpack::start_packages(
            prefix.to_path_buf(),
            std::path::PathBuf::from("/"),
            outcome.hash().to_string(),
            bundled,
            unpack::PKG_TIMEOUT,
            std::sync::Arc::new(|s: &str| platform::klog(s)),
        )
    };

    // 95.2: supervise reads the boot environment on every spawn so a
    // changed file takes effect at the next restart (Decision 4). The
    // defaults list lives here (keeping the historical order
    // PATH / HOME / SHELL stable, Decision 3). The builder re-resolves
    // the psshd path too, so a changed OVERRIDE_FILE picks up at the
    // next restart on the same terms.
    let defaults: &[(&str, &str)] = &[
        ("PATH", exec::CHILD_PATH),
        ("HOME", exec::CHILD_HOME),
        ("SHELL", exec::DEFAULT_SHELL),
    ];
    let build = |log: &mut dyn FnMut(&str)| -> Result<supervise::PsshdSpawn, String> {
        let path = supervise::resolve_psshd_path(Path::new(supervise::OVERRIDE_FILE), log);
        let (env, stats) = bootenv::load(supervise::ENV_FILE, defaults, |s: &str| log(s));
        match supervise::psshd_command(&path, &env) {
            Ok(cmd) => Ok(supervise::PsshdSpawn { cmd, env_stats: stats }),
            Err(e) => Err(format!("bad psshd path {}: {}", path.display(), e)),
        }
    };
    supervise::supervise(
        build,
        &mut policy::Policy::new(),
        &mut log,
        &mut |d| std::thread::sleep(d),
        &supervise::RESTART_REQUESTED,
        supervise::STOP_GRACE,
    );

    // #257.18: a pkg still running would outlive init and race the next init's install.
    #[cfg(feature = "bundle")]
    if let Some(pid) = pkg_job.as_ref().and_then(|j| j.kill()) {
        platform::klog(&format!("init: killed the running bundled pkg pid={} before exiting", pid));
    }

    if let Err(e) = marker::remove(dir) {
        platform::klog(&format!("init: marker not removed: {}", e));
    }
    std::process::exit(1);
}
