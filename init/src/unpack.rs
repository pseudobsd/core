// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #257.9: a bundled init (`make bundle`) unpacks its archive into the prefix on its first run.
//! Compiled into init only with the `bundle` feature; the host tests include it by `#[path]`.
//!
//! Archive format (docs/records/installer-257.md "257.8"), once decompressed:
//!
//! ```text
//! pseudobsd-bundle 1
//! file <mode> <size> <sha256> <path>     one line per file, sorted by path in byte order
//! end
//! <bodies, concatenated in manifest order>
//! ```
//!
//! The bundle hash is the sha256 of the manifest bytes (the format line through `end\n`), the
//! `manifest-sha256=` that tools/make-bundle.sh prints. The marker `PREFIX/var/bundle.installed`
//! holds it as `bundle=<hex>` (its own file: `PREFIX/VERSION` is the operator install's, and a bundle
//! must not be re-unpacked because the operator rewrote it). #257.18: an unpack that writes any file
//! removes `PREFIX/VERSION` before that first write, since VERSION names the operator's ELF sha256s
//! and would no longer describe `bin/`; an unpack that writes nothing leaves it alone:
//!
//! - equal: nothing to do (only the manifest is decoded);
//! - absent or different: remove the marker first, then each file is written to `<path>.unpack-tmp`,
//!   given its manifest mode, synced, read back from disk and hashed, and renamed over the
//!   target only when that hash matches the manifest. The marker is written last (temp + rename),
//!   so an unpack cut short leaves no marker and the next run finishes it.
//! - a file already on disk with the manifest's size and sha256 is not rewritten (its mode is
//!   set); a file under `etc/psshd/` that exists is never overwritten (the password file,
//!   `authorized_keys`, the host key and `pseudobsd.conf` are the user's), only written when absent.
//!
//! Any error (bad frame, bad manifest line or path, short body, sha256 mismatch, bytes after the
//! last body, an I/O error) stops the unpack with no rename of the bad file; the caller fails
//! closed (init klogs it and does not start psshd). Runs in init's own process, never in a child.
//!
//! #257.10: after the unpack, [`install_packages`] runs the bundled pkg
//! (`var/bundle/pseudobsd-pkg.elf`) once per bundle to install every bundled `var/bundle/*.pkg`
//! (pkg's own package, nano, vi) with `--db-dir`; its marker `var/bundle.pkgs-installed` is written
//! only after every install succeeded. The children go through the spawn library (as init's psshd
//! does); this side only prepares their argv and env and waits.
//!
//! #257.18: init runs this on its own thread ([`start_packages`]) after it started supervising
//! psshd, so a slow or hung pkg never delays the first login.
//!
//! #257.17: an init whose prefix is not where the packages land (test-prefix) installs nothing but
//! spawns the bundled pkg read-only through the same spawn, log fd and deadline, so a live
//! test-prefix run proves the console spawn of pkg. #257.18: the read-only command is `help`, whose
//! known output line ([`PKG_PROBE_MARK`]) must be in the log: a crashed child reaches init as
//! `exited 0` on the console, so exit 0 alone proves nothing.

use std::ffi::CString;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::platform::process::{self, Command, ExitStatus, Stdio, StdioFd};

use sha2::{Digest, Sha256};

/// The archive's first line.
pub const FORMAT_LINE: &[u8] = b"pseudobsd-bundle 1\n";
/// The marker file, relative to the prefix; without a matching `bundle=` line init unpacks.
pub const MARKER: &str = "var/bundle.installed";
/// The key in the marker that names the unpacked bundle.
pub const BUNDLE_KEY: &str = "bundle=";
/// Suffix of a file being written; left behind only by an unpack cut short.
pub const TMP_SUFFIX: &str = ".unpack-tmp";
/// Files under this directory are never overwritten when present (secrets and settings).
pub const KEEP_DIR: &str = "etc/psshd/";
// The single-instance lock (#257 hardening), shared with plain init since #257.21: `init_lock.rs`.
pub use crate::init_lock::LOCK;
/// #257.18: the operator install's record (`tools/pseudobsd-install.sh`), relative to the prefix;
/// removed by an unpack that writes any file ([`unpack`]).
pub const OPERATOR_VERSION: &str = "VERSION";
/// #257.10: bundled files under this directory (the pkg tool and the `.pkg` files).
pub const PKG_DIR: &str = "var/bundle/";
/// #257.10: the bundled package tool (the bare PS5 ELF), relative to the prefix.
pub const PKG_TOOL: &str = "var/bundle/pseudobsd-pkg.elf";
/// #257.10: the package-install marker, `bundle=<hash>`; written only after every install succeeded.
pub const PKGS_MARKER: &str = "var/bundle.pkgs-installed";
/// #257.10: pkg's stdout and stderr of the last install run (truncated at each run).
pub const PKGS_LOG: &str = "var/bundle.pkgs.log";
/// #257.10: the prefix every bundled package's paths carry (`/data/pseudobsd/bin/nano`); pkg puts
/// them under its `--prefix` root. A test-prefix init (`/data/pseudobsd-test`) cannot install
/// them without writing the operator's tree, so it skips ([`install_packages`]).
pub const PACKAGE_PREFIX: &str = "/data/pseudobsd";
/// #257.10: the `--db-dir` given to pkg (#196; pkg's own PS5 default, named explicitly).
pub const PKG_DB: &str = "/data/pseudobsd/var/db/pkg";
/// #257.18: the first line pkg `6b7f5b8` prints for `help` (its `USAGE`, to stdout, exit 0; it
/// reads and writes no file). The read-only probe is ok only when this exact line follows the
/// log's header: a crash before pkg's `main` printed it cannot produce it. (257.17's `list` on an
/// empty database printed nothing, so its exit 0 could not tell a run from a crash.)
pub const PKG_PROBE_MARK: &str = "usage: pkg <command> [options]";
/// #257.18: the header [`probe_pkg`] writes into [`PKGS_LOG`] before the spawn.
pub const PKG_PROBE_HEADER: &str = "== pkg help (read-only, test prefix)";
/// #257.17: the read-only pkg run gets at most this long (it delays psshd, so far below the
/// install's [`PKG_TIMEOUT`]; review of 257.17).
pub const PKG_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// #257.10: the whole install (every package) gets this long; a pkg still running then is killed
/// and the install fails, so psshd waits at most this long for it (and still starts).
pub const PKG_TIMEOUT: Duration = Duration::from_secs(300);
/// Caps on the manifest (the 257.8 archive has 284 files and a ~33 KB manifest).
const MAX_MANIFEST_BYTES: u64 = 1 << 20;
const MAX_FILES: usize = 8192;
const MAX_LINE: u64 = 4096;

/// One manifest line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub mode: u32,
    pub size: u64,
    pub sha256: [u8; 32],
    pub path: String,
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The marker already names this bundle; nothing was touched.
    UpToDate { hash: String },
    /// Every file is in place and the marker was written.
    Unpacked {
        hash: String,
        /// Files written (renamed into place).
        written: usize,
        /// Files already on disk with the manifest's bytes (mode set, not rewritten).
        same: usize,
        /// Files under `etc/psshd/` that existed and were left as they were.
        kept: usize,
    },
}

impl Outcome {
    /// The bundle hash (the sha256 of the manifest).
    pub fn hash(&self) -> &str {
        match self {
            Outcome::UpToDate { hash } | Outcome::Unpacked { hash, .. } => hash,
        }
    }
}

/// Unpack the decompressed archive `src` into `prefix` (see the module comment). `log` gets one
/// line per kept file. init calls [`unpack_listing`] (#257.10); this is the tests' short form.
#[cfg(test)]
pub fn unpack(src: impl Read, prefix: &Path, log: &mut dyn FnMut(&str)) -> Result<Outcome, String> {
    unpack_listing(src, prefix, log).map(|(o, _)| o)
}

/// [`unpack`], plus the manifest's paths under [`PKG_DIR`] (in manifest order), the input of
/// [`install_packages`] (#257.10). Also returned when the prefix was already up to date.
pub fn unpack_listing(src: impl Read, prefix: &Path, log: &mut dyn FnMut(&str)) -> Result<(Outcome, Vec<String>), String> {
    let mut r = BufReader::with_capacity(64 * 1024, src);
    let (entries, hash) = read_manifest(&mut r)?;
    let bundled: Vec<String> = entries.iter().filter(|e| e.path.starts_with(PKG_DIR)).map(|e| e.path.clone()).collect();
    unpack_entries(r, entries, hash, prefix, log).map(|o| (o, bundled))
}

fn unpack_entries(
    mut r: BufReader<impl Read>,
    entries: Vec<Entry>,
    hash: String,
    prefix: &Path,
    log: &mut dyn FnMut(&str),
) -> Result<Outcome, String> {
    let version = prefix.join(MARKER);
    if installed_hash(&version).as_deref() == Some(hash.as_str()) {
        return Ok(Outcome::UpToDate { hash });
    }
    match fs::remove_file(&version) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("remove {}: {}", version.display(), e)),
    }
    if let Some((d, e)) = crate::layout::ensure_tree(prefix).into_iter().next() {
        return Err(format!("create {}: {}", d, e));
    }
    let mut buf = vec![0u8; 64 * 1024];
    let (mut written, mut same, mut kept) = (0, 0, 0);
    // Directories a rename landed in: synced before the marker is written, so a power cut cannot
    // leave a durable marker over renames that were lost (review of 257.9).
    let mut dirs: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
    for e in &entries {
        let target = prefix.join(&e.path);
        let exists = fs::symlink_metadata(&target).is_ok();
        if exists && e.path.starts_with(KEEP_DIR) {
            skip_body(&mut r, e)?;
            log(&format!("init: unpack kept {} (present, never overwritten)", e.path));
            kept += 1;
            continue;
        }
        if exists && file_matches(&target, e, &mut buf) {
            skip_body(&mut r, e)?;
            fs::set_permissions(&target, fs::Permissions::from_mode(e.mode))
                .map_err(|err| format!("chmod {}: {}", target.display(), err))?;
            same += 1;
            continue;
        }
        if written == 0 {
            // #257.18: the operator's VERSION names ELF sha256s this unpack is about to replace.
            let v = prefix.join(OPERATOR_VERSION);
            match fs::remove_file(&v) {
                Ok(()) => log(&format!("init: unpack removed {} (the operator install's record, now stale)", OPERATOR_VERSION)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("remove {}: {}", v.display(), e)),
            }
        }
        write_one(&mut r, &target, e, &mut buf)?;
        if let Some(d) = target.parent() {
            dirs.insert(d.to_path_buf());
        }
        written += 1;
    }
    let mut extra = [0u8; 1];
    match r.read(&mut extra) {
        Ok(0) => {}
        Ok(_) => return Err("bytes after the last file body".into()),
        Err(err) => return Err(format!("decode after the last file body: {}", err)),
    }
    for d in &dirs {
        sync_dir(d)?;
    }
    write_marker(prefix, MARKER, &hash, entries.len())?;
    Ok(Outcome::Unpacked { hash, written, same, kept })
}

/// What [`install_packages`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgOutcome {
    /// [`PKGS_MARKER`] already names this bundle; pkg was not run.
    UpToDate,
    /// Not installed, and why (the prefix is not where the packages' paths land). #257.17: `probe`
    /// is the read-only pkg run (#257.18: `help`) in its place (`None` when the bundle has no pkg tool).
    /// Either way the caller starts psshd.
    Skipped { why: String, probe: Option<Result<(), String>> },
    /// Every package installed and checked in pkg's database; `<name> <version>` each.
    Installed(Vec<String>),
}

/// #257.10: install the bundled packages once per bundle. `bundled` is [`unpack_listing`]'s list
/// (manifest paths under [`PKG_DIR`]): each `*.pkg` is installed in that order by
/// `PREFIX/var/bundle/pseudobsd-pkg.elf install --prefix <root> --db-dir PKG_DB <file>`, stdout and
/// stderr to [`PKGS_LOG`]. `root` is pkg's install root: `/` on the console; the packages' files
/// land at `root` + [`PACKAGE_PREFIX`], which must be `prefix`, else `Skipped` (a test-prefix init,
/// maintainer accepted 2026-12-15 07:24 PST: installer-257.md "257.10"). #257.17: a skipping init
/// instead runs `PREFIX/var/bundle/pseudobsd-pkg.elf help` (#257.18; read-only) by the same spawn,
/// log and deadline, its result in `Skipped.probe` (maintainer accepted 2026-12-15 07:24 PST:
/// installer-257.md "257.17", "257.18").
///
/// Every `Command` (argv, env) is built before the first spawn; the spawn library runs the child
/// (`docs/rust.md` "Child-side constraints"), this side only waits. A run is good only when pkg
/// exits 0 AND its database then holds `<name>/+MANIFEST` with the file name's name and version
/// AND pkg's `<name> <version> installed` line follows this run's header in the log (#257.13).
/// `timeout` bounds all the runs together. Any
/// failure (spawn, exit status, crash, `timeout`, database check) returns `Err` and writes no
/// marker, so the next start of init retries; a reinstall of an installed package is allowed by
/// pkg (same-version reinstall), so a retry after a partial run is safe. Tests only: init runs
/// the same work through [`start_packages`] (#257.18).
#[cfg(test)]
pub fn install_packages(
    prefix: &Path,
    root: &Path,
    hash: &str,
    bundled: &[String],
    timeout: Duration,
) -> Result<PkgOutcome, String> {
    install_packages_tracked(prefix, root, hash, bundled, timeout, &PkgCtl::default())
}

/// [`install_packages`] under `ctl`, so [`PkgJob::kill`] can stop it from another thread (#257.18).
fn install_packages_tracked(
    prefix: &Path,
    root: &Path,
    hash: &str,
    bundled: &[String],
    timeout: Duration,
    ctl: &PkgCtl,
) -> Result<PkgOutcome, String> {
    let marker = prefix.join(PKGS_MARKER);
    if installed_hash(&marker).as_deref() == Some(hash) {
        return Ok(PkgOutcome::UpToDate);
    }
    let lands = root.join(PACKAGE_PREFIX.trim_start_matches('/'));
    if lands != prefix {
        let why = format!("the packages' files land in {}, not in this prefix {}", lands.display(), prefix.display());
        let probe = bundled.iter().any(|p| p == PKG_TOOL).then(|| probe_pkg(prefix, timeout.min(PKG_PROBE_TIMEOUT), ctl));
        return Ok(PkgOutcome::Skipped { why, probe });
    }
    // (manifest path, name, version) of each package; `nano-rust-0.2.7.pkg` -> nano-rust 0.2.7.
    let mut pkgs: Vec<(&str, &str, &str)> = Vec::new();
    for p in bundled.iter().filter(|p| p.starts_with(PKG_DIR) && p.ends_with(".pkg")) {
        let stem = &p[PKG_DIR.len()..p.len() - ".pkg".len()];
        match stem.rsplit_once('-') {
            Some((n, v)) if !n.is_empty() && !v.is_empty() && !stem.contains('/') => pkgs.push((p, n, v)),
            _ => return Err(format!("{}: not <name>-<version>.pkg", p)),
        }
    }
    if !pkgs.is_empty() && !bundled.iter().any(|p| p == PKG_TOOL) {
        return Err(format!("the bundle has packages but no {}", PKG_TOOL));
    }
    // All argv and env first: nothing is built between spawns.
    let env = pkg_env()?;
    let tool = prefix.join(PKG_TOOL);
    let mut cmds = Vec::with_capacity(pkgs.len());
    for (p, _, _) in &pkgs {
        let mut c = Command::new(tool.clone());
        c.argv = vec![
            cs(b"pseudobsd-pkg")?,
            cs(b"install")?,
            cs(b"--prefix")?,
            cs(root.as_os_str().as_bytes())?,
            cs(b"--db-dir")?,
            cs(PKG_DB.as_bytes())?,
            cs(prefix.join(p).as_os_str().as_bytes())?,
        ];
        c.env = env.clone();
        c.cwd = Some(prefix.to_path_buf());
        cmds.push(c);
    }
    let log_path = prefix.join(PKGS_LOG);
    let mut logf = open_log(&log_path)?;
    let db = root.join(PKG_DB.trim_start_matches('/'));
    let deadline = Instant::now() + timeout;
    let mut done = Vec::with_capacity(pkgs.len());
    for (c, (p, name, ver)) in cmds.iter().zip(&pkgs) {
        let header = format!("== pkg install {}", p);
        let _ = writeln!(logf, "{}", header);
        let res = run_pkg(c, logf.as_raw_fd(), deadline, timeout, "install", ctl).and_then(|()| {
            let m = db.join(name).join("+MANIFEST");
            // pkg writes the manifest as compact JSON (pkg `6b7f5b8`); the name and the version.
            let has = |s: &str| {
                s.contains(&format!("\"name\":\"{}\"", name)) && s.contains(&format!("\"version\":\"{}\"", ver))
            };
            match fs::read_to_string(&m) {
                Ok(s) if has(&s) => {}
                Ok(_) => return Err(format!("pkg exited 0 but {} does not name {} {}", m.display(), name, ver)),
                Err(e) => return Err(format!("pkg exited 0 but {}: {}", m.display(), e)),
            }
            // #257.13: the manifest may be an earlier run's (a kill after pkg's database swap, then
            // a crash on this retry also reads as exit 0), so this run's own success line is
            // required too: pkg prints `<name> <version> installed` (pkg `6b7f5b8` src/main.rs,
            // `... installed (replaced <v>)` on a reinstall) after this run's header.
            let want = format!("{} {} installed", name, ver);
            let s = fs::read(&log_path).map_err(|e| format!("pkg exited 0 but {}: {}", log_path.display(), e))?;
            let s = String::from_utf8_lossy(&s);
            let mut run = s.lines().skip_while(|l| *l != header).skip(1).take_while(|l| !l.starts_with("== "));
            if run.any(|l| l == want || l.starts_with(&format!("{} (replaced ", want))) {
                Ok(())
            } else {
                Err(format!("pkg exited 0 but its {:?} line is not in the log (a crash also reads as exit 0)", want))
            }
        });
        if let Err(e) = res {
            return Err(format!("pkg install {}: {} (log {}: {})", p, e, log_path.display(), last_line(&log_path)));
        }
        done.push(format!("{} {}", name, ver));
    }
    write_marker(prefix, PKGS_MARKER, hash, pkgs.len())?;
    Ok(PkgOutcome::Installed(done))
}

fn cs(b: &[u8]) -> Result<CString, String> {
    CString::new(b).map_err(|_| "a NUL byte in a pkg argument".to_string())
}

/// pkg's environment (init's child `PATH` and `HOME`).
fn pkg_env() -> Result<Vec<CString>, String> {
    Ok(vec![
        cs(format!("PATH={}", crate::exec::CHILD_PATH).as_bytes())?,
        cs(format!("HOME={}", crate::exec::CHILD_HOME).as_bytes())?,
    ])
}

/// [`PKGS_LOG`], truncated: pkg's stdout and stderr of this run.
fn open_log(log_path: &Path) -> Result<fs::File, String> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(log_path)
        .map_err(|e| format!("open {}: {}", log_path.display(), e))
}

/// #257.17: the read-only spawn of the bundled pkg by a test-prefix init, as [`install_packages`]
/// runs `install` (argv and env built first, the spawn library, stdout and stderr to [`PKGS_LOG`],
/// `timeout`, [`PKG_PROBE_TIMEOUT`] from init). #257.18: the command is `help`, and `Ok` only for
/// exit 0 AND [`PKG_PROBE_MARK`] as a whole line after [`PKG_PROBE_HEADER`] in the log (the
/// positive signal; a crash reaches init as `exited 0` on the console).
fn probe_pkg(prefix: &Path, timeout: Duration, ctl: &PkgCtl) -> Result<(), String> {
    let mut c = Command::new(prefix.join(PKG_TOOL));
    c.argv = vec![cs(b"pseudobsd-pkg")?, cs(b"help")?];
    c.env = pkg_env()?;
    c.cwd = Some(prefix.to_path_buf());
    let log_path = prefix.join(PKGS_LOG);
    let mut logf = open_log(&log_path)?;
    let _ = writeln!(logf, "{}", PKG_PROBE_HEADER);
    run_pkg(&c, logf.as_raw_fd(), Instant::now() + timeout, timeout, "help", ctl)
        .and_then(|()| {
            let s = fs::read(&log_path).map_err(|e| format!("pkg exited 0 but {}: {}", log_path.display(), e))?;
            let s = String::from_utf8_lossy(&s);
            let mut lines = s.lines().skip_while(|l| *l != PKG_PROBE_HEADER).skip(1);
            if lines.any(|l| l == PKG_PROBE_MARK) {
                Ok(())
            } else {
                Err(format!("pkg exited 0 but its {:?} line is not in the log (a crash also reads as exit 0)", PKG_PROBE_MARK))
            }
        })
        .map_err(|e| format!("{} (log {}: {})", e, log_path.display(), last_line(&log_path)))
}

/// init's klog line(s) for [`install_packages`]'s result; `h` is the bundle hash's first 12 hex.
/// Every outcome, an error included, is followed by psshd's start (the install fails open).
pub fn pkg_klog_lines(h: &str, r: &Result<PkgOutcome, String>) -> Vec<String> {
    match r {
        Ok(PkgOutcome::UpToDate) => vec![format!("init: bundle {} packages already installed", h)],
        Ok(PkgOutcome::Installed(names)) => {
            vec![format!("init: bundle {} packages installed: {}", h, names.join(", "))]
        }
        Ok(PkgOutcome::Skipped { why, probe }) => {
            let mut v = vec![format!("init: bundle {} packages not installed: {}", h, why)];
            match probe {
                Some(Ok(())) => v.push(format!(
                    "init: bundle {} bundled pkg spawn (read-only help, test prefix): exit 0, usage line in the log, ok",
                    h
                )),
                Some(Err(e)) => v.push(format!(
                    "init: bundle {} bundled pkg spawn (read-only help, test prefix) FAILED, psshd starts anyway: {}",
                    h, e
                )),
                None => {}
            }
            v
        }
        Err(e) => vec![format!("init: BUNDLE PACKAGE INSTALL FAILED, psshd starts anyway (next start retries): {}", e)],
    }
}

/// #257.18: what [`PkgJob::kill`] shares with [`run_pkg`]: the pid of the pkg child running now (0:
/// none) and whether init asked to stop. One lock covers both and every reap, so a kill never hits a
/// pid that was already reaped (and could be reused), and a stop asked between two packages, or
/// between a spawn and its pid's store, still stops the work.
#[derive(Default)]
pub struct PkgCtl {
    state: std::sync::Mutex<(libc::pid_t, bool)>,
}

impl PkgCtl {
    fn lock(&self) -> std::sync::MutexGuard<'_, (libc::pid_t, bool)> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The error of a pkg run that init stopped ([`PkgJob::kill`]).
const CANCELLED: &str = "stopped: init is exiting";

/// Run one pkg to its end, its stdout and stderr on `out`. Killed (SIGKILL) at `deadline`, the end
/// of the whole install's (or the probe's) `timeout`; `what` names it in that error.
/// The wait polls every 100 ms and treats a pid gone from the kernel as a crash, as init's psshd
/// wait does (`supervise.rs` `run_once`, #51: a Syscore-reaped child never reaches `waitpid`).
/// #257.18: the child's pid is in `ctl` from its spawn until it is reaped or gone, each poll runs
/// under `ctl`'s lock, and a stop asked in `ctl` refuses the spawn or kills the child.
fn run_pkg(
    cmd: &Command,
    out: libc::c_int,
    deadline: Instant,
    timeout: Duration,
    what: &str,
    ctl: &PkgCtl,
) -> Result<(), String> {
    if ctl.lock().1 {
        return Err(CANCELLED.into());
    }
    let stdio = Stdio { stdin: StdioFd::Null, stdout: StdioFd::Fd(out), stderr: StdioFd::Fd(out) };
    let mut child = process::spawn(cmd, stdio).map_err(|e| format!("spawn failed ({})", e))?;
    let pid = child.pid();
    // Kill and reap this child with its pid out of `ctl` (so `PkgJob::kill` cannot signal it after).
    let stop = |child: &mut process::Child, g: &mut (libc::pid_t, bool)| {
        g.0 = 0;
        let _ = child.kill(libc::SIGKILL);
        let _ = child.wait_timeout(Duration::from_secs(1));
    };
    {
        let mut g = ctl.lock();
        if g.1 {
            stop(&mut child, &mut g);
            return Err(format!("pid={} {}", pid, CANCELLED));
        }
        g.0 = pid;
    }
    loop {
        let mut g = ctl.lock();
        match child.wait_timeout(Duration::ZERO) {
            Ok(Some(st)) => {
                g.0 = 0;
                return match st {
                    ExitStatus::Exited(0) => Ok(()),
                    st => Err(format!("pid={} {}", pid, crate::supervise::describe(st))),
                };
            }
            Ok(None) => {
                if g.1 {
                    stop(&mut child, &mut g);
                    return Err(format!("pid={} {}", pid, CANCELLED));
                }
                if Instant::now() >= deadline {
                    stop(&mut child, &mut g);
                    return Err(format!("pid={} still running at the {} s {} limit, killed", pid, timeout.as_secs(), what));
                }
                // SAFETY: kill with signal 0 only checks that the pid exists.
                if unsafe { libc::kill(pid, 0) } != 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    g.0 = 0;
                    return Err(format!("pid={} {}", pid, crate::supervise::describe(ExitStatus::Crashed)));
                }
            }
            Err(e) => {
                stop(&mut child, &mut g);
                return Err(format!("pid={} wait failed ({}), killed", pid, e));
            }
        }
        drop(g);
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// #257.18: the package work running on its own thread ([`start_packages`]).
pub struct PkgJob {
    // Read only by the test-only `is_finished` / `join`: init never joins (a hung pkg must not
    // hold its exit), it only keeps the handle for the thread's life.
    #[cfg_attr(not(test), allow(dead_code))]
    thread: std::thread::JoinHandle<()>,
    ctl: Arc<PkgCtl>,
}

impl PkgJob {
    /// Stop the package work: no further pkg is spawned, and the one running now (if any) is
    /// SIGKILLed; its pid. init calls this before it exits (a supervise give-up), so no pkg outlives
    /// it and races the next init's install. Under `PkgCtl`'s lock: the pid is never one already
    /// reaped, and a pkg spawned meanwhile sees the stop when it stores its pid and kills itself.
    pub fn kill(&self) -> Option<libc::pid_t> {
        let mut g = self.ctl.lock();
        g.1 = true;
        let pid = g.0;
        if pid <= 0 {
            return None;
        }
        // SAFETY: a signal to a child this process spawned and has not reaped: `run_pkg` reaps
        // only under this lock and clears the pid in the same critical section.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        Some(pid)
    }

    /// Has the work (install or probe, and its klog lines) ended? (Tests only.)
    #[cfg(test)]
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Wait for the work to end (tests only: init never joins, a hung pkg must not hold its exit).
    #[cfg(test)]
    pub fn join(self) {
        let _ = self.thread.join();
    }
}

/// #257.18: run [`install_packages`] and log [`pkg_klog_lines`] on a thread of its own, so init
/// supervises psshd meanwhile (a pkg is limited by [`PKG_TIMEOUT`], 300 s, and psshd must not wait
/// for it: maintainer accepted 2026-12-15 07:24 PST, installer-257.md "257.18"). Everything the
/// thread uses is owned; `log` gets every line (init: klog). The spawn library serializes spawns
/// (its spawn lock) and each waiter reaps only its own pid, so this thread and the supervise loop
/// do not interfere. `None` when the thread cannot be started: logged, nothing installed, no marker
/// (the next start retries); psshd is unaffected either way.
pub fn start_packages(
    prefix: PathBuf,
    root: PathBuf,
    hash: String,
    bundled: Vec<String>,
    timeout: Duration,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) -> Option<PkgJob> {
    let ctl = Arc::new(PkgCtl::default());
    let c2 = Arc::clone(&ctl);
    let h = hash.get(..12).unwrap_or(&hash).to_string();
    let h2 = h.clone();
    let log2 = Arc::clone(&log);
    let res = std::thread::Builder::new().name("pkg".into()).spawn(move || {
        let log = log2;
        log(&format!("init: bundle {} packages: started beside psshd (psshd does not wait)", h2));
        let r = install_packages_tracked(&prefix, &root, &hash, &bundled, timeout, &c2);
        for l in pkg_klog_lines(&h2, &r) {
            log(&l);
        }
    });
    match res {
        Ok(thread) => Some(PkgJob { thread, ctl }),
        Err(e) => {
            log(&format!(
                "init: BUNDLE PACKAGE INSTALL FAILED, psshd starts anyway (next start retries): bundle {} thread not started: {}",
                h, e
            ));
            None
        }
    }
}

/// The last non-empty line of `p` (at most 200 bytes of it), for the klog line of a failure.
fn last_line(p: &Path) -> String {
    let s = fs::read(p).unwrap_or_default();
    let s = String::from_utf8_lossy(&s);
    let l = s.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("(empty)");
    l.chars().take(200).collect()
}

/// #257.20: the directory of psshd's credentials, relative to the prefix (psshd's
/// `config::DEFAULT_ETC_DIR`; a `state_dir` set in `pseudobsd.conf` is not followed here).
pub const PSSHD_ETC: &str = "etc/psshd";
/// #257.20: the password file's name in [`PSSHD_ETC`] (`config::Settings::password_path`).
pub const PASSWORD_NAME: &str = "password";
/// #257.20: `authorized_keys` in [`PSSHD_ETC`] (`config::Settings::authorized_keys_path`).
pub const AUTHORIZED_KEYS_NAME: &str = "authorized_keys";
/// #257.20: the user a generated first-login password names. A copy of
/// `src/platform/credentials.rs` `FIRST_LOGIN_USER` (that module is private to psshd; a host test
/// checks the two are equal).
pub const FIRST_LOGIN_USER: &str = "psbsd";
/// #257.20: the most of the password file read to find its user name (one short line).
const PASSWORD_READ_CAP: u64 = 4096;

/// What [`reset_pending_password`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordReset {
    /// No first-login marker: nothing under `etc/psshd/` was touched.
    NoMarker,
    /// The marker stands but there is no password file (psshd generates one anyway).
    NoPassword,
    /// The marker stands and the password file names another user: kept.
    OtherUser,
    /// The marker stands but `authorized_keys` holds a key: psshd would not generate a new
    /// password, so the file is kept (removing it would stop psshd starting at all).
    KeysPresent,
    /// The `psbsd` password file was removed; psshd generates and shows a new one.
    Removed,
}

/// #257.20 (decision 16): a first-login password lost before the first login is regenerated on
/// the next send of a bundled init. While psshd's first-login marker (`first_login::MARKER_NAME`)
/// stands in `PREFIX/etc/psshd/`, remove `etc/psshd/password` when its line still names
/// [`FIRST_LOGIN_USER`] and `authorized_keys` holds no key line, so psshd (started after this)
/// generates a new password and shows it. With no marker nothing is touched (not even read).
/// A symlinked `etc/psshd` or password file is refused (`Err`, nothing removed): only a regular
/// file is read (`O_NOFOLLOW`) and unlinked. Never reads past the user name into a log: the
/// caller logs the outcome only.
pub fn reset_pending_password(prefix: &Path) -> Result<PasswordReset, String> {
    let etc = prefix.join(PSSHD_ETC);
    let marker = etc.join(crate::first_login::MARKER_NAME);
    // Present the way psshd's `first_login::decide` counts it: anything at the path, unfollowed.
    match fs::symlink_metadata(&marker) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PasswordReset::NoMarker),
        Err(e) => return Err(format!("stat {}: {}", marker.display(), e)),
    }
    match fs::symlink_metadata(&etc) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => return Err(format!("refused: {} is not a directory (a symlink?)", etc.display())),
        Err(e) => return Err(format!("stat {}: {}", etc.display(), e)),
    }
    let pw = etc.join(PASSWORD_NAME);
    match fs::symlink_metadata(&pw) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(format!("refused: {} is a symlink", pw.display()))
        }
        Ok(m) if !m.file_type().is_file() => {
            return Err(format!("refused: {} is not a regular file", pw.display()))
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(PasswordReset::NoPassword),
        Err(e) => return Err(format!("stat {}: {}", pw.display(), e)),
    }
    // O_NOFOLLOW: a symlink swapped in after the lstat fails the open (ELOOP; EMLINK on FreeBSD).
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&pw)
        .map_err(|e| format!("open {}: {}", pw.display(), e))?;
    let m = f.metadata().map_err(|e| format!("stat {}: {}", pw.display(), e))?;
    if !m.file_type().is_file() {
        return Err(format!("refused: {} is not a regular file", pw.display()));
    }
    let mut head = Vec::new();
    f.take(PASSWORD_READ_CAP)
        .read_to_end(&mut head)
        .map_err(|e| format!("read {}: {}", pw.display(), e))?;
    // `user:password`, split on the first ':' as psshd's `load_credentials_from` does.
    let user = head.split(|&b| b == b':').next().filter(|_| head.contains(&b':'));
    let names_psbsd = user == Some(FIRST_LOGIN_USER.as_bytes());
    // Wipe the copy: it holds the password.
    head.iter_mut().for_each(|b| *b = 0);
    if !names_psbsd {
        return Ok(PasswordReset::OtherUser);
    }
    if !authorized_keys_absent(&etc.join(AUTHORIZED_KEYS_NAME)) {
        return Ok(PasswordReset::KeysPresent);
    }
    // unlink never follows a symlink: a swap after the open removes the link, not its target.
    fs::remove_file(&pw).map_err(|e| format!("remove {}: {}", pw.display(), e))?;
    let _ = sync_dir(&etc);
    Ok(PasswordReset::Removed)
}

/// #257.20: psshd's `credentials::authorized_keys_absent`, copied (that module is private to
/// psshd): true when `path` is missing or every line is blank or a `#` comment; any other read
/// error counts as present.
fn authorized_keys_absent(path: &Path) -> bool {
    match fs::read(path) {
        Ok(bytes) => bytes.split(|&b| b == b'\n').all(|line| {
            let t = line.trim_ascii();
            t.is_empty() || t.starts_with(b"#")
        }),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// The `bundle=` value of the marker file at `version`, if any.
pub fn installed_hash(version: &Path) -> Option<String> {
    let s = fs::read_to_string(version).ok()?;
    s.lines().find_map(|l| l.strip_prefix(BUNDLE_KEY)).map(|v| v.trim().to_string())
}

/// Read the format line and every `file` line up to `end`; returns the entries and the hex
/// sha256 of the manifest bytes.
pub fn read_manifest(r: &mut impl BufRead) -> Result<(Vec<Entry>, String), String> {
    let mut h = Sha256::new();
    let mut total: u64 = 0;
    let mut line = Vec::new();
    let mut next = |r: &mut dyn BufRead, line: &mut Vec<u8>| -> Result<(), String> {
        line.clear();
        let n = r
            .take(MAX_LINE)
            .read_until(b'\n', line)
            .map_err(|e| format!("decode manifest: {}", e))?;
        if n == 0 || line.last() != Some(&b'\n') {
            return Err("manifest cut short or a line too long".into());
        }
        total += n as u64;
        if total > MAX_MANIFEST_BYTES {
            return Err("manifest too long".into());
        }
        h.update(&line[..]);
        Ok(())
    };
    next(r, &mut line)?;
    if line != FORMAT_LINE {
        return Err(format!("not a pseudobsd-bundle 1 archive (starts {:?})", String::from_utf8_lossy(&line)));
    }
    let mut entries: Vec<Entry> = Vec::new();
    loop {
        next(r, &mut line)?;
        if line == b"end\n" {
            break;
        }
        if entries.len() >= MAX_FILES {
            return Err("too many files in the manifest".into());
        }
        let e = parse_line(&line)?;
        if let Some(prev) = entries.last() {
            if prev.path.as_bytes() >= e.path.as_bytes() {
                return Err(format!("manifest not sorted or a path twice: {}", e.path));
            }
        }
        entries.push(e);
    }
    drop(next);
    Ok((entries, hex(&h.finalize())))
}

/// Parse one `file <mode> <size> <sha256> <path>\n` line.
pub fn parse_line(line: &[u8]) -> Result<Entry, String> {
    let s = std::str::from_utf8(line).map_err(|_| "manifest line is not UTF-8".to_string())?;
    let bad = || format!("bad manifest line {:?}", s.trim_end());
    let s = s.strip_suffix('\n').ok_or_else(bad)?;
    let f: Vec<&str> = s.split(' ').collect();
    if f.len() != 5 || f[0] != "file" {
        return Err(bad());
    }
    if f[1].len() != 4 || !f[1].bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(bad());
    }
    let mode = u32::from_str_radix(f[1], 8).map_err(|_| bad())?;
    if mode & !0o777 != 0 {
        return Err(format!("mode {} not allowed (no setuid, setgid or sticky): {}", f[1], f[4]));
    }
    if f[2].is_empty() || !f[2].bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let size: u64 = f[2].parse().map_err(|_| bad())?;
    let sha256 = parse_hex32(f[3]).ok_or_else(bad)?;
    check_path(f[4])?;
    Ok(Entry { mode, size, sha256, path: f[4].to_string() })
}

/// A manifest path: relative, no empty, `.` or `..` component, no whitespace or control byte,
/// not a marker or the package log, not the single-instance lock and not a temp name.
pub fn check_path(p: &str) -> Result<(), String> {
    let ok = !p.is_empty()
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && p.bytes().all(|b| b > b' ' && b != 0x7f)
        && p != MARKER
        && p != PKGS_MARKER
        && p != PKGS_LOG
        && p != LOCK
        && !p.ends_with(TMP_SUFFIX);
    if ok {
        Ok(())
    } else {
        Err(format!("manifest path refused: {:?}", p))
    }
}

fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(b[2 * i])? << 4 | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// Read past one body without writing it; a short body is an error.
fn skip_body(r: &mut impl Read, e: &Entry) -> Result<(), String> {
    let n = io::copy(&mut (&mut *r).take(e.size), &mut io::sink()).map_err(|err| format!("decode {}: {}", e.path, err))?;
    if n != e.size {
        return Err(format!("archive cut short in {} ({} of {} bytes)", e.path, n, e.size));
    }
    Ok(())
}

/// sha256 of a file on disk.
fn hash_file(p: &Path, buf: &mut [u8]) -> io::Result<([u8; 32], u64)> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut n: u64 = 0;
    loop {
        let k = f.read(buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((h.finalize().into(), n))
}

/// Whether `p` is a regular file with the entry's size and sha256.
fn file_matches(p: &Path, e: &Entry, buf: &mut [u8]) -> bool {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_file() && m.len() == e.size => {}
        _ => return false,
    }
    matches!(hash_file(p, buf), Ok((h, n)) if h == e.sha256 && n == e.size)
}

fn tmp_path(target: &Path) -> PathBuf {
    let mut s = target.as_os_str().to_os_string();
    s.push(TMP_SUFFIX);
    PathBuf::from(s)
}

/// Write one body to its temp name, check it from disk, rename it into place.
fn write_one(r: &mut impl Read, target: &Path, e: &Entry, buf: &mut [u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(parent)
            .map_err(|err| format!("create {}: {}", parent.display(), err))?;
    }
    let tmp = tmp_path(target);
    let res = (|| -> Result<(), String> {
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|err| format!("create {}: {}", tmp.display(), err))?;
        let n = io::copy(&mut (&mut *r).take(e.size), &mut f).map_err(|err| format!("write {}: {}", e.path, err))?;
        if n != e.size {
            return Err(format!("archive cut short in {} ({} of {} bytes)", e.path, n, e.size));
        }
        f.flush().map_err(|err| format!("write {}: {}", e.path, err))?;
        f.set_permissions(fs::Permissions::from_mode(e.mode))
            .map_err(|err| format!("chmod {}: {}", tmp.display(), err))?;
        f.sync_all().map_err(|err| format!("sync {}: {}", tmp.display(), err))?;
        drop(f);
        let (h, k) = hash_file(&tmp, buf).map_err(|err| format!("read back {}: {}", tmp.display(), err))?;
        if h != e.sha256 || k != e.size {
            return Err(format!("sha256 mismatch for {} (read back {}, manifest {})", e.path, hex(&h), hex(&e.sha256)));
        }
        fs::rename(&tmp, target).map_err(|err| format!("rename {} -> {}: {}", tmp.display(), target.display(), err))
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// fsync a directory, so the renames in it are on disk.
fn sync_dir(d: &Path) -> Result<(), String> {
    fs::File::open(d).and_then(|f| f.sync_all()).map_err(|e| format!("sync {}: {}", d.display(), e))
}

/// A marker (`rel`: [`MARKER`] or [`PKGS_MARKER`]), by temp + rename, synced (the file, then its
/// directory).
fn write_marker(prefix: &Path, rel: &str, hash: &str, files: usize) -> Result<(), String> {
    let version = prefix.join(rel);
    let tmp = tmp_path(&version);
    let body = format!("{}{}\nfiles={}\n", BUNDLE_KEY, hash, files);
    let res = (|| -> io::Result<()> {
        if let Some(d) = version.parent() {
            fs::DirBuilder::new().recursive(true).mode(0o755).create(d)?;
        }
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &version)?;
        match version.parent() {
            Some(d) => fs::File::open(d)?.sync_all(),
            None => Ok(()),
        }
    })();
    if let Err(e) = res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("write {}: {}", version.display(), e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    /// An archive (decompressed) of `files` = (mode, path, body).
    fn archive(files: &[(u32, &str, &[u8])]) -> (Vec<u8>, String) {
        let mut m = Vec::new();
        m.extend_from_slice(FORMAT_LINE);
        for (mode, p, b) in files {
            m.extend_from_slice(format!("file {:04o} {} {} {}\n", mode, b.len(), hex(&sha(b)), p).as_bytes());
        }
        m.extend_from_slice(b"end\n");
        let hash = hex(&sha(&m));
        for (_, _, b) in files {
            m.extend_from_slice(b);
        }
        (m, hash)
    }

    fn sample() -> Vec<(u32, &'static str, &'static [u8])> {
        vec![
            (0o755, "bin/psshd", b"psshd-elf-bytes"),
            (0o755, "bin/sh", b"sh-elf"),
            (0o644, "etc/commands.d/ls", b"coreutils\n"),
            (0o644, "etc/profile", b"PATH=/data/pseudobsd/bin\n"),
            (0o600, "etc/psshd/pseudobsd.conf", b"port = 22\n"),
            (0o644, "var/bundle/nano.pkg", b"nano-package"),
        ]
    }

    fn temp_prefix(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("init-unpack-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    fn run(a: &[u8], p: &Path) -> (Result<Outcome, String>, Vec<String>) {
        let mut lines = Vec::new();
        let r = unpack(a, p, &mut |s: &str| lines.push(s.to_string()));
        (r, lines)
    }

    /// (path, bytes, mode, mtime) of every file under `p`, sorted.
    fn snapshot(p: &Path) -> Vec<(String, Vec<u8>, u32, std::time::SystemTime)> {
        let mut out = Vec::new();
        let mut stack = vec![p.to_path_buf()];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap() {
                let e = e.unwrap();
                let m = fs::symlink_metadata(e.path()).unwrap();
                if m.is_dir() {
                    stack.push(e.path());
                } else {
                    let rel = e.path().strip_prefix(p).unwrap().display().to_string();
                    out.push((rel, fs::read(e.path()).unwrap(), m.permissions().mode() & 0o7777, m.modified().unwrap()));
                }
            }
        }
        out.sort();
        out
    }

    fn tmp_leftovers(p: &Path) -> Vec<String> {
        snapshot(p).into_iter().map(|s| s.0).filter(|n| n.ends_with(TMP_SUFFIX)).collect()
    }

    #[test]
    fn fresh_unpack_writes_every_file_with_its_mode_and_version_last() {
        let p = temp_prefix("fresh");
        let files = sample();
        let (a, hash) = archive(&files);
        let (r, _) = run(&a, &p);
        assert_eq!(r, Ok(Outcome::Unpacked { hash: hash.clone(), written: 6, same: 0, kept: 0 }));
        for (m, path, body) in &files {
            assert_eq!(fs::read(p.join(path)).unwrap(), *body, "{}", path);
            assert_eq!(mode(&p.join(path)), *m, "{}", path);
        }
        assert_eq!(mode(&p.join("etc/psshd")), 0o700);
        assert_eq!(installed_hash(&p.join(MARKER)).as_deref(), Some(hash.as_str()));
        assert_eq!(fs::read_to_string(p.join(MARKER)).unwrap(), format!("bundle={}\nfiles=6\n", hash));
        assert!(tmp_leftovers(&p).is_empty());
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn rerun_with_the_same_bundle_changes_nothing() {
        let p = temp_prefix("rerun");
        let (a, hash) = archive(&sample());
        assert!(matches!(run(&a, &p).0, Ok(Outcome::Unpacked { .. })));
        let before = snapshot(&p);
        std::thread::sleep(std::time::Duration::from_millis(20));
        // Only the manifest is read: an archive with its bodies cut off still says up to date.
        let cut = &a[..a.len() - 3];
        assert_eq!(run(cut, &p).0, Ok(Outcome::UpToDate { hash: hash.clone() }));
        assert_eq!(run(&a, &p).0, Ok(Outcome::UpToDate { hash }));
        assert_eq!(snapshot(&p), before);
        let _ = fs::remove_dir_all(&p);
    }

    /// A reader that fails after `n` bytes, as a run killed part way.
    struct Cut<'a> {
        data: &'a [u8],
        left: usize,
    }
    impl Read for Cut<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Err(io::Error::other("interrupted"));
            }
            let k = buf.len().min(self.left).min(self.data.len());
            buf[..k].copy_from_slice(&self.data[..k]);
            self.data = &self.data[k..];
            self.left -= k;
            Ok(k)
        }
    }

    #[test]
    fn an_interrupted_unpack_is_finished_by_the_next_run() {
        let p = temp_prefix("interrupt");
        let files = sample();
        let (a, hash) = archive(&files);
        // Cut inside the fourth body (etc/profile): three files in place, no marker.
        let manifest_len = a.len() - files.iter().map(|f| f.2.len()).sum::<usize>();
        let cut_at = manifest_len + files[..3].iter().map(|f| f.2.len()).sum::<usize>() + 4;
        let r = unpack(Cut { data: &a, left: cut_at }, &p, &mut |_: &str| {});
        assert!(r.as_ref().unwrap_err().contains("etc/profile"), "{:?}", r);
        assert!(!p.join(MARKER).exists(), "marker written by a cut-short run");
        assert!(!p.join("etc/profile").exists(), "a partial file was renamed into place");
        assert!(tmp_leftovers(&p).is_empty(), "{:?}", tmp_leftovers(&p));
        assert_eq!(fs::read(p.join("bin/psshd")).unwrap(), files[0].2);
        // A temp file left by a run killed hard is replaced, not trusted.
        fs::write(p.join("etc/profile.unpack-tmp"), b"junk").unwrap();
        let (r, _) = run(&a, &p);
        assert_eq!(r, Ok(Outcome::Unpacked { hash, written: 3, same: 3, kept: 0 }));
        for (m, path, body) in &files {
            assert_eq!(fs::read(p.join(path)).unwrap(), *body, "{}", path);
            assert_eq!(mode(&p.join(path)), *m, "{}", path);
        }
        assert!(tmp_leftovers(&p).is_empty());
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn existing_password_keys_and_settings_are_never_overwritten() {
        let p = temp_prefix("keep");
        fs::create_dir_all(p.join("etc/psshd")).unwrap();
        fs::write(p.join("etc/psshd/password"), b"psbsd:$secret\n").unwrap();
        fs::set_permissions(p.join("etc/psshd/password"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(p.join("etc/psshd/authorized_keys"), b"ssh-ed25519 AAAA mine\n").unwrap();
        fs::write(p.join("etc/psshd/pseudobsd.conf"), b"port = 2022\n").unwrap();
        fs::set_permissions(p.join("etc/psshd/pseudobsd.conf"), fs::Permissions::from_mode(0o640)).unwrap();
        // A bundle that (wrongly) carries a password and authorized_keys too.
        let mut files = sample();
        files.push((0o600, "etc/psshd/authorized_keys", b"ssh-ed25519 BBBB other\n"));
        files.push((0o600, "etc/psshd/password", b"psbsd:$other\n"));
        files.sort_by(|a, b| a.1.cmp(b.1));
        let (a, hash) = archive(&files);
        let (r, lines) = run(&a, &p);
        assert_eq!(r, Ok(Outcome::Unpacked { hash: hash.clone(), written: 5, same: 0, kept: 3 }));
        assert_eq!(fs::read(p.join("etc/psshd/password")).unwrap(), b"psbsd:$secret\n");
        assert_eq!(fs::read(p.join("etc/psshd/authorized_keys")).unwrap(), b"ssh-ed25519 AAAA mine\n");
        assert_eq!(fs::read(p.join("etc/psshd/pseudobsd.conf")).unwrap(), b"port = 2022\n");
        assert_eq!(mode(&p.join("etc/psshd/pseudobsd.conf")), 0o640);
        assert_eq!(lines.len(), 3, "{:?}", lines);
        assert!(lines[0].contains("etc/psshd/authorized_keys"), "{:?}", lines);
        // A newer bundle (other hash) keeps them too.
        files[0].2 = b"psshd-elf-v2";
        let (a2, hash2) = archive(&files);
        assert_ne!(hash, hash2);
        let (r, _) = run(&a2, &p);
        assert_eq!(r, Ok(Outcome::Unpacked { hash: hash2, written: 1, same: 4, kept: 3 }));
        assert_eq!(fs::read(p.join("etc/psshd/password")).unwrap(), b"psbsd:$secret\n");
        assert_eq!(fs::read(p.join("bin/psshd")).unwrap(), b"psshd-elf-v2");
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn a_body_that_does_not_match_its_sha256_is_never_renamed_into_place() {
        let p = temp_prefix("mismatch");
        fs::create_dir_all(p.join("bin")).unwrap();
        fs::write(p.join("bin/sh"), b"old-sh").unwrap();
        let files = sample();
        let (mut a, _) = archive(&files);
        // Flip one byte of bin/sh's body (the second body): same size, other sha256.
        let manifest_len = a.len() - files.iter().map(|f| f.2.len()).sum::<usize>();
        a[manifest_len + files[0].2.len()] ^= 0x01;
        let (r, _) = run(&a, &p);
        let e = r.unwrap_err();
        assert!(e.contains("sha256 mismatch for bin/sh"), "{}", e);
        assert_eq!(fs::read(p.join("bin/sh")).unwrap(), b"old-sh");
        assert!(!p.join(MARKER).exists());
        assert!(tmp_leftovers(&p).is_empty());
        assert!(!p.join("etc/profile").exists(), "the unpack went on after a mismatch");
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn an_old_marker_is_removed_first() {
        let p = temp_prefix("oldmarker");
        fs::create_dir_all(p.join("var")).unwrap();
        fs::write(p.join(MARKER), b"bundle=00\nfiles=1\n").unwrap();
        let (a, hash) = archive(&sample());
        let r = unpack(Cut { data: &a, left: a.len() - 2 }, &p, &mut |_: &str| {});
        assert!(r.is_err());
        assert!(!p.join(MARKER).exists(), "an old marker survived a failed unpack");
        assert!(matches!(run(&a, &p).0, Ok(Outcome::Unpacked { .. })));
        assert_eq!(installed_hash(&p.join(MARKER)), Some(hash));
        let _ = fs::remove_dir_all(&p);
    }

    /// #257.18: a bundled init over an operator install: the unpack rewrites `bin/` with the
    /// bundle's ELFs, so the operator's `VERSION` (their ELF sha256s) is removed before the first
    /// write; an unpack that writes nothing (every file already the bundle's) leaves it alone.
    #[test]
    fn an_unpack_that_writes_removes_the_operator_version_and_one_that_does_not_keeps_it() {
        let p = temp_prefix("opversion");
        let (a, hash) = archive(&sample());
        // An operator install: its own psshd (different bytes) and its VERSION.
        fs::create_dir_all(p.join("bin")).unwrap();
        fs::write(p.join("bin/psshd"), b"operator-psshd").unwrap();
        fs::write(p.join(OPERATOR_VERSION), b"commit=abc\npsshd.elf-sha256=00\n").unwrap();
        let (r, lines) = run(&a, &p);
        eprintln!("opversion unpack: {:?} {:?}", r, lines);
        assert!(matches!(r, Ok(Outcome::Unpacked { written, .. }) if written > 0), "{:?}", r);
        assert!(!p.join(OPERATOR_VERSION).exists(), "a stale operator VERSION survived the unpack");
        assert_eq!(lines.iter().filter(|l| l.contains("removed VERSION")).count(), 1, "{:?}", lines);
        // The marker gone (as the operator install leaves it), every file already the bundle's,
        // and a VERSION written again: the re-verify writes nothing and keeps VERSION.
        fs::remove_file(p.join(MARKER)).unwrap();
        fs::write(p.join(OPERATOR_VERSION), b"commit=def\n").unwrap();
        let (r, lines) = run(&a, &p);
        assert!(matches!(r, Ok(Outcome::Unpacked { written: 0, .. })), "{:?}", r);
        assert_eq!(fs::read(p.join(OPERATOR_VERSION)).unwrap(), b"commit=def\n");
        assert!(!lines.iter().any(|l| l.contains("removed VERSION")), "{:?}", lines);
        assert_eq!(installed_hash(&p.join(MARKER)), Some(hash));
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn bad_archives_fail_closed_before_writing() {
        let p = temp_prefix("bad");
        let (a, _) = archive(&sample());
        // Not the format.
        let mut b = a.clone();
        b[0] = b'x';
        assert!(run(&b, &p).0.unwrap_err().contains("not a pseudobsd-bundle 1"));
        // Bytes after the last body.
        let mut b = a.clone();
        b.push(b'!');
        assert!(run(&b, &p).0.unwrap_err().contains("bytes after the last file body"));
        assert!(!p.join(MARKER).exists());
        let _ = fs::remove_dir_all(&p);
        // A manifest path that leaves the prefix: nothing written at all.
        let (b, _) = archive(&[(0o644, "../escape", b"x")]);
        assert!(run(&b, &p).0.unwrap_err().contains("path refused"));
        assert!(!p.exists());
        // No end line.
        assert!(run(&a[..30], &p).0.is_err());
        assert!(!p.exists());
    }

    #[test]
    fn empty_files_symlinks_and_file_dir_clashes() {
        let p = temp_prefix("edge");
        fs::create_dir_all(p.join("bin")).unwrap();
        let outside = temp_prefix("edge-outside");
        fs::write(&outside, b"not mine").unwrap();
        std::os::unix::fs::symlink(&outside, p.join("bin/sh")).unwrap();
        let (a, _) = archive(&[(0o755, "bin/empty", b""), (0o755, "bin/sh", b"sh-elf")]);
        assert!(matches!(run(&a, &p).0, Ok(Outcome::Unpacked { written: 2, .. })));
        assert_eq!(fs::read(p.join("bin/empty")).unwrap(), b"");
        // A symlink at a target is replaced by the file; what it pointed at is untouched.
        assert!(fs::symlink_metadata(p.join("bin/sh")).unwrap().file_type().is_file());
        assert_eq!(fs::read(&outside).unwrap(), b"not mine");
        let _ = fs::remove_file(&outside);
        // `a` as a file and `a/b` below it: a clean error, no marker.
        let (a, _) = archive(&[(0o644, "x", b"1"), (0o644, "x/y", b"2")]);
        assert!(run(&a, &p).0.is_err());
        assert!(!p.join(MARKER).exists());
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn a_manifest_cannot_name_the_lock_file() {
        // A rename over it would split the lock (the lock itself: init_lock.rs).
        assert!(check_path(LOCK).is_err());
    }

    #[test]
    fn manifest_lines_and_paths_are_checked() {
        let h = "0".repeat(64);
        assert!(parse_line(format!("file 0755 3 {} bin/sh\n", h).as_bytes()).is_ok());
        for bad in [
            format!("file 0755 3 {} /bin/sh\n", h),
            format!("file 0755 3 {} bin/../sh\n", h),
            format!("file 0755 3 {} bin//sh\n", h),
            format!("file 0755 3 {} ./sh\n", h),
            format!("file 4755 3 {} bin/sh\n", h),
            format!("file 755 3 {} bin/sh\n", h),
            format!("file 0755 -3 {} bin/sh\n", h),
            format!("file 0755 3 {} bin/sh\n", "A".repeat(64)),
            format!("file 0755 3 {} bin/sh x\n", h),
            format!("file 0755 3 {} var/bundle.installed\n", h),
            format!("file 0755 3 {} bin/sh.unpack-tmp\n", h),
            format!("file 0755 3 {} bin/sh", h),
        ] {
            assert!(parse_line(bad.as_bytes()).is_err(), "{:?}", bad);
        }
        // Unsorted or duplicate paths.
        let mut m = FORMAT_LINE.to_vec();
        m.extend_from_slice(format!("file 0644 0 {} b\nfile 0644 0 {} a\nend\n", h, h).as_bytes());
        assert!(read_manifest(&mut &m[..]).unwrap_err().contains("not sorted"));
    }

    // ---- #257.10: package install ----

    /// A stand-in for pkg: logs each call, fails on a file named `fail*`, sleeps or skips the
    /// database entry when a flag file exists, else writes `<root><db>/<name>/+MANIFEST`.
    /// (init gives pkg PATH=<prefix>/bin, so the script sets its own.)
    const FAKE_PKG: &str = r#"#!/bin/sh
PATH=/usr/bin:/bin
if [ "$1" = help ]; then
  echo "$*" >> fake-pkg-help-calls
  [ -e fake-pkg-help-fail ] && { echo "pkg help: refused" >&2; exit 4; }
  [ -e fake-pkg-help-silent ] || printf 'usage: pkg <command> [options]\n\ncommands:\n'
  exit 0
fi
root=$3; db=$5; f=$6; pre="$root/data/pseudobsd"
echo "$f" >> "$pre/fake-pkg-calls"
case "${f##*/}" in fail*) echo "pkg install: refused $f" >&2; exit 3;; esac
[ -e "$pre/fake-pkg-sleep" ] && sleep "$(cat "$pre/fake-pkg-sleep")"
[ -e "$pre/fake-pkg-nodb" ] && exit 0
b=$(basename "$f" .pkg); n=${b%-*}; v=${b##*-}
mkdir -p "$root$db/$n" && printf '{"name":"%s","version":"%s"}' "$n" "$v" > "$root$db/$n/+MANIFEST"
echo "$n $v installed"
"#;

    /// A root with `<root>/data/pseudobsd` as the prefix, the fake pkg as the bundled tool and an
    /// empty file for each bundled package; returns (root, prefix, bundled paths).
    fn fake_pkg_tree(tag: &str, pkgs: &[&str]) -> (PathBuf, PathBuf, Vec<String>) {
        fake_pkg_tree_at(tag, "data/pseudobsd", pkgs)
    }

    /// [`fake_pkg_tree`] with the prefix at `<root>/<rel>`.
    fn fake_pkg_tree_at(tag: &str, rel: &str, pkgs: &[&str]) -> (PathBuf, PathBuf, Vec<String>) {
        let root = temp_prefix(tag);
        let prefix = root.join(rel);
        fs::create_dir_all(prefix.join(PKG_DIR)).unwrap();
        fs::write(prefix.join(PKG_TOOL), FAKE_PKG).unwrap();
        fs::set_permissions(prefix.join(PKG_TOOL), fs::Permissions::from_mode(0o755)).unwrap();
        let mut bundled: Vec<String> = pkgs.iter().map(|n| format!("{}{}", PKG_DIR, n)).collect();
        for b in &bundled {
            fs::write(prefix.join(b), b"pkg").unwrap();
        }
        bundled.push(PKG_TOOL.to_string());
        bundled.sort();
        (root, prefix, bundled)
    }

    fn calls(prefix: &Path) -> usize {
        fs::read_to_string(prefix.join("fake-pkg-calls")).map(|s| s.lines().count()).unwrap_or(0)
    }

    #[test]
    fn packages_install_once_per_bundle_and_the_marker_comes_last() {
        let (root, prefix, bundled) = fake_pkg_tree("pkg-once", &["a-1.0.pkg", "b-tool-2.pkg"]);
        let r = install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT);
        assert_eq!(r, Ok(PkgOutcome::Installed(vec!["a 1.0".into(), "b-tool 2".into()])));
        assert_eq!(calls(&prefix), 2);
        assert_eq!(installed_hash(&prefix.join(PKGS_MARKER)).as_deref(), Some("h1"));
        assert!(fs::read_to_string(prefix.join(PKGS_LOG)).unwrap().contains("b-tool 2 installed"));
        // Same bundle again: pkg is not run.
        assert_eq!(install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT), Ok(PkgOutcome::UpToDate));
        assert_eq!(calls(&prefix), 2);
        // A new bundle installs again (pkg replaces an installed package).
        assert!(matches!(install_packages(&prefix, &root, "h2", &bundled, PKG_TIMEOUT), Ok(PkgOutcome::Installed(_))));
        assert_eq!(calls(&prefix), 4);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_install_writes_no_marker_and_the_next_run_retries() {
        let (root, prefix, bundled) = fake_pkg_tree("pkg-fail", &["a-1.0.pkg", "fail-1.pkg", "z-1.pkg"]);
        let e = install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT).unwrap_err();
        assert!(e.contains("pkg install var/bundle/fail-1.pkg: pid="), "{}", e);
        assert!(e.contains("exited 3"), "{}", e);
        assert!(e.contains("pkg install: refused"), "the log's last line: {}", e);
        assert!(!prefix.join(PKGS_MARKER).exists());
        assert_eq!(calls(&prefix), 2, "stops at the first failure");
        // Fixed (the bad package gone): the next run installs everything and writes the marker.
        let ok: Vec<String> = bundled.into_iter().filter(|p| !p.contains("fail")).collect();
        assert!(matches!(install_packages(&prefix, &root, "h1", &ok, PKG_TIMEOUT), Ok(PkgOutcome::Installed(v)) if v.len() == 2));
        assert_eq!(installed_hash(&prefix.join(PKGS_MARKER)).as_deref(), Some("h1"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn exit_0_without_the_database_entry_is_a_failure() {
        let (root, prefix, bundled) = fake_pkg_tree("pkg-nodb", &["a-1.0.pkg"]);
        fs::write(prefix.join("fake-pkg-nodb"), b"").unwrap();
        let e = install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT).unwrap_err();
        assert!(e.contains("pkg exited 0 but") && e.contains("a/+MANIFEST"), "{}", e);
        assert!(!prefix.join(PKGS_MARKER).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stale_manifest_without_this_runs_installed_line_is_a_failure() {
        // #257.13: an earlier run's database entry is in place (killed before the marker), and
        // this run's pkg exits 0 without installing (as a crash reads on the console).
        let (root, prefix, bundled) = fake_pkg_tree("pkg-stale", &["a-1.0.pkg"]);
        let entry = root.join(PKG_DB.trim_start_matches('/')).join("a");
        fs::create_dir_all(&entry).unwrap();
        fs::write(entry.join("+MANIFEST"), br#"{"name":"a","version":"1.0"}"#).unwrap();
        fs::write(prefix.join("fake-pkg-nodb"), b"").unwrap();
        let e = install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT).unwrap_err();
        assert!(e.contains("\"a 1.0 installed\" line is not in the log"), "{}", e);
        assert!(!prefix.join(PKGS_MARKER).exists());
        // A real run prints the line: the marker is written.
        fs::remove_file(prefix.join("fake-pkg-nodb")).unwrap();
        assert!(matches!(install_packages(&prefix, &root, "h1", &bundled, PKG_TIMEOUT), Ok(PkgOutcome::Installed(_))));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_hung_pkg_is_killed_after_the_timeout() {
        let (root, prefix, bundled) = fake_pkg_tree("pkg-hang", &["a-1.0.pkg"]);
        fs::write(prefix.join("fake-pkg-sleep"), b"30").unwrap();
        let t = Instant::now();
        let e = install_packages(&prefix, &root, "h1", &bundled, Duration::from_secs(1)).unwrap_err();
        assert!(e.contains("still running at the 1 s install limit, killed"), "{}", e);
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        assert!(!prefix.join(PKGS_MARKER).exists());
        let _ = fs::remove_dir_all(&root);
        // The limit is for the whole install, not per package (review of 257.10): three packages
        // of ~1.2 s each under a 2 s limit fail on the second or third, never take 3 x 2 s.
        let (root, prefix, bundled) = fake_pkg_tree("pkg-slow", &["a-1.pkg", "b-1.pkg", "c-1.pkg"]);
        fs::write(prefix.join("fake-pkg-sleep"), b"1.2").unwrap();
        let t = Instant::now();
        let e = install_packages(&prefix, &root, "h1", &bundled, Duration::from_secs(2)).unwrap_err();
        assert!(e.contains("still running at the 2 s install limit, killed"), "{}", e);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(!prefix.join(PKGS_MARKER).exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_prefix_the_packages_do_not_land_in_is_skipped_and_bad_inputs_refused() {
        // A test-prefix init: the packages' /data/pseudobsd paths would land outside its prefix,
        // so no install; #257.17: the bundled pkg is spawned read-only (#257.18: `help`) instead.
        let (root, test_prefix, bundled) = fake_pkg_tree_at("pkg-skip", "data/pseudobsd-test", &["a-1.0.pkg"]);
        let r = install_packages(&test_prefix, &root, "h1", &bundled, PKG_TIMEOUT);
        assert!(
            matches!(r, Ok(PkgOutcome::Skipped { ref why, probe: Some(Ok(())) }) if why.contains("not in this prefix")),
            "{:?}",
            r
        );
        let help = fs::read_to_string(test_prefix.join("fake-pkg-help-calls")).unwrap();
        assert_eq!(help, "help\n");
        assert!(!test_prefix.join("fake-pkg-calls").exists(), "no install run");
        assert!(!test_prefix.join(PKGS_MARKER).exists());
        assert!(!root.join("data/pseudobsd").exists(), "nothing written outside the prefix");
        assert!(fs::read_to_string(test_prefix.join(PKGS_LOG)).unwrap().starts_with("== pkg help (read-only, test prefix)\nusage: pkg <command> [options]\n"));
        let lines = pkg_klog_lines("0123456789ab", &r);
        assert_eq!(lines.len(), 2, "{:?}", lines);
        assert!(lines[0].starts_with("init: bundle 0123456789ab packages not installed: the packages' files land in"));
        assert_eq!(lines[1], "init: bundle 0123456789ab bundled pkg spawn (read-only help, test prefix): exit 0, usage line in the log, ok");
        // A bundle without the pkg tool: skipped, nothing spawned.
        let no_tool: Vec<String> = bundled.iter().filter(|p| *p != PKG_TOOL).cloned().collect();
        let r = install_packages(&test_prefix, &root, "h1", &no_tool, PKG_TIMEOUT);
        assert!(matches!(r, Ok(PkgOutcome::Skipped { probe: None, .. })), "{:?}", r);
        assert_eq!(pkg_klog_lines("0123456789ab", &r).len(), 1);
        let _ = fs::remove_dir_all(&root);

        // Bad inputs on the operator prefix: packages but no tool; a file name with no version.
        let (root, prefix, bundled) = fake_pkg_tree("pkg-bad", &["a-1.0.pkg"]);
        let no_tool: Vec<String> = bundled.iter().filter(|p| *p != PKG_TOOL).cloned().collect();
        assert!(install_packages(&prefix, &root, "h1", &no_tool, PKG_TIMEOUT).unwrap_err().contains("no var/bundle/pseudobsd-pkg.elf"));
        let bad = vec!["var/bundle/nodash.pkg".to_string(), PKG_TOOL.to_string()];
        assert!(install_packages(&prefix, &root, "h1", &bad, PKG_TIMEOUT).unwrap_err().contains("not <name>-<version>.pkg"));
        assert_eq!(calls(&prefix), 0);
        // No packages at all: nothing to run, the marker is written.
        assert_eq!(install_packages(&prefix, &root, "h1", &[], PKG_TIMEOUT), Ok(PkgOutcome::Installed(vec![])));
        assert!(check_path(PKGS_MARKER).is_err() && check_path(PKGS_LOG).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_failed_read_only_pkg_spawn_is_logged_failed_and_init_goes_on() {
        // #257.17: the read-only pkg exits 4, then a tool that cannot be spawned (not executable):
        // both are `Ok(Skipped)` with the probe's error (fail open: psshd starts), no marker.
        let (root, test_prefix, bundled) = fake_pkg_tree_at("pkg-probe-fail", "data/pseudobsd-test", &["a-1.0.pkg"]);
        fs::write(test_prefix.join("fake-pkg-help-fail"), b"").unwrap();
        let r = install_packages(&test_prefix, &root, "h1", &bundled, PKG_TIMEOUT);
        match &r {
            Ok(PkgOutcome::Skipped { probe: Some(Err(e)), .. }) => {
                assert!(e.contains("exited 4") && e.contains("pkg help: refused"), "{}", e)
            }
            o => panic!("{:?}", o),
        }
        let lines = pkg_klog_lines("0123456789ab", &r);
        assert!(
            lines[1].starts_with(
                "init: bundle 0123456789ab bundled pkg spawn (read-only help, test prefix) FAILED, psshd starts anyway: pid="
            ),
            "{:?}",
            lines
        );
        assert!(!test_prefix.join(PKGS_MARKER).exists());
        fs::set_permissions(test_prefix.join(PKG_TOOL), fs::Permissions::from_mode(0o644)).unwrap();
        let r = install_packages(&test_prefix, &root, "h1", &bundled, PKG_TIMEOUT);
        assert!(matches!(r, Ok(PkgOutcome::Skipped { probe: Some(Err(ref e)), .. }) if e.contains("spawn failed")), "{:?}", r);
        // A hung read-only pkg is killed at the limit.
        fs::set_permissions(test_prefix.join(PKG_TOOL), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_file(test_prefix.join("fake-pkg-help-fail")).unwrap();
        // #257.18: exit 0 with no usage line (what a crash looks like on the console) is a failure.
        fs::write(test_prefix.join("fake-pkg-help-silent"), b"").unwrap();
        let r = install_packages(&test_prefix, &root, "h1", &bundled, PKG_TIMEOUT);
        eprintln!("probe exit 0 without output: {:?}", pkg_klog_lines("0123456789ab", &r));
        assert!(
            matches!(r, Ok(PkgOutcome::Skipped { probe: Some(Err(ref e)), .. }) if e.contains("pkg exited 0 but its \"usage: pkg <command> [options]\" line is not in the log")),
            "{:?}",
            r
        );
        fs::remove_file(test_prefix.join("fake-pkg-help-silent")).unwrap();
        let hang = "#!/bin/sh\nexec /bin/sleep 30\n";
        fs::write(test_prefix.join(PKG_TOOL), hang).unwrap();
        let t = Instant::now();
        let r = install_packages(&test_prefix, &root, "h1", &bundled, Duration::from_secs(1));
        assert!(
            matches!(r, Ok(PkgOutcome::Skipped { probe: Some(Err(ref e)), .. }) if e.contains("still running at the 1 s help limit, killed")),
            "{:?}",
            r
        );
        assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
        // The install path's error line is unchanged.
        let e: Result<PkgOutcome, String> = Err("x".into());
        assert_eq!(pkg_klog_lines("h", &e), vec!["init: BUNDLE PACKAGE INSTALL FAILED, psshd starts anyway (next start retries): x".to_string()]);
        let _ = fs::remove_dir_all(&root);
    }

    /// #257.18: psshd is not held by the package work. A fake pkg hangs; the work runs on its own
    /// thread while the real supervise loop starts a fake psshd, sees it exit and restarts it
    /// (to its give-up) before the pkg limit; then the limit kills pkg and the FAILED line is
    /// logged, no marker. A second job is stopped by `PkgJob::kill` (init's exit path).
    #[test]
    fn psshd_is_supervised_while_a_hung_pkg_runs_on_its_own_thread() {
        use crate::bootenv::LoadStats;
        use crate::policy::Policy;
        use crate::supervise::{supervise, PsshdSpawn};
        use std::sync::atomic::AtomicBool;
        use std::sync::Mutex;

        let (root, prefix, bundled) = fake_pkg_tree("pkg-bg", &["a-1.0.pkg"]);
        fs::write(prefix.join("fake-pkg-sleep"), b"30").unwrap();
        let t0 = Instant::now();
        let lines: Arc<Mutex<Vec<(Duration, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let l2 = Arc::clone(&lines);
        let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(move |s: &str| l2.lock().unwrap().push((t0.elapsed(), s.to_string())));
        let job = start_packages(prefix.clone(), root.clone(), "0123456789abcdef".into(), bundled, Duration::from_secs(4), Arc::clone(&log))
            .expect("thread started");
        // The fake psshd: runs 0.2 s, exits 1; five fast exits are the policy's give-up.
        let build = |_log: &mut dyn FnMut(&str)| -> Result<PsshdSpawn, String> {
            let mut c = Command::new(PathBuf::from("/bin/sh"));
            c.argv = vec![CString::new("sh").unwrap(), CString::new("-c").unwrap(), CString::new("sleep 0.2; exit 1").unwrap()];
            Ok(PsshdSpawn { cmd: c, env_stats: LoadStats { path: String::new(), n: 0, skipped: 0 } })
        };
        let flag = AtomicBool::new(false);
        supervise(build, &mut Policy::new(), &mut |s: &str| log(s), &mut |_d| {}, &flag, Duration::from_secs(1));
        let gave_up = t0.elapsed();
        assert!(!job.is_finished(), "pkg ended before psshd's supervision did ({:?})", gave_up);
        assert!(calls(&prefix) == 1, "the hung pkg is running");
        job.join();
        let lines = lines.lock().unwrap().clone();
        for (t, l) in &lines {
            eprintln!("bg {:>6} ms  {}", t.as_millis(), l);
        }
        let at = |pat: &str| lines.iter().find(|(_, l)| l.contains(pat)).map(|(t, _)| *t).unwrap_or_else(|| panic!("no {:?} line", pat));
        let restart = at("init: psshd pid=");
        let killed = at("still running at the 4 s install limit, killed");
        assert!(restart < Duration::from_secs(2), "the first psshd exit came {:?} after the start", restart);
        assert!(lines.iter().filter(|(_, l)| l.contains("; restart #")).count() == 4, "{:?}", lines);
        assert!(at("crash loop") < killed, "supervision gave up only after pkg was killed");
        assert!(killed >= Duration::from_secs(4));
        assert!(lines.iter().any(|(_, l)| l.starts_with("init: BUNDLE PACKAGE INSTALL FAILED, psshd starts anyway")));
        assert!(lines.iter().any(|(_, l)| l.starts_with("init: bundle 0123456789ab packages: started beside psshd")), "{:?}", lines);
        assert!(!prefix.join(PKGS_MARKER).exists());
        let _ = fs::remove_dir_all(&root);

        // init's exit path: kill() stops the running pkg at once (signaled 9), and no later package
        // is started (review of 257.18: a stop between two packages), no marker.
        let (root, prefix, bundled) = fake_pkg_tree("pkg-bg-kill", &["a-1.0.pkg", "b-1.0.pkg"]);
        fs::write(prefix.join("fake-pkg-sleep"), b"30").unwrap();
        let got: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let g2 = Arc::clone(&got);
        let job = start_packages(prefix.clone(), root.clone(), "h".into(), bundled.clone(), PKG_TIMEOUT, Arc::new(move |s: &str| g2.lock().unwrap().push(s.to_string())))
            .expect("thread started");
        let t = Instant::now();
        while calls(&prefix) < 1 {
            assert!(t.elapsed() < Duration::from_secs(10), "pkg never started");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid = job.kill().expect("a pkg is running");
        job.join();
        let got = got.lock().unwrap().clone();
        eprintln!("bg kill pid={} {:?}", pid, got);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert!(got.iter().any(|l| l.contains(&format!("pid={} ", pid))), "{:?}", got);
        assert_eq!(calls(&prefix), 1, "a package after the stop was started");
        assert!(!prefix.join(PKGS_MARKER).exists());
        // A stop asked before (or between) spawns: nothing is spawned at all.
        let ctl = PkgCtl::default();
        ctl.lock().1 = true;
        fs::remove_file(prefix.join("fake-pkg-sleep")).unwrap();
        let e = install_packages_tracked(&prefix, &root, "h", &bundled[..], PKG_TIMEOUT, &ctl).unwrap_err();
        assert!(e.contains(CANCELLED), "{}", e);
        assert_eq!(calls(&prefix), 1);
        let _ = fs::remove_dir_all(&root);
    }

    /// The real pkg (#257.10 DoD): a host build of the pinned pkg with `--features ps5` (it takes
    /// the PS5 ABI) in PSEUDOBSD_TEST_PKG, the bundle's three `.pkg` files in PSEUDOBSD_TEST_PKG_DIR
    /// (`build/bundle/`). An archive with them is unpacked into `<root>/data/pseudobsd`, then the
    /// packages are installed and `pkg list` must name all three. Without the two variables the test
    /// prints SKIPPED and passes (the pkg build lives outside this repo).
    #[test]
    fn real_pkg_installs_the_bundled_nano_vi_and_itself() {
        let (Some(tool), Some(dir)) = (std::env::var_os("PSEUDOBSD_TEST_PKG"), std::env::var_os("PSEUDOBSD_TEST_PKG_DIR")) else {
            eprintln!("SKIPPED real_pkg_installs_the_bundled_nano_vi_and_itself: PSEUDOBSD_TEST_PKG / PSEUDOBSD_TEST_PKG_DIR unset");
            return;
        };
        let dir = PathBuf::from(dir);
        let read = |n: &str| fs::read(dir.join(n)).unwrap_or_else(|e| panic!("{}: {}", n, e));
        let (tool_b, nano, pkg, vi) =
            (fs::read(&tool).unwrap(), read("nano-rust-0.2.7.pkg"), read("pseudobsd-pkg-0.2.0.pkg"), read("vi-rust-0.0.7.pkg"));
        let files: Vec<(u32, &str, &[u8])> = vec![
            (0o755, "bin/psshd", b"psshd-elf-bytes"),
            (0o644, "var/bundle/nano-rust-0.2.7.pkg", &nano),
            (0o644, "var/bundle/pseudobsd-pkg-0.2.0.pkg", &pkg),
            (0o755, "var/bundle/pseudobsd-pkg.elf", &tool_b),
            (0o644, "var/bundle/vi-rust-0.0.7.pkg", &vi),
        ];
        let (a, hash) = archive(&files);
        let root = temp_prefix("pkg-real");
        let prefix = root.join("data/pseudobsd");
        let (o, bundled) = unpack_listing(&a[..], &prefix, &mut |_: &str| {}).unwrap();
        assert!(matches!(o, Outcome::Unpacked { written: 5, .. }), "{:?}", o);
        let r = install_packages(&prefix, &root, &hash, &bundled, PKG_TIMEOUT);
        eprintln!("real pkg: {:?}", r);
        assert_eq!(
            r,
            Ok(PkgOutcome::Installed(vec!["nano-rust 0.2.7".into(), "pseudobsd-pkg 0.2.0".into(), "vi-rust 0.0.7".into()]))
        );
        for f in ["bin/nano", "bin/nano-rust", "bin/vi", "bin/vi-rust", "bin/pkg", "bin/pseudobsd-pkg", "etc/commands.d/nano", "etc/commands.d/vi"] {
            assert!(prefix.join(f).is_file(), "{} missing", f);
        }
        let out = std::process::Command::new(&tool)
            .args(["list", "--prefix"])
            .arg(&root)
            .args(["--db-dir", PKG_DB])
            .output()
            .unwrap();
        let list = String::from_utf8_lossy(&out.stdout).to_string();
        eprintln!("real pkg list:\n{}", list);
        assert!(out.status.success());
        for want in ["nano-rust 0.2.7 MIT", "pseudobsd-pkg 0.2.0 MIT | Apache-2.0", "vi-rust 0.0.7 MIT"] {
            assert!(list.lines().any(|l| l == want), "{:?} not in pkg list", want);
        }
        // A second start: both up to date, pkg not run (the installed files keep their mtime).
        let t0 = fs::metadata(prefix.join("bin/nano")).unwrap().modified().unwrap();
        let (o, bundled) = unpack_listing(&a[..], &prefix, &mut |_: &str| {}).unwrap();
        assert_eq!(o, Outcome::UpToDate { hash: hash.clone() });
        assert_eq!(install_packages(&prefix, &root, &hash, &bundled, PKG_TIMEOUT), Ok(PkgOutcome::UpToDate));
        assert_eq!(fs::metadata(prefix.join("bin/nano")).unwrap().modified().unwrap(), t0);

        // #257.18: what a kill mid-install leaves (no marker, an installed file half written, pkg's
        // database entry already there): the next start reinstalls the same version and the file
        // is whole again. Every regular file the packages put in bin/ is cut to half its length.
        let mut cut = Vec::new();
        for e in fs::read_dir(prefix.join("bin")).unwrap() {
            let p = e.unwrap().path();
            let md = fs::symlink_metadata(&p).unwrap();
            if md.file_type().is_file() && p.file_name().unwrap() != "psshd" {
                let whole = fs::read(&p).unwrap();
                fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(whole.len() as u64 / 2).unwrap();
                cut.push((p, sha(&whole), whole.len()));
            }
        }
        assert!(cut.len() >= 3, "nano, vi and pkg ELFs expected in bin/: {:?}", cut);
        fs::remove_file(prefix.join(PKGS_MARKER)).unwrap();
        let r = install_packages(&prefix, &root, &hash, &bundled, PKG_TIMEOUT);
        assert!(matches!(r, Ok(PkgOutcome::Installed(ref v)) if v.len() == 3), "{:?}", r);
        for (p, want, len) in &cut {
            let got = fs::read(p).unwrap();
            eprintln!("repair after a cut install: {} {} -> {} bytes, sha256 equal: {}", p.display(), len / 2, got.len(), sha(&got) == *want);
            assert_eq!(sha(&got), *want, "{} not restored", p.display());
        }
        assert_eq!(installed_hash(&prefix.join(PKGS_MARKER)).as_deref(), Some(hash.as_str()));
        let _ = fs::remove_dir_all(&root);

        // #257.17: a test-prefix init: the same archive into `<root>/data/pseudobsd-test`, then the
        // real pkg's read-only run (#257.18: `help`, its usage line in the log) is ok and the tree
        // changes only by the log in the prefix.
        let root = temp_prefix("pkg-real-probe");
        let test_prefix = root.join("data/pseudobsd-test");
        let (_, bundled) = unpack_listing(&a[..], &test_prefix, &mut |_: &str| {}).unwrap();
        let tree = |r: &Path| -> Vec<String> {
            let mut v = Vec::new();
            let mut stack = vec![r.to_path_buf()];
            while let Some(d) = stack.pop() {
                for e in fs::read_dir(&d).unwrap() {
                    let p = e.unwrap().path();
                    v.push(p.strip_prefix(r).unwrap().display().to_string());
                    if p.is_dir() {
                        stack.push(p);
                    }
                }
            }
            v.sort();
            v
        };
        let before = tree(&root);
        let r = install_packages(&test_prefix, &root, &hash, &bundled, PKG_TIMEOUT);
        let after = tree(&root);
        eprintln!("real pkg test-prefix: {:?}", r);
        eprintln!("tree before: {:?}", before);
        eprintln!("tree after:  {:?}", after);
        eprintln!("klog: {:?}", pkg_klog_lines(&hash[..12], &r));
        eprintln!("log: {:?}", fs::read_to_string(test_prefix.join(PKGS_LOG)).unwrap());
        assert!(matches!(r, Ok(PkgOutcome::Skipped { probe: Some(Ok(())), .. })), "{:?}", r);
        let added: Vec<&String> = after.iter().filter(|p| !before.contains(p)).collect();
        assert_eq!(added, vec!["data/pseudobsd-test/var/bundle.pkgs.log"]);
        assert!(before.iter().all(|p| after.contains(p)));
        assert!(!test_prefix.join("var/db").exists(), "the probe created no database directory");
        let log = fs::read_to_string(test_prefix.join(PKGS_LOG)).unwrap();
        assert!(log.lines().nth(1) == Some(PKG_PROBE_MARK), "{:?}", log);
        let _ = fs::remove_dir_all(&root);
    }

    /// #257.20: a prefix with `etc/psshd/password` holding `line` (mode 0600), plus the
    /// first-login marker when `marker`. Returns (prefix, password path, marker path).
    fn pending(tag: &str, line: &[u8], marker: bool) -> (PathBuf, PathBuf, PathBuf) {
        let p = temp_prefix(tag);
        let etc = p.join(PSSHD_ETC);
        fs::create_dir_all(&etc).unwrap();
        let pw = etc.join(PASSWORD_NAME);
        fs::write(&pw, line).unwrap();
        fs::set_permissions(&pw, fs::Permissions::from_mode(0o600)).unwrap();
        let m = crate::first_login::marker_path(&pw);
        if marker {
            fs::write(&m, b"").unwrap();
        }
        (p, pw, m)
    }

    #[test]
    fn reset_names_match_psshd() {
        assert_eq!(FIRST_LOGIN_USER, crate::credentials::FIRST_LOGIN_USER);
        let s = crate::config::Settings {
            state_dir: None,
            ..crate::config::Settings::default()
        };
        let etc = PathBuf::from(crate::config::DEFAULT_ETC_DIR);
        assert_eq!(s.password_path(), etc.join(PASSWORD_NAME));
        assert_eq!(s.authorized_keys_path(), etc.join(AUTHORIZED_KEYS_NAME));
        assert!(etc.ends_with(PSSHD_ETC));
    }

    #[test]
    fn reset_removes_a_pending_psbsd_password_and_psshd_makes_a_new_one() {
        let (p, pw, m) = pending("reset-psbsd", b"psbsd:k7mq3-x9tfa\n", true);
        assert_eq!(reset_pending_password(&p), Ok(PasswordReset::Removed));
        assert!(fs::symlink_metadata(&pw).is_err(), "password file removed");
        assert!(m.exists(), "the marker stays: psshd's first login removes it");
        // The next psshd start (no authorized_keys): a new password is generated and shown.
        let ak = p.join(PSSHD_ETC).join(AUTHORIZED_KEYS_NAME);
        let c = crate::credentials::load_or_generate_from(&pw, &ak, &m).unwrap();
        assert!(c.generated);
        assert_eq!(c.user, "psbsd");
        assert_ne!(c.password, b"k7mq3-x9tfa");
        assert_eq!(crate::first_login::decide(c.generated, &m, |_| {}), crate::first_login::Show::Generated);
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn reset_without_a_marker_touches_nothing() {
        let (p, pw, _) = pending("reset-nomarker", b"psbsd:k7mq3-x9tfa\n", false);
        let past = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        fs::File::options().write(true).open(&pw).unwrap().set_modified(past).unwrap();
        let before = snapshot(&p);
        assert_eq!(reset_pending_password(&p), Ok(PasswordReset::NoMarker));
        assert_eq!(snapshot(&p), before, "bytes, mode and mtime unchanged");
        assert_eq!(fs::metadata(&pw).unwrap().modified().unwrap(), past);
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn reset_keeps_a_password_naming_another_user() {
        for (i, line) in [&b"alice:secret\n"[..], b"psbsdx:secret\n", b"psbsd\n", b"Psbsd:x\n"].iter().enumerate() {
            let (p, pw, _) = pending(&format!("reset-other-{}", i), line, true);
            let before = snapshot(&p);
            assert_eq!(reset_pending_password(&p), Ok(PasswordReset::OtherUser), "{:?}", line);
            assert_eq!(snapshot(&p), before);
            assert_eq!(fs::read(&pw).unwrap(), *line);
            let _ = fs::remove_dir_all(&p);
        }
    }

    #[test]
    fn reset_keeps_the_password_when_authorized_keys_has_a_key() {
        let (p, pw, _) = pending("reset-keys", b"psbsd:k7mq3-x9tfa\n", true);
        fs::write(p.join(PSSHD_ETC).join(AUTHORIZED_KEYS_NAME), b"# mine\nssh-ed25519 AAAA mine\n").unwrap();
        assert_eq!(reset_pending_password(&p), Ok(PasswordReset::KeysPresent));
        assert_eq!(fs::read(&pw).unwrap(), b"psbsd:k7mq3-x9tfa\n");
        // A file of comments only counts as no key (psshd would generate).
        fs::write(p.join(PSSHD_ETC).join(AUTHORIZED_KEYS_NAME), b"# none yet\n\n").unwrap();
        assert_eq!(reset_pending_password(&p), Ok(PasswordReset::Removed));
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn reset_with_a_marker_and_no_password_is_a_no_op() {
        let (p, pw, m) = pending("reset-nopw", b"", true);
        fs::remove_file(&pw).unwrap();
        assert_eq!(reset_pending_password(&p), Ok(PasswordReset::NoPassword));
        assert!(m.exists());
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn reset_refuses_a_symlinked_password_or_etc_dir() {
        // The password path a symlink to a psbsd file elsewhere: refused, neither removed.
        let (p, pw, _) = pending("reset-symlink", b"", true);
        fs::remove_file(&pw).unwrap();
        let target = p.join("elsewhere");
        fs::write(&target, b"psbsd:k7mq3-x9tfa\n").unwrap();
        std::os::unix::fs::symlink(&target, &pw).unwrap();
        let e = reset_pending_password(&p).unwrap_err();
        assert!(e.contains("symlink"), "{}", e);
        assert!(fs::symlink_metadata(&pw).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&target).unwrap(), b"psbsd:k7mq3-x9tfa\n");
        let _ = fs::remove_dir_all(&p);

        // etc/psshd itself a symlink to a real directory holding the marker and a psbsd password.
        let (real, real_pw, _) = pending("reset-symlink-dir-real", b"psbsd:k7mq3-x9tfa\n", true);
        let p = temp_prefix("reset-symlink-dir");
        fs::create_dir_all(p.join("etc")).unwrap();
        std::os::unix::fs::symlink(real.join(PSSHD_ETC), p.join(PSSHD_ETC)).unwrap();
        let e = reset_pending_password(&p).unwrap_err();
        assert!(e.contains("refused"), "{}", e);
        assert_eq!(fs::read(&real_pw).unwrap(), b"psbsd:k7mq3-x9tfa\n");
        let _ = fs::remove_dir_all(&p);
        let _ = fs::remove_dir_all(&real);
    }
}
