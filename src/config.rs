// SPDX-License-Identifier: GPL-3.0-or-later
//
//! psshd's run-time settings (ITEM-155): listen port, stand-down control
//! port, thread name and state directory, so a second instance (#161's
//! maintenance shell) can run beside PseudoBSD's own psshd.
//!
//! Where they come from:
//!
//! - `--config F` on the command line names the file (init passes it for
//!   PseudoBSD's psshd: `init/src/supervise.rs` `psshd_command`).
//! - With no `--config`, the fixed default [`DEFAULT_CONFIG_PATH`] is read.
//!   A payload sent by reactor gets no arguments beyond argv[0] (Inferred,
//!   not checked live: the SDK's own `samples/notify_debug` payload reads
//!   argv), so this file belongs to the arg-less instance; init names a
//!   different file (`init/src/supervise.rs` `PSSHD_CONFIG`).
//! - A missing file (named or default) means "no settings": every value is
//!   today's compiled default, so behaviour is unchanged.
//!
//! File format: one `key = value` per line; blank lines and lines starting
//! with `#` are ignored. Keys: `port`, `control_port`, `name`, `state_dir`.
//! An unknown key, a repeated key, a bad value, `control_port` without
//! `state_dir` or the reverse, or a group/world-writable file (it can
//! redirect the password file) is an error: psshd logs it and refuses to
//! start rather than run with settings nobody asked for. The pair rule
//! exists because the control port and `psshd.pid` together are an
//! instance's identity for the stand-down handover (ITEM-019): a second
//! instance that moves only one of them would stand the other instance down.
//!
//! The prefix stays compiled (`pseudobsd_prefix!`, ITEM-155 "Why S").
//! Portable: host-tests/ runs the tests below.
//!
//! The `maint` feature (ITEM-161) builds the maintenance instance: the
//! compiled defaults become [`MAINT_DEFAULTS`] (port 2200, control port
//! 28891, name `psshd-maint.elf`, state directory `/data/psshd-maint`) and the
//! default file moves to `/data/psshd-maint/psshd.conf`, out of PseudoBSD's
//! prefix. A missing or partial file therefore can never fall back onto
//! PseudoBSD's port, control port, pid file or password: every value not in
//! the file is the maintenance one.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

// The maintenance build is never a test-prefix build: its defaults name
// /data/psshd-maint, not a prefix, so the pair would be a build nobody
// tests and a test run could reach the real maintenance state directory.
#[cfg(all(feature = "maint", feature = "test-prefix"))]
compile_error!("features `maint` and `test-prefix` exclude each other (ITEM-161)");

/// The compiled values a missing setting falls back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Defaults {
    pub port: u16,
    pub control_port: u16,
    pub name: Option<&'static str>,
    pub state_dir: Option<&'static str>,
}

/// PseudoBSD's psshd (the default build): today's compiled values.
pub const PSEUDOBSD_DEFAULTS: Defaults = Defaults {
    port: 2222,
    // zsshd uses 28889; psshd takes the next one so the two daemons never
    // answer each other (ITEM-019).
    control_port: 28890,
    name: None,
    state_dir: None,
};

/// The maintenance instance (`maint` feature, ITEM-161). The name is the
/// payload's file name in reactor's folder, `psshd-maint.elf`, because on
/// the console `thr_set_name` is what `ps` shows (`ki_comm`): a payload
/// that names nothing shows as the loader's `payload.elf`, and zsshd names
/// itself `zsshd.elf` and finds its own instances by that `ki_comm`
/// (zsshd `src/main.c`, `src/app/instance_control.c`). Only compiled into
/// a maint build (and the tests), so a default-build ELF never carries
/// these strings: `tools/pseudobsd-install.sh` and `tools/maint-install.sh`
/// tell the two builds apart by them.
#[cfg(any(test, feature = "maint"))]
pub const MAINT_DEFAULTS: Defaults = Defaults {
    port: 2200,
    control_port: 28891,
    name: Some("psshd-maint.elf"),
    state_dir: Some("/data/psshd-maint"),
};

/// The defaults of this build.
#[cfg(not(feature = "maint"))]
pub const DEFAULTS: Defaults = PSEUDOBSD_DEFAULTS;
/// The defaults of this build.
#[cfg(feature = "maint")]
pub const DEFAULTS: Defaults = MAINT_DEFAULTS;

/// Listen port with no setting.
pub const DEFAULT_PORT: u16 = DEFAULTS.port;

/// Loopback port of the stand-down listener with no setting.
pub const DEFAULT_CONTROL_PORT: u16 = DEFAULTS.control_port;

/// The file read when no `--config` is given.
#[cfg(not(feature = "maint"))]
pub const DEFAULT_CONFIG_PATH: &str = concat!(crate::pseudobsd_prefix!(), "/etc/psshd/psshd.conf");
/// The file read when no `--config` is given (maintenance build).
#[cfg(feature = "maint")]
pub const DEFAULT_CONFIG_PATH: &str = "/data/psshd-maint/psshd.conf";

/// Where the password, authorized_keys and host key live with no `state_dir`.
pub const DEFAULT_ETC_DIR: &str = concat!(crate::pseudobsd_prefix!(), "/etc/psshd");

/// Where `psshd.pid` lives with no `state_dir`.
pub const DEFAULT_RUN_DIR: &str = concat!(crate::pseudobsd_prefix!(), "/run");

/// Longest thread name the kernel keeps (MAXCOMLEN, the PS5 SDK's
/// `sys/param.h:105`).
pub const NAME_MAX: usize = 19;

/// The four settings. `Settings::default()` is this build's [`DEFAULTS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub port: u16,
    pub control_port: u16,
    /// Thread name set at start (`thr_set_name`); `None`: psshd does not
    /// name its thread, as before ITEM-155.
    pub name: Option<String>,
    /// One directory for the password file, `authorized_keys`, the host key
    /// and `psshd.pid`; `None`: `DEFAULT_ETC_DIR` and `DEFAULT_RUN_DIR`.
    pub state_dir: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings::from_defaults(&DEFAULTS)
    }
}

impl Settings {
    /// The settings a file with no values gives under `d`.
    pub fn from_defaults(d: &Defaults) -> Settings {
        Settings {
            port: d.port,
            control_port: d.control_port,
            name: d.name.map(str::to_string),
            state_dir: d.state_dir.map(PathBuf::from),
        }
    }

    fn etc_file(&self, name: &str) -> PathBuf {
        match &self.state_dir {
            Some(d) => d.join(name),
            None => Path::new(DEFAULT_ETC_DIR).join(name),
        }
    }

    pub fn password_path(&self) -> PathBuf {
        self.etc_file("password")
    }

    pub fn authorized_keys_path(&self) -> PathBuf {
        self.etc_file("authorized_keys")
    }

    pub fn host_key_path(&self) -> PathBuf {
        self.etc_file("host_key.ed25519")
    }

    /// The `<pid> <token>` file for the next psshd's handover (ITEM-019).
    pub fn instance_path(&self) -> PathBuf {
        match &self.state_dir {
            Some(d) => d.join("psshd.pid"),
            None => Path::new(DEFAULT_RUN_DIR).join("psshd.pid"),
        }
    }

    /// One klog line naming every value in force, and the build
    /// (`build=maint` for the maintenance build, ITEM-161).
    pub fn describe(&self) -> String {
        format!(
            "port={} control_port={} name={} state_dir={} build={}",
            self.port,
            self.control_port,
            self.name.as_deref().unwrap_or("(unset)"),
            match &self.state_dir {
                Some(d) => d.display().to_string(),
                None => format!("(default: {} and {})", DEFAULT_ETC_DIR, DEFAULT_RUN_DIR),
            },
            if cfg!(feature = "maint") { "maint" } else { "pseudobsd" }
        )
    }
}

/// Why the settings could not be read. Every one stops the start, except in
/// the maintenance build ([`RESCUE`], ITEM-161).
#[derive(Debug)]
pub enum ConfigError {
    /// `--config` with no file after it.
    MissingArgValue,
    /// The file is group- or world-writable.
    Writable(PathBuf, u32),
    Io(PathBuf, io::Error),
    NotUtf8(PathBuf),
    /// Line number (1-based) and what is wrong on it.
    Line(usize, String),
    /// `port` and `control_port` are the same.
    SamePorts(u16),
    /// Only one of `control_port` and `state_dir` is set.
    Unpaired,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::MissingArgValue => write!(f, "config: --config needs a file"),
            ConfigError::Writable(p, m) => write!(
                f,
                "config: {} is group/world-writable (mode {:o}), refusing",
                p.display(),
                m
            ),
            ConfigError::Io(p, e) => write!(f, "config: {}: {}", p.display(), e),
            ConfigError::NotUtf8(p) => write!(f, "config: {}: not UTF-8", p.display()),
            ConfigError::Line(n, what) => write!(f, "config: line {}: {}", n, what),
            ConfigError::SamePorts(p) => {
                write!(f, "config: port and control_port are both {}", p)
            }
            ConfigError::Unpaired => write!(
                f,
                "config: control_port and state_dir go together (set both or neither)"
            ),
        }
    }
}

/// The `--config` file named in `args` (argv without argv[0]): `--config F`
/// or `--config=F`. Other arguments are returned in the second element so
/// the caller can log them; they are ignored, never fatal, so an argument a
/// loader adds cannot stop the daemon.
pub fn config_arg(
    args: impl IntoIterator<Item = OsString>,
) -> Result<(Option<PathBuf>, Vec<OsString>), ConfigError> {
    let mut path = None;
    let mut ignored = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if a == "--config" {
            match it.next() {
                Some(p) if !p.is_empty() => path = Some(PathBuf::from(p)),
                _ => return Err(ConfigError::MissingArgValue),
            }
        } else if let Some(p) = a.to_str().and_then(|s| s.strip_prefix("--config=")) {
            if p.is_empty() {
                return Err(ConfigError::MissingArgValue);
            }
            path = Some(PathBuf::from(p));
        } else {
            ignored.push(a);
        }
    }
    Ok((path, ignored))
}

/// What [`load`] found.
#[derive(Debug)]
pub struct Loaded {
    pub settings: Settings,
    /// The file the settings came from; `None` when it was missing.
    pub from: Option<PathBuf>,
    /// The file that was looked for.
    pub looked_at: PathBuf,
}

/// Read the settings from `path`, or from [`DEFAULT_CONFIG_PATH`] when it is
/// `None`. A missing file gives `Settings::default()`.
pub fn load(path: Option<&Path>) -> Result<Loaded, ConfigError> {
    let looked_at = path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
    let meta = match std::fs::metadata(&looked_at) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Loaded {
                settings: Settings::default(),
                from: None,
                looked_at,
            })
        }
        Err(e) => return Err(ConfigError::Io(looked_at, e)),
    };
    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(ConfigError::Writable(looked_at, mode));
    }
    let bytes = std::fs::read(&looked_at).map_err(|e| ConfigError::Io(looked_at.clone(), e))?;
    let text = String::from_utf8(bytes).map_err(|_| ConfigError::NotUtf8(looked_at.clone()))?;
    let settings = parse(&text)?;
    Ok(Loaded {
        settings,
        from: Some(looked_at.clone()),
        looked_at,
    })
}

/// How a start uses the result of [`config_arg`] + [`load`].
#[derive(Debug)]
pub enum Start {
    /// The file (or its absence) gave these settings.
    Loaded(Loaded),
    /// The file was bad or unreadable; run on these compiled defaults
    /// anyway (the caller klogs the error). Only with `rescue`.
    Rescue(Settings, ConfigError),
    /// The file was bad or unreadable: stop.
    Stop(ConfigError),
}

/// The defaults a config error falls back to, or `None` when an error stops
/// the start. The maintenance build is the rescue shell (ITEM-161): a bad or
/// unreadable `/data/psshd-maint/psshd.conf` must never keep it off the
/// console, so it runs on [`MAINT_DEFAULTS`]. PseudoBSD's psshd still stops on
/// one (unchanged since ITEM-155): the maintenance shell is there to fix it.
#[cfg(not(feature = "maint"))]
pub const RESCUE: Option<&Defaults> = None;
/// See the default build's `RESCUE`.
#[cfg(feature = "maint")]
pub const RESCUE: Option<&Defaults> = Some(&MAINT_DEFAULTS);

/// [`Start`] for a load result under `rescue` (main passes [`RESCUE`]).
pub fn start_with(r: Result<Loaded, ConfigError>, rescue: Option<&Defaults>) -> Start {
    match (r, rescue) {
        (Ok(l), _) => Start::Loaded(l),
        (Err(e), Some(d)) => Start::Rescue(Settings::from_defaults(d), e),
        (Err(e), None) => Start::Stop(e),
    }
}

fn parse_port(n: usize, key: &str, v: &str) -> Result<u16, ConfigError> {
    match v.parse::<u16>() {
        Ok(p) if p != 0 => Ok(p),
        _ => Err(ConfigError::Line(n, format!("{} must be 1..65535, got {:?}", key, v))),
    }
}

/// Parse the file's text. Values not given keep this build's defaults.
pub fn parse(text: &str) -> Result<Settings, ConfigError> {
    parse_with(text, &DEFAULTS)
}

/// [`parse`] over the defaults `d` (tests pass [`MAINT_DEFAULTS`] in a
/// default build). The pair rule is about the file, not the result: a file
/// that names one of `control_port`/`state_dir` must name both, so a file
/// can move an instance's identity only as a whole. A file naming neither
/// keeps `d`'s pair, which is a whole identity in either build (PseudoBSD's
/// 28890 + `PREFIX/run`, or the maintenance 28891 + `/data/psshd-maint`).
pub fn parse_with(text: &str, d: &Defaults) -> Result<Settings, ConfigError> {
    let mut s = Settings::from_defaults(d);
    let mut seen: Vec<&str> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let n = i + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = match line.split_once('=') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => return Err(ConfigError::Line(n, format!("expected key = value, got {:?}", line))),
        };
        if value.is_empty() {
            return Err(ConfigError::Line(n, format!("{} has no value", key)));
        }
        let key = match key {
            "port" => {
                s.port = parse_port(n, key, value)?;
                "port"
            }
            "control_port" => {
                s.control_port = parse_port(n, key, value)?;
                "control_port"
            }
            "name" => {
                if value.len() > NAME_MAX || !value.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(ConfigError::Line(
                        n,
                        format!("name must be 1..{} printable ASCII bytes, no spaces, got {:?}", NAME_MAX, value),
                    ));
                }
                s.name = Some(value.to_string());
                "name"
            }
            "state_dir" => {
                let p = Path::new(value);
                if !p.is_absolute() {
                    return Err(ConfigError::Line(n, format!("state_dir must be absolute, got {:?}", value)));
                }
                s.state_dir = Some(p.to_path_buf());
                "state_dir"
            }
            other => return Err(ConfigError::Line(n, format!("unknown key {:?}", other))),
        };
        if seen.contains(&key) {
            return Err(ConfigError::Line(n, format!("{} given twice", key)));
        }
        seen.push(key);
    }
    if s.port == s.control_port {
        return Err(ConfigError::SamePorts(s.port));
    }
    if seen.contains(&"control_port") != seen.contains(&"state_dir") {
        return Err(ConfigError::Unpaired);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-config-{}-{}", tag, std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }

    fn write(p: &Path, text: &str, mode: u32) {
        fs::write(p, text).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn defaults_are_todays_compiled_values() {
        let s = Settings::default();
        assert_eq!(s.port, 2222);
        assert_eq!(s.control_port, 28890);
        assert_eq!(s.name, None);
        assert_eq!(s.state_dir, None);
        let pre = crate::pseudobsd_prefix!();
        assert_eq!(s.password_path(), PathBuf::from(format!("{}/etc/psshd/password", pre)));
        assert_eq!(s.authorized_keys_path(), PathBuf::from(format!("{}/etc/psshd/authorized_keys", pre)));
        assert_eq!(s.host_key_path(), PathBuf::from(format!("{}/etc/psshd/host_key.ed25519", pre)));
        assert_eq!(s.instance_path(), PathBuf::from(format!("{}/run/psshd.pid", pre)));
        assert_eq!(DEFAULT_CONFIG_PATH, format!("{}/etc/psshd/psshd.conf", pre));
    }

    #[test]
    fn empty_or_comment_only_file_keeps_defaults() {
        assert_eq!(parse("").unwrap(), Settings::default());
        assert_eq!(parse("# nothing\n\n   \n  # still nothing\n").unwrap(), Settings::default());
    }

    #[test]
    fn overrides_port() {
        let s = parse("port = 22\n").unwrap();
        assert_eq!(s, Settings { port: 22, ..Settings::default() });
    }

    #[test]
    fn overrides_control_port() {
        let s = parse("control_port=28891\nstate_dir=/d").unwrap();
        assert_eq!(s.control_port, 28891);
        assert_eq!(s.port, DEFAULT_PORT);
    }

    #[test]
    fn overrides_name() {
        let s = parse("name = psshd-maint\n").unwrap();
        assert_eq!(s.name.as_deref(), Some("psshd-maint"));
        assert_eq!(s.port, DEFAULT_PORT);
    }

    #[test]
    fn overrides_state_dir_and_moves_every_file() {
        let s = parse("state_dir = /data/psshd-maint\ncontrol_port = 28891\n").unwrap();
        let d = Path::new("/data/psshd-maint");
        assert_eq!(s.password_path(), d.join("password"));
        assert_eq!(s.authorized_keys_path(), d.join("authorized_keys"));
        assert_eq!(s.host_key_path(), d.join("host_key.ed25519"));
        assert_eq!(s.instance_path(), d.join("psshd.pid"));
    }

    #[test]
    fn all_four_together() {
        let s = parse(
            "# maintenance instance\nport = 2200\ncontrol_port = 28891\nname = psshd-maint\nstate_dir = /data/maint\n",
        )
        .unwrap();
        assert_eq!(
            s,
            Settings {
                port: 2200,
                control_port: 28891,
                name: Some("psshd-maint".into()),
                state_dir: Some("/data/maint".into()),
            }
        );
        assert_eq!(
            s.describe(),
            "port=2200 control_port=28891 name=psshd-maint state_dir=/data/maint build=pseudobsd"
        );
        assert_eq!(
            Settings::default().describe(),
            format!(
                "port=2222 control_port=28890 name=(unset) state_dir=(default: {p}/etc/psshd and {p}/run) build=pseudobsd",
                p = crate::pseudobsd_prefix!()
            )
        );
    }

    // ITEM-161: the maintenance build's defaults, read through parse_with
    // (host-tests build the default feature set).
    #[test]
    fn maint_defaults_are_the_maintenance_identity() {
        let s = Settings::from_defaults(&MAINT_DEFAULTS);
        assert_eq!(s.port, 2200);
        assert_eq!(s.control_port, 28891);
        assert_eq!(s.name.as_deref(), Some("psshd-maint.elf"));
        let d = Path::new("/data/psshd-maint");
        assert_eq!(s.password_path(), d.join("password"));
        assert_eq!(s.authorized_keys_path(), d.join("authorized_keys"));
        assert_eq!(s.host_key_path(), d.join("host_key.ed25519"));
        assert_eq!(s.instance_path(), d.join("psshd.pid"));
        // Nothing of PseudoBSD's: not its port, control port or prefix.
        assert_ne!(s.port, PSEUDOBSD_DEFAULTS.port);
        assert_ne!(s.control_port, PSEUDOBSD_DEFAULTS.control_port);
        assert!(!s.password_path().starts_with(crate::pseudobsd_prefix!()));
        assert!(!s.instance_path().starts_with(crate::pseudobsd_prefix!()));
    }

    #[test]
    fn maint_empty_file_keeps_maint_defaults() {
        assert_eq!(parse_with("", &MAINT_DEFAULTS).unwrap(), Settings::from_defaults(&MAINT_DEFAULTS));
        assert_eq!(parse_with("# x\n", &MAINT_DEFAULTS).unwrap(), Settings::from_defaults(&MAINT_DEFAULTS));
    }

    #[test]
    fn maint_file_setting_only_port_keeps_the_rest() {
        let s = parse_with("port = 2201\n", &MAINT_DEFAULTS).unwrap();
        assert_eq!(s, Settings { port: 2201, ..Settings::from_defaults(&MAINT_DEFAULTS) });
        let s = parse_with("name = m2\n", &MAINT_DEFAULTS).unwrap();
        assert_eq!(s.port, 2200);
        assert_eq!(s.control_port, 28891);
        assert_eq!(s.state_dir, Some(PathBuf::from("/data/psshd-maint")));
    }

    #[test]
    fn maint_install_file_parses_to_the_defaults() {
        // What tools/maint-install.sh writes: every value explicit.
        let text = "port = 2200\ncontrol_port = 28891\nname = psshd-maint.elf\nstate_dir = /data/psshd-maint\n";
        assert_eq!(parse_with(text, &MAINT_DEFAULTS).unwrap(), Settings::from_defaults(&MAINT_DEFAULTS));
    }

    // ITEM-161: the two files the install tools put on the console, checked on the Mac.
    #[test]
    fn installed_pseudobsd_conf_parses() {
        let s = parse_with(include_str!("../contrib/etc/psshd/pseudobsd.conf"), &PSEUDOBSD_DEFAULTS).unwrap();
        assert_eq!(s.port, 22);
        assert_eq!(s.name.as_deref(), Some("psshd-pseudobsd"));
        assert_eq!((s.control_port, s.state_dir.clone()), (28890, None));
    }

    #[test]
    fn installed_maint_conf_parses_to_the_maint_defaults() {
        let s = parse_with(include_str!("../contrib/etc/psshd/maint.conf"), &MAINT_DEFAULTS).unwrap();
        assert_eq!(s, Settings::from_defaults(&MAINT_DEFAULTS));
        // Read by a default build by mistake, it still names the maintenance identity in full.
        assert_eq!(parse_with(include_str!("../contrib/etc/psshd/maint.conf"), &PSEUDOBSD_DEFAULTS).unwrap(), s);
    }

    #[test]
    fn maint_pair_rule_still_holds() {
        // Moving half the identity is refused in the maintenance build too:
        // control_port alone could point at PseudoBSD's 28890 while the pid
        // file stays in /data/psshd-maint.
        assert!(matches!(parse_with("control_port = 28890", &MAINT_DEFAULTS), Err(ConfigError::Unpaired)));
        assert!(matches!(parse_with("state_dir = /data/x", &MAINT_DEFAULTS), Err(ConfigError::Unpaired)));
        assert!(matches!(parse_with("port = 28891", &MAINT_DEFAULTS), Err(ConfigError::SamePorts(28891))));
        let s = parse_with("control_port = 28892\nstate_dir = /data/m2", &MAINT_DEFAULTS).unwrap();
        assert_eq!((s.control_port, s.port), (28892, 2200));
    }

    #[test]
    fn rejects_bad_input() {
        for (text, want) in [
            ("bogus = 1", "unknown key"),
            ("port 22", "expected key = value"),
            ("port =", "no value"),
            ("port = 0", "1..65535"),
            ("port = 70000", "1..65535"),
            ("port = -1", "1..65535"),
            ("port = 22\nport = 23", "given twice"),
            ("name = has space", "printable"),
            ("name = abcdefghijklmnopqrst", "printable"),
            ("state_dir = relative/dir", "absolute"),
        ] {
            let e = parse(text).unwrap_err().to_string();
            assert!(e.contains(want), "{:?}: {}", text, e);
        }
        assert!(matches!(parse("port = 28890"), Err(ConfigError::SamePorts(28890))));
        assert!(matches!(parse("control_port = 28891"), Err(ConfigError::Unpaired)));
        assert!(matches!(parse("state_dir = /d"), Err(ConfigError::Unpaired)));
        assert!(matches!(parse("port = 22\nname = x\nstate_dir = /d"), Err(ConfigError::Unpaired)));
    }

    #[test]
    fn name_at_the_kernel_limit_is_accepted() {
        let s = parse("name = abcdefghijklmnopqrs").unwrap();
        assert_eq!(s.name.unwrap().len(), NAME_MAX);
    }

    #[test]
    fn config_arg_forms() {
        assert_eq!(config_arg(os(&[])).unwrap(), (None, vec![]));
        assert_eq!(config_arg(os(&["--config", "/a"])).unwrap().0, Some(PathBuf::from("/a")));
        assert_eq!(config_arg(os(&["--config=/b"])).unwrap().0, Some(PathBuf::from("/b")));
        let (p, ignored) = config_arg(os(&["x", "--config", "/c", "y"])).unwrap();
        assert_eq!(p, Some(PathBuf::from("/c")));
        assert_eq!(ignored, os(&["x", "y"]));
        assert!(matches!(config_arg(os(&["--config"])), Err(ConfigError::MissingArgValue)));
        assert!(matches!(config_arg(os(&["--config="])), Err(ConfigError::MissingArgValue)));
    }

    #[test]
    fn load_missing_file_gives_defaults() {
        let p = temp("missing");
        let l = load(Some(&p)).unwrap();
        assert_eq!(l.settings, Settings::default());
        assert_eq!(l.from, None);
        assert_eq!(l.looked_at, p);
    }

    #[test]
    fn load_reads_the_named_file() {
        let p = temp("named");
        write(&p, "port = 2200\nname = psshd-maint\n", 0o644);
        let l = load(Some(&p)).unwrap();
        assert_eq!(l.settings.port, 2200);
        assert_eq!(l.from, Some(p.clone()));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn load_refuses_a_writable_file() {
        let p = temp("writable");
        write(&p, "port = 2200\n", 0o664);
        assert!(matches!(load(Some(&p)), Err(ConfigError::Writable(_, 0o664))));
        write(&p, "port = 2200\n", 0o646);
        assert!(matches!(load(Some(&p)), Err(ConfigError::Writable(_, 0o646))));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn load_reports_a_parse_error_with_its_line() {
        let p = temp("badline");
        write(&p, "# ok\nport = 2200\nnope\n", 0o600);
        let e = load(Some(&p)).unwrap_err().to_string();
        assert!(e.starts_with("config: line 3:"), "{}", e);
        let _ = fs::remove_file(&p);
    }

    // ITEM-161 review fix: the maintenance build runs on its defaults when its
    // file is bad or unreadable; the default build still stops.
    #[test]
    fn maint_rescues_a_bad_file_default_build_stops() {
        let p = temp("rescue-bad");
        write(&p, "port = 0\n", 0o644);
        let bad = || load(Some(&p));
        assert!(bad().is_err());
        match start_with(bad(), Some(&MAINT_DEFAULTS)) {
            Start::Rescue(s, ConfigError::Line(1, _)) => {
                assert_eq!(s, Settings::from_defaults(&MAINT_DEFAULTS));
                assert_eq!((s.port, s.control_port), (2200, 28891));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(start_with(bad(), None), Start::Stop(ConfigError::Line(1, _))));
        // Group-writable (refused by load) is rescued the same way.
        write(&p, "port = 2200\n", 0o664);
        assert!(matches!(start_with(load(Some(&p)), Some(&MAINT_DEFAULTS)), Start::Rescue(_, ConfigError::Writable(..))));
        // Unreadable: a directory where the file should be.
        fs::remove_file(&p).unwrap();
        fs::create_dir(&p).unwrap();
        assert!(matches!(start_with(load(Some(&p)), Some(&MAINT_DEFAULTS)), Start::Rescue(_, ConfigError::Io(..))));
        assert!(matches!(start_with(load(Some(&p)), None), Start::Stop(ConfigError::Io(..))));
        fs::remove_dir(&p).unwrap();
        // A bad --config argument is rescued too.
        let arg = config_arg(os(&["--config"])).and_then(|(path, _)| load(path.as_deref()));
        assert!(matches!(start_with(arg, Some(&MAINT_DEFAULTS)), Start::Rescue(_, ConfigError::MissingArgValue)));
        // A good file is used as is.
        write(&p, "port = 2201\n", 0o644);
        match start_with(load(Some(&p)), Some(&MAINT_DEFAULTS)) {
            Start::Loaded(l) => assert_eq!(l.settings.port, 2201),
            other => panic!("{other:?}"),
        }
        fs::remove_file(&p).unwrap();
    }

    #[test]
    fn rescue_is_none_in_the_default_build() {
        assert_eq!(RESCUE, None);
    }
}
