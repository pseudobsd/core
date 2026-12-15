//! Password credentials load (ITEM-003 #3.1).
//!
//! Portable library code with a caller-supplied path so it is
//! unit-testable on the host; the daemon passes `PREFIX/etc/psshd/password`
//! through `platform::load_credentials`. The file holds one line,
//! `user:password`, UTF-8, trailing newline optional, and must have no
//! permission bit set outside 0o600.
//!
//! First login (#257.5): when the password file is missing and
//! `authorized_keys` is missing or holds no key line,
//! `load_or_generate_from` writes a generated `psbsd:<password>` line
//! (create-new, mode 0600) and returns it with `generated: true`, so the
//! caller can show it on the console. A present `authorized_keys` with a
//! key line keeps the `Missing` refusal.

use std::fmt;
use std::fs;
use std::io;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rand::RngExt;

/// The user name a generated credential logs in as (#257 decision 7).
pub const FIRST_LOGIN_USER: &str = "psbsd";

/// Characters of a generated password: digits 2-9 and lowercase a-z
/// minus `i`, `l` and `o`, so nothing read off a TV can be confused
/// with `0`/`O` or `1`/`l`/`I`. 31 symbols.
pub const PASSWORD_ALPHABET: &[u8] = b"23456789abcdefghjkmnpqrstuvwxyz";

/// A generated password is two groups of this many alphabet characters
/// joined by `-` (`xxxxx-xxxxx`): 10 random characters, 11 bytes.
pub const PASSWORD_GROUP_LEN: usize = 5;

/// The credential psshd runs with. No `Debug`/`Display`: the password
/// must never reach klog or any log line.
pub struct Credentials {
    pub user: String,
    pub password: Vec<u8>,
    /// True when this start generated the password file (first login):
    /// the caller shows `user` and `password` on the console (#257.6).
    pub generated: bool,
}

/// Why the credentials file was refused. `Display` gives the distinct
/// error strings the daemon logs before exiting.
#[derive(Debug)]
pub enum CredentialsError {
    Missing,
    WorldReadable,
    WorldWritable,
    GroupReadable,
    GroupWritable,
    /// Some other permission bit outside 0o600 (execute bits, setuid, ...).
    BadMode(u32),
    Empty,
    NoSeparator,
    NotUtf8,
    Io(io::Error),
    /// The first-login password file could not be created (#257.5).
    CreateFailed(io::Error),
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("password file missing"),
            Self::WorldReadable => f.write_str("password file world-readable"),
            Self::WorldWritable => f.write_str("password file world-writable"),
            Self::GroupReadable => f.write_str("password file group-readable"),
            Self::GroupWritable => f.write_str("password file group-writable"),
            Self::BadMode(m) => write!(f, "password file bad mode {:o}", m),
            Self::Empty => f.write_str("password file empty"),
            Self::NoSeparator => f.write_str("password file has no ':' separator"),
            Self::NotUtf8 => f.write_str("password file is not valid UTF-8"),
            Self::Io(e) => write!(f, "password file unreadable: {}", e),
            Self::CreateFailed(e) => write!(f, "password file create failed: {}", e),
        }
    }
}

impl std::error::Error for CredentialsError {}

/// Read `user:password` from `path`. Refuses a missing file and any
/// permission bit outside 0o600. Splits on the first ':' (the password
/// may contain more). Logs nothing: neither the password nor any digest of
/// it may reach klog (the daemon logs `psshd: user=<name>` itself).
pub fn load_credentials_from(path: &Path) -> Result<(String, Vec<u8>), CredentialsError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(CredentialsError::Missing),
        Err(e) => return Err(CredentialsError::Io(e)),
    };
    let mode = meta.permissions().mode() & 0o7777;
    if mode & !0o600 != 0 {
        return Err(if mode & 0o004 != 0 {
            CredentialsError::WorldReadable
        } else if mode & 0o002 != 0 {
            CredentialsError::WorldWritable
        } else if mode & 0o040 != 0 {
            CredentialsError::GroupReadable
        } else if mode & 0o020 != 0 {
            CredentialsError::GroupWritable
        } else {
            CredentialsError::BadMode(mode)
        });
    }
    let bytes = fs::read(path).map_err(CredentialsError::Io)?;
    let text = String::from_utf8(bytes).map_err(|_| CredentialsError::NotUtf8)?;
    // Trailing newline optional: strip one "\n" (and a preceding "\r").
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.is_empty() {
        return Err(CredentialsError::Empty);
    }
    let (user, password) = line.split_once(':').ok_or(CredentialsError::NoSeparator)?;
    let password = password.as_bytes().to_vec();
    Ok((user.to_string(), password))
}

/// A new password: `PASSWORD_GROUP_LEN` characters, `-`, then
/// `PASSWORD_GROUP_LEN` more, each drawn uniformly from
/// `PASSWORD_ALPHABET` with `rand::rng()` (ThreadRng: a ChaCha CSPRNG
/// seeded from the OS, the same source as the host key).
pub fn generate_password() -> String {
    let mut rng = rand::rng();
    let mut out = String::with_capacity(2 * PASSWORD_GROUP_LEN + 1);
    for i in 0..2 * PASSWORD_GROUP_LEN {
        if i == PASSWORD_GROUP_LEN {
            out.push('-');
        }
        let c = PASSWORD_ALPHABET[rng.random_range(0..PASSWORD_ALPHABET.len())];
        out.push(c as char);
    }
    out
}

/// True when `path` is missing or holds no key line (every line blank or
/// a `#` comment). Any other read failure counts as present, so an
/// unreadable `authorized_keys` keeps today's refusal rather than adding
/// a password login the operator may not want.
pub fn authorized_keys_absent(path: &Path) -> bool {
    match fs::read(path) {
        Ok(bytes) => bytes.split(|&b| b == b'\n').all(|line| {
            let t = line.trim_ascii();
            t.is_empty() || t.starts_with(b"#")
        }),
        Err(e) => e.kind() == io::ErrorKind::NotFound,
    }
}

/// Load the credential at `password_path`; when that file is missing
/// and `authorized_keys_absent(authorized_keys_path)`, generate a
/// password, write `psbsd:<password>\n` there with mode 0600 through
/// create-new (an exclusive temp file renamed into place; an existing file
/// is checked for just before the rename and loaded instead, and the
/// file is read back after it: the race note in the body) and return
/// it with `generated: true`. Every other error is returned unchanged,
/// so a present `authorized_keys` with a key line keeps `Missing`.
/// Logs nothing.
///
/// #257.13: `first_login_marker` (`first_login::marker_path`) is made
/// before the password file is renamed into place, so no start can leave a
/// generated password with no marker (a restart would then never show it,
/// and the user is locked out). A marker that cannot be made fails the
/// generation (`CreateFailed`, no password file: the next start retries);
/// one made for a rename that then fails is removed again; one made when
/// another start wrote its password first is kept (that start made it too).
pub fn load_or_generate_from(
    password_path: &Path,
    authorized_keys_path: &Path,
    first_login_marker: &Path,
) -> Result<Credentials, CredentialsError> {
    match load_credentials_from(password_path) {
        Ok((user, password)) => return Ok(Credentials { user, password, generated: false }),
        Err(CredentialsError::Missing) if authorized_keys_absent(authorized_keys_path) => {}
        Err(e) => return Err(e),
    }
    let password = generate_password();
    let line = format!("{}:{}\n", FIRST_LOGIN_USER, password);
    // Write a temp file (O_CREAT|O_EXCL, 0600) beside the target, fsync
    // it, then rename(2) it into place, so the target only ever appears
    // whole: a crash or kill mid-write never leaves an empty password file
    // that would refuse every later start. A crash leaves at most the temp,
    // removed here on the next first-login start.
    //
    // Not link(2): the console's /data (Sony's bfs under a nullfs) refuses
    // hard links with EOPNOTSUPP (docs/records/applet-symlinks-171.md), and
    // #257.14's first live install died on it ("password file create
    // failed: Operation not supported (os error 45)", 5 exits, init gave
    // up). rename replaces, so the target is checked absent just before it,
    // and the file is read back after it: if two first starts raced (init
    // holds a single-instance lock, so only a hand-started second psshd
    // can), the last rename wins and this start reports what is on disk,
    // never a password that is not in the file.
    let mut tmp_name = password_path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".new");
    let tmp = password_path.with_file_name(tmp_name);
    let _ = fs::remove_file(&tmp);
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(line.as_bytes()).and_then(|()| f.sync_all()));
    let written = written.and_then(|()| {
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(first_login_marker)
            .map(drop)
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(CredentialsError::CreateFailed(e));
    }
    match fs::symlink_metadata(password_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => {
            // Another start wrote it first (or it cannot be read): use
            // what is there, never replace it. The marker stays: that
            // start made one too.
            let _ = fs::remove_file(&tmp);
            let (user, password) = load_credentials_from(password_path)?;
            return Ok(Credentials { user, password, generated: false });
        }
    }
    if let Err(e) = fs::rename(&tmp, password_path) {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(first_login_marker);
        return Err(CredentialsError::CreateFailed(e));
    }
    let (user, loaded) = load_credentials_from(password_path)?;
    let generated = user == FIRST_LOGIN_USER && loaded == password.as_bytes();
    Ok(Credentials { user, password: loaded, generated })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_file(name: &str, content: &[u8], mode: u32) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("psshd-cred-{}-{}", std::process::id(), name));
        let _ = fs::remove_file(&dir);
        fs::write(&dir, content).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        dir
    }

    fn err_of(name: &str, content: &[u8], mode: u32) -> String {
        let p = temp_file(name, content, mode);
        let e = load_credentials_from(&p).unwrap_err().to_string();
        let _ = fs::remove_file(&p);
        e
    }

    #[test]
    fn happy_path_0600() {
        let p = temp_file("ok", b"alice:s3cret:with colon\n", 0o600);
        let (u, pw) = load_credentials_from(&p).unwrap();
        assert_eq!(u, "alice");
        assert_eq!(pw, b"s3cret:with colon");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn trailing_newline_optional() {
        let p = temp_file("nonl", b"u:p", 0o600);
        assert_eq!(load_credentials_from(&p).unwrap(), ("u".to_string(), b"p".to_vec()));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn world_readable_refused() {
        assert_eq!(err_of("w644", b"u:p\n", 0o644), "password file world-readable");
    }

    #[test]
    fn group_bits_refused() {
        assert_eq!(err_of("g640", b"u:p\n", 0o640), "password file group-readable");
        assert_eq!(err_of("g620", b"u:p\n", 0o620), "password file group-writable");
        assert_eq!(err_of("w602", b"u:p\n", 0o602), "password file world-writable");
        assert_eq!(err_of("x700", b"u:p\n", 0o700), "password file bad mode 700");
    }

    #[test]
    fn missing_refused() {
        let p = std::env::temp_dir().join(format!("psshd-cred-{}-nonexistent", std::process::id()));
        assert_eq!(load_credentials_from(&p).unwrap_err().to_string(), "password file missing");
    }

    #[test]
    fn empty_and_no_separator_are_distinct() {
        let empty = err_of("empty", b"", 0o600);
        let nl = err_of("nl", b"\n", 0o600);
        let nosep = err_of("nosep", b"justapassword\n", 0o600);
        assert_eq!(empty, "password file empty");
        assert_eq!(nl, "password file empty");
        assert_eq!(nosep, "password file has no ':' separator");
        assert_ne!(empty, nosep);
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("psshd-cred-{}-{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn generated_password_alphabet_and_length() {
        for ambiguous in b"0Oo1lIi" {
            assert!(!PASSWORD_ALPHABET.contains(ambiguous), "{}", *ambiguous as char);
        }
        assert_eq!(PASSWORD_ALPHABET.len(), 31);
        for _ in 0..2000 {
            let p = generate_password();
            assert_eq!(p.len(), 2 * PASSWORD_GROUP_LEN + 1);
            for (i, b) in p.bytes().enumerate() {
                if i == PASSWORD_GROUP_LEN {
                    assert_eq!(b, b'-');
                } else {
                    assert!(PASSWORD_ALPHABET.contains(&b), "{p}");
                }
            }
        }
    }

    #[test]
    fn generated_passwords_differ() {
        let a = generate_password();
        let b = generate_password();
        assert_ne!(a, b);
    }

    fn mk(pw: &Path) -> std::path::PathBuf {
        pw.with_file_name("first-login-pending")
    }

    #[test]
    fn marker_is_made_with_the_password() {
        let d = temp_dir("marker");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        assert!(load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap().generated);
        assert!(mk(&pw).exists());
        // A marker that cannot be made: no password file, so the next start retries.
        let d2 = temp_dir("marker-fail");
        let pw2 = d2.join("password");
        fs::create_dir(mk(&pw2)).unwrap();
        let e = load_or_generate_from(&pw2, &ak, &mk(&pw2)).err().unwrap().to_string();
        assert!(e.starts_with("password file create failed: "), "{e}");
        assert!(!pw2.exists());
        assert!(!d2.join("password.new").exists());
        let _ = fs::remove_dir_all(&d);
        let _ = fs::remove_dir_all(&d2);
    }

    #[test]
    fn first_login_writes_0600_and_reloads() {
        let d = temp_dir("gen");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        let c = load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap();
        assert!(c.generated);
        assert_eq!(c.user, "psbsd");
        let mode = fs::metadata(&pw).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o600);
        let mut want = b"psbsd:".to_vec();
        want.extend_from_slice(&c.password);
        want.push(b'\n');
        assert_eq!(fs::read(&pw).unwrap(), want);
        assert!(!d.join("password.new").exists());
        // The next start loads it, not a new one.
        let again = load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap();
        assert!(!again.generated);
        assert_eq!(again.user, "psbsd");
        assert_eq!(again.password, c.password);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn existing_password_file_kept_byte_for_byte() {
        let d = temp_dir("keep");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        let content = b"alice:old:pass\r\n";
        fs::write(&pw, content).unwrap();
        fs::set_permissions(&pw, fs::Permissions::from_mode(0o600)).unwrap();
        let c = load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap();
        assert!(!c.generated);
        assert_eq!((c.user.as_str(), c.password.as_slice()), ("alice", &b"old:pass"[..]));
        assert_eq!(fs::read(&pw).unwrap(), content);
        // A refused existing file is refused, not replaced.
        fs::set_permissions(&pw, fs::Permissions::from_mode(0o644)).unwrap();
        let e = load_or_generate_from(&pw, &ak, &mk(&pw)).err().unwrap().to_string();
        assert_eq!(e, "password file world-readable");
        assert_eq!(fs::read(&pw).unwrap(), content);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn nonempty_authorized_keys_keeps_missing_refusal() {
        let d = temp_dir("ak");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        fs::write(&ak, b"# keys\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA x@y\n").unwrap();
        let e = load_or_generate_from(&pw, &ak, &mk(&pw)).err().unwrap().to_string();
        assert_eq!(e, "password file missing");
        assert!(!pw.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn unreadable_authorized_keys_counts_as_present() {
        let d = temp_dir("akdir");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        fs::create_dir(&ak).unwrap();
        let e = load_or_generate_from(&pw, &ak, &mk(&pw)).err().unwrap().to_string();
        assert_eq!(e, "password file missing");
        assert!(!pw.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn stale_temp_from_a_crash_is_replaced() {
        let d = temp_dir("stale");
        let pw = d.join("password");
        let ak = d.join("authorized_keys");
        fs::write(d.join("password.new"), b"").unwrap();
        let c = load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap();
        assert!(c.generated);
        assert!(!d.join("password.new").exists());
        assert_eq!(fs::metadata(&pw).unwrap().permissions().mode() & 0o7777, 0o600);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_authorized_keys_counts_as_missing() {
        for (i, body) in [&b""[..], b"\n", b"  \n# only a comment\n\t\n"].iter().enumerate() {
            let d = temp_dir(&format!("akempty{i}"));
            let pw = d.join("password");
            let ak = d.join("authorized_keys");
            fs::write(&ak, body).unwrap();
            let c = load_or_generate_from(&pw, &ak, &mk(&pw)).unwrap();
            assert!(c.generated);
            assert!(pw.exists());
            let _ = fs::remove_dir_all(&d);
        }
    }

    /// The console's /data refuses link(2) with EOPNOTSUPP (#257.14 live,
    /// applet-symlinks-171.md); a host test cannot see that, so this keeps
    /// the call out of the generation path.
    #[test]
    fn generation_never_hard_links() {
        let src = include_str!("credentials.rs");
        let body = src.split("#[cfg(test)]").next().unwrap();
        assert!(!body.contains(concat!("hard", "_link(")));
    }

    #[test]
    fn create_failure_is_reported_not_panicked() {
        let d = temp_dir("nodir");
        let pw = d.join("no-such-dir").join("password");
        let ak = d.join("authorized_keys");
        let e = load_or_generate_from(&pw, &ak, &mk(&pw)).err().unwrap().to_string();
        assert!(e.starts_with("password file create failed: "), "{e}");
        let _ = fs::remove_dir_all(&d);
    }
}
