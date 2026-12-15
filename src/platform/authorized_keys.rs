//! SSH public-key authorization (ITEM-022).
//!
//! Portable library code with a caller-supplied path so it is
//! unit-testable on the host; the daemon passes
//! `PREFIX/etc/psshd/authorized_keys` through `platform::load_authorized_keys`.
//!
//! The file is OpenSSH `authorized_keys` format without options: one
//! `<algorithm> <base64> [comment]` line per key (for example
//! `ssh-ed25519 AAAA... me@laptop`). Blank lines and lines starting with
//! `#` are skipped. A line that does not parse (including one with a
//! leading options field such as `command="..."`, which psshd does not
//! support) is skipped with a klog line naming its line number; the other
//! keys still load. Parsing is `russh::keys::PublicKey::from_openssh`
//! (the `ssh-key` crate russh re-exports), not a hand parser.
//!
//! Permission rule: a missing file means key auth is off. A file that is
//! group- or world-writable is refused (someone else could add a key) and
//! authorizes nothing. Neither stops the daemon: password auth stays the
//! recovery path. Read bits are fine; public keys are not secret.
//!
//! russh calls `Handler::auth_publickey` only after it has verified the
//! client's signature with the offered key (russh 0.65.2
//! `src/server/encrypted.rs`, `Verifier::verify` before
//! `handler.auth_publickey`), so the only question here is "is this key
//! listed for this user".

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use russh::keys::PublicKey;
use russh::{MethodKind, MethodSet};

use super::klog;

/// Why the authorized_keys file authorizes nothing. `Display` gives the
/// distinct strings the daemon logs.
#[derive(Debug)]
pub enum AuthorizedKeysError {
    Missing,
    GroupWritable,
    WorldWritable,
    NotUtf8,
    Io(io::Error),
}

impl fmt::Display for AuthorizedKeysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("authorized_keys missing, key auth off"),
            Self::GroupWritable => {
                f.write_str("authorized_keys group-writable, refused, key auth off")
            }
            Self::WorldWritable => {
                f.write_str("authorized_keys world-writable, refused, key auth off")
            }
            Self::NotUtf8 => f.write_str("authorized_keys is not valid UTF-8, key auth off"),
            Self::Io(e) => write!(f, "authorized_keys unreadable, key auth off: {}", e),
        }
    }
}

impl std::error::Error for AuthorizedKeysError {}

/// Parse authorized_keys text: one key per line, `#` comments and blank
/// lines skipped, a malformed line skipped (klog names its 1-based line
/// number, never its contents) without dropping the others.
pub fn parse_authorized_keys(text: &str) -> Vec<PublicKey> {
    let mut keys = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match PublicKey::from_openssh(line) {
            Ok(k) => keys.push(k),
            Err(e) => klog(&format!(
                "psshd: authorized_keys line {} skipped: {}",
                i + 1,
                e
            )),
        }
    }
    keys
}

/// Load and parse the authorized_keys file at `path`. Refuses a missing
/// file and a group/world-writable one (see the module doc). Logs
/// `psshd: authorized_keys loaded keys=<n>` on success.
pub fn load_authorized_keys_from(path: &Path) -> Result<Vec<PublicKey>, AuthorizedKeysError> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(AuthorizedKeysError::Missing)
        }
        Err(e) => return Err(AuthorizedKeysError::Io(e)),
    };
    let mode = meta.permissions().mode();
    if mode & 0o002 != 0 {
        return Err(AuthorizedKeysError::WorldWritable);
    }
    if mode & 0o020 != 0 {
        return Err(AuthorizedKeysError::GroupWritable);
    }
    let bytes = fs::read(path).map_err(AuthorizedKeysError::Io)?;
    let text = String::from_utf8(bytes).map_err(|_| AuthorizedKeysError::NotUtf8)?;
    let keys = parse_authorized_keys(&text);
    klog(&format!("psshd: authorized_keys loaded keys={}", keys.len()));
    Ok(keys)
}

/// Is `key` one of `keys`? Compares key material only (algorithm and
/// key data), not the comment.
pub fn is_authorized(keys: &[PublicKey], key: &PublicKey) -> bool {
    keys.iter().any(|k| k.key_data() == key.key_data())
}

/// The whole publickey auth decision for psshd's single configured user:
/// accept only when `user` is `configured_user` and `key` is listed.
pub fn authorize(configured_user: &str, keys: &[PublicKey], user: &str, key: &PublicKey) -> bool {
    user == configured_user && is_authorized(keys, key)
}

/// The auth methods psshd advertises (ITEM-055): exactly the ones its
/// handler implements, `password` and `publickey`. russh's default
/// (`MethodSet::server_supported()`) also lists `keyboard-interactive`,
/// which the handler never implements, so a client that picked it was
/// always refused. MethodSet in russh 0.65 is a Vec wrapper, not bitflags;
/// the constructor is `From<&[MethodKind]>`.
pub fn advertised_methods() -> MethodSet {
    MethodSet::from(&[MethodKind::Password, MethodKind::PublicKey][..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use russh::keys::{Algorithm, PrivateKey};

    // Fixed public keys. ED25519 is the example in ssh-key's
    // `PublicKey::from_openssh` doc; RSA is a throwaway 2048-bit key from
    // `ssh-keygen -t rsa -b 2048 -C rsa@test` (public half only, private
    // half discarded).
    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti foo@bar.com";
    const RSA: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCxDhERJ8APGV2bTSSzcYFHeGGlQUPx42IkeQvGW/gUfPno6ntavMIxh8SkgdvoeIU/UGLPFogXcoDPa/mi2n3EZ8I4CKiUaFQwBA00cVLXMLhASmSNc9bdAluv3exLjMxltPSOCSoHm62USGWFmeHO/mhSRIX+QTHN66zsYfVJ92eZQLYEyjM7hxIX8P3SlEajaUeKzX0eiezSmUvXbfGIzyOJw2jl35zCV/2QzyzzD+wXP5IRjzNZan6gX58oxxqTiBYPK04z0kNYfQDQk0Tj8pMQXf/LFXfRfDpvROT0gO6BZxWiJlsTlpMp9GxYqXrJvL2RLvJLC9aZpMIwYO9z rsa@test";

    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("psshd-ak-{}-{}", std::process::id(), name))
    }

    fn temp_file(name: &str, content: &str, mode: u32) -> std::path::PathBuf {
        let p = temp_path(name);
        let _ = fs::remove_file(&p);
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn ed25519_random() -> PrivateKey {
        PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn ed25519_and_rsa_lines_accepted() {
        let keys = parse_authorized_keys(&format!("{}\n{}\n", ED25519, RSA));
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].algorithm(), Algorithm::Ed25519);
        assert!(matches!(keys[1].algorithm(), Algorithm::Rsa { .. }));
        let want_rsa = PublicKey::from_openssh(RSA).unwrap();
        assert!(is_authorized(&keys, &want_rsa));
    }

    #[test]
    fn comments_and_blank_lines_skipped() {
        let text = format!("# my keys\n\n   \n  # indented comment\n{}\n\n", ED25519);
        assert_eq!(parse_authorized_keys(&text).len(), 1);
    }

    #[test]
    fn malformed_line_skipped_others_kept() {
        let other = ed25519_random().public_key().to_openssh().unwrap();
        let text = format!(
            "{}\nssh-ed25519 not-base64!!\ncommand=\"x\" {}\ngarbage\n{}\n",
            ED25519, ED25519, other
        );
        let keys = parse_authorized_keys(&text);
        assert_eq!(keys.len(), 2);
        assert!(is_authorized(&keys, &PublicKey::from_openssh(ED25519).unwrap()));
        assert!(is_authorized(&keys, &PublicKey::from_openssh(&other).unwrap()));
    }

    #[test]
    fn unknown_key_rejected() {
        let keys = parse_authorized_keys(ED25519);
        let stranger = ed25519_random();
        assert!(!is_authorized(&keys, stranger.public_key()));
    }

    #[test]
    fn comment_does_not_matter() {
        let keys = parse_authorized_keys(ED25519);
        let mut renamed = PublicKey::from_openssh(ED25519).unwrap();
        renamed.set_comment("someone-else");
        assert!(is_authorized(&keys, &renamed));
    }

    #[test]
    fn empty_or_missing_file_authorizes_nothing() {
        let any = PublicKey::from_openssh(ED25519).unwrap();
        let p = temp_file("empty", "", 0o600);
        let keys = load_authorized_keys_from(&p).unwrap();
        assert!(keys.is_empty());
        assert!(!is_authorized(&keys, &any));
        let _ = fs::remove_file(&p);

        let missing = temp_path("nonexistent");
        let _ = fs::remove_file(&missing);
        let e = load_authorized_keys_from(&missing).unwrap_err();
        assert!(matches!(e, AuthorizedKeysError::Missing));
        assert_eq!(e.to_string(), "authorized_keys missing, key auth off");
    }

    #[test]
    fn group_or_world_writable_refused() {
        let p = temp_file("g660", ED25519, 0o660);
        let e = load_authorized_keys_from(&p).unwrap_err();
        assert_eq!(e.to_string(), "authorized_keys group-writable, refused, key auth off");
        let _ = fs::remove_file(&p);

        let p = temp_file("w602", ED25519, 0o602);
        let e = load_authorized_keys_from(&p).unwrap_err();
        assert_eq!(e.to_string(), "authorized_keys world-writable, refused, key auth off");
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn readable_modes_load() {
        for mode in [0o600, 0o644, 0o400] {
            let p = temp_file(&format!("r{:o}", mode), ED25519, mode);
            assert_eq!(load_authorized_keys_from(&p).unwrap().len(), 1, "mode {:o}", mode);
            let _ = fs::remove_file(&p);
        }
    }

    // Host-side end-to-end of the decision: a freshly generated ed25519
    // key written to a 0600 file as its OpenSSH line is accepted for the
    // configured user only; another key and another user are refused.
    #[test]
    fn generated_key_end_to_end() {
        let client = ed25519_random();
        let mut line = client.public_key().to_openssh().unwrap();
        line.push_str(" client@host\n");
        let p = temp_file("e2e", &format!("# test\n{}", line), 0o600);
        let keys = load_authorized_keys_from(&p).unwrap();
        let _ = fs::remove_file(&p);

        assert!(authorize("root", &keys, "root", client.public_key()));
        assert!(!authorize("root", &keys, "alice", client.public_key()));
        assert!(!authorize("root", &keys, "root", ed25519_random().public_key()));
        assert!(!authorize("root", &[], "root", client.public_key()));
    }
}
