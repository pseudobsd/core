//! Host key load-or-generate (ITEM-002 #2.4).
//!
//! Pure library code with a caller-supplied path so it is unit-testable
//! on the host; the daemon passes `PREFIX/etc/psshd/host_key.ed25519`.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, HashAlg, PrivateKey};

use super::klog;

/// Load the ed25519 host key at `path`, or generate one and write it
/// there with mode 0600 if the file does not exist. Logs the
/// `SHA256:...` fingerprint (the same string `ssh-keygen -lf` prints)
/// via klog. Errors if an existing file cannot be parsed (never
/// overwrites an existing file) or the new key cannot be written.
pub fn host_key_load_or_generate(path: &Path) -> io::Result<PrivateKey> {
    let (key, origin) = match fs::read(path) {
        Ok(bytes) => {
            let key = PrivateKey::from_openssh(&bytes)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            (key, "loaded")
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519)
                .map_err(|e| io::Error::other(e.to_string()))?;
            // write_openssh_file does not create parent dirs; first boot
            // on a console with no PREFIX/etc/psshd needs the parent made (0700).
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
                }
            }
            // write_openssh_file creates the file with mode 0600 on unix.
            key.write_openssh_file(path, LineEnding::LF)
                .map_err(|e| io::Error::other(e.to_string()))?;
            (key, "generated")
        }
        Err(e) => return Err(e),
    };
    klog(&format!(
        "psshd: host key {} {}",
        origin,
        key.public_key().fingerprint(HashAlg::Sha256)
    ));
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    #[test]
    fn host_key_generate_then_reload() {
        let dir = std::env::temp_dir().join(format!("psshd-hk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("host_key.ed25519");
        let _ = fs::remove_file(&path);

        let k1 = host_key_load_or_generate(&path).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let mtime = meta.modified().unwrap();

        std::thread::sleep(std::time::Duration::from_millis(50));
        let k2 = host_key_load_or_generate(&path).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());
        assert_eq!(k1.to_bytes().unwrap().as_slice(), k2.to_bytes().unwrap().as_slice());
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), mtime);

        // Fingerprint must match ssh-keygen's.
        let fp = k1.public_key().fingerprint(HashAlg::Sha256).to_string();
        assert!(fp.starts_with("SHA256:") && !fp.ends_with('='));
        match Command::new("ssh-keygen").arg("-lf").arg(&path).output() {
            Ok(out) if out.status.success() => {
                let s = String::from_utf8_lossy(&out.stdout);
                assert_eq!(s.split_whitespace().nth(1), Some(fp.as_str()), "ssh-keygen: {s}");
            }
            other => panic!("ssh-keygen -lf unavailable or failed: {other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_key_creates_missing_parent_dir() {
        let root = std::env::temp_dir().join(format!("psshd-hk-np-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let parent = root.join("psshd");
        assert!(!parent.exists());
        let path = parent.join("host_key.ed25519");

        let k1 = host_key_load_or_generate(&path).unwrap();
        assert_eq!(fs::metadata(&parent).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let k2 = host_key_load_or_generate(&path).unwrap();
        assert_eq!(k1.public_key(), k2.public_key());
        let _ = fs::remove_dir_all(&root);
    }
}
