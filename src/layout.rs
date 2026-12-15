// SPDX-License-Identifier: GPL-3.0-or-later
//
//! The on-console directory tree psshd runs in (ITEM-027 #27.6,
//! docs/decisions/0002-filesystem-layout.md "Who creates the directories").
//!
//! psshd creates the tree at start, idempotently, so a psshd deployed alone
//! (no init, no install step) still has a `home/` for its children's cwd and
//! a `tmp/` for `TMPDIR`. Portable: the host tests run it against a temp
//! prefix.

use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

/// The prefix as a literal, for `concat!`. The ONE place the prefix string is
/// written (ITEM-148 #148.2). The `test-prefix` feature (#148.3) switches it to
/// `/data/pseudobsd-test`, so a test build never touches the operator's tree.
/// Exported so `init` and `contrib/sh` (which depend on this crate) and the
/// `#[path]`-including host-tests crate build their paths from it too.
#[cfg(not(feature = "test-prefix"))]
#[macro_export]
macro_rules! pseudobsd_prefix {
    () => {
        "/data/pseudobsd"
    };
}

/// The `test-prefix` arm of [`pseudobsd_prefix`] (see above).
#[cfg(feature = "test-prefix")]
#[macro_export]
macro_rules! pseudobsd_prefix {
    () => {
        "/data/pseudobsd-test"
    };
}

/// The prefix everything lives under.
pub const PREFIX: &str = pseudobsd_prefix!();

/// Directories under the prefix, with the mode each is created at. `etc/psshd`
/// holds the password and host key, so it is 0700 (a shell user listing `etc/`
/// does not see them). Parents come before children.
const TREE: &[(&str, u32)] = &[
    ("bin", 0o755),
    ("etc", 0o755),
    ("etc/psshd", 0o700),
    ("home", 0o755),
    ("tmp", 0o755),
    ("run", 0o755),
];

/// Create `prefix` and the tree under it. Existing directories (and their
/// modes) are left alone. Returns every error as `(directory, error)` so the
/// caller can klog them and carry on with what exists: a half-made tree is
/// never fatal here.
pub fn ensure_tree(prefix: &Path) -> Vec<(String, io::Error)> {
    let mut errs = Vec::new();
    let mut make = |p: &Path, mode: u32| {
        if p.is_dir() {
            return;
        }
        if let Err(e) = fs::DirBuilder::new().recursive(true).mode(mode).create(p) {
            errs.push((p.display().to_string(), e));
        }
    };
    make(prefix, 0o755);
    for (rel, mode) in TREE {
        make(&prefix.join(rel), *mode);
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_prefix(tag: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-layout-{}-{}", tag, std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn creates_the_whole_tree_with_private_etc_psshd() {
        let p = temp_prefix("create");
        let errs = ensure_tree(&p);
        assert!(errs.is_empty(), "{:?}", errs);
        for d in ["bin", "etc", "etc/psshd", "home", "tmp", "run"] {
            assert!(p.join(d).is_dir(), "{} missing", d);
        }
        let mode = fs::metadata(p.join("etc/psshd")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn is_idempotent_and_keeps_existing_modes() {
        let p = temp_prefix("idem");
        assert!(ensure_tree(&p).is_empty());
        fs::set_permissions(p.join("etc/psshd"), fs::Permissions::from_mode(0o750)).unwrap();
        fs::write(p.join("home/keep"), b"x").unwrap();
        assert!(ensure_tree(&p).is_empty());
        let mode = fs::metadata(p.join("etc/psshd")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o750);
        assert!(p.join("home/keep").is_file());
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn reports_an_error_when_the_prefix_is_a_file() {
        let p = temp_prefix("file");
        fs::write(&p, b"x").unwrap();
        let errs = ensure_tree(&p);
        assert!(!errs.is_empty());
        let _ = fs::remove_file(&p);
    }
}
