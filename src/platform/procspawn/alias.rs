// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Multicall alias files (ITEM-176).
//!
//! The console's `/data` refuses both symlinks and hard links (EOPNOTSUPP,
//! `docs/records/applet-symlinks-171.md`), and payload ELFs never go
//! through the kernel's `execve` (ENOEXEC, `docs/pseudobsd.md` D11), so an
//! applet name cannot point at its multicall binary by any filesystem or
//! kernel means. An alias file does it in the spawn library instead: a
//! small text file in `bin/` whose first line is
//!
//! ```text
//! #!pseudobsd-multicall <multicall-name>\n
//! ```
//!
//! When the program file the spawn path maps does not start with the ELF
//! magic and does start with that line, the spawn path loads
//! `<the alias file's own directory>/<multicall-name>` instead. `argv` is
//! left exactly as the caller built it, so `argv[0]` stays the invoked
//! applet name and the multicall dispatches on it. A real ELF pays nothing
//! extra: the test is on the first 4 bytes, already mapped.
//!
//! The magic cannot collide with a real script line (`#!/path`): it has no
//! `/` after `#!`. A target that is itself an alias is refused (no chains);
//! a target that is not an ELF is refused. Anything else that is not an ELF
//! (a real script, garbage) is handed back unchanged, so the loader reports
//! it exactly as before.
//!
//! Pure parsing (`parse`) plus one file-level helper (`open_program`);
//! compiles on the host and is tested by the `host-tests/` crate.

use std::io;
use std::path::Path;

use super::elf::ELF_MAGIC;
use super::mmap_elf::MmapElf;

/// The first bytes of an alias file, up to and including the space before
/// the multicall name.
pub const ALIAS_MAGIC: &[u8] = b"#!pseudobsd-multicall ";

/// The most bytes of the file the alias line may span (magic, name and
/// the closing `\n`).
pub const ALIAS_MAX: usize = 64;

/// The multicall name an alias file names, or `None` when `bytes` is not
/// an alias file.
///
/// Matches only when the first `ALIAS_MAX` bytes hold `ALIAS_MAGIC`, then a
/// non-empty name of ASCII letters, digits, `.`, `_` or `-` (never `.` or
/// `..`, never a `/`), then `\n`. Anything after the `\n` is ignored.
pub fn parse(bytes: &[u8]) -> Option<&str> {
    let head = &bytes[..bytes.len().min(ALIAS_MAX)];
    let rest = head.strip_prefix(ALIAS_MAGIC)?;
    let nl = rest.iter().position(|&b| b == b'\n')?;
    let name = &rest[..nl];
    if name.is_empty() || name == b"." || name == b".." {
        return None;
    }
    if !name
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    // All bytes are ASCII (checked above), so this cannot fail.
    std::str::from_utf8(name).ok()
}

/// Map the program file at `path` for the loader, following one alias.
///
/// - An ELF: its own mapping.
/// - An alias file: the mapping of `<dir of path>/<name>`. Errors when that
///   target is missing (the open's own error kind), is itself an alias, or
///   is not an ELF (`InvalidData`).
/// - Anything else: its own mapping, unchanged, for the loader to refuse as
///   before.
pub fn open_program(path: &Path) -> io::Result<MmapElf> {
    let map = MmapElf::open(path)?;
    let target = {
        let bytes = map.as_bytes();
        if bytes.starts_with(&ELF_MAGIC) {
            return Ok(map);
        }
        match parse(bytes) {
            Some(name) => path.parent().unwrap_or(Path::new("")).join(name),
            None => return Ok(map),
        }
    };
    drop(map);
    let tmap = MmapElf::open(&target).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "alias {}: target {}: {e}",
                path.display(),
                target.display()
            ),
        )
    })?;
    let tbytes = tmap.as_bytes();
    if parse(tbytes).is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "alias {}: target {} is itself an alias (no chains)",
                path.display(),
                target.display()
            ),
        ));
    }
    if !tbytes.starts_with(&ELF_MAGIC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "alias {}: target {} is not an ELF",
                path.display(),
                target.display()
            ),
        ));
    }
    Ok(tmap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn parse_matches_the_alias_line() {
        assert_eq!(parse(b"#!pseudobsd-multicall coreutils\n"), Some("coreutils"));
        assert_eq!(
            parse(b"#!pseudobsd-multicall zsshd-cmds\nignored tail"),
            Some("zsshd-cmds")
        );
        assert_eq!(parse(b"#!pseudobsd-multicall sh.elf\n"), Some("sh.elf"));
    }

    #[test]
    fn parse_rejects_everything_else() {
        // A real script, an ELF, empty and short files.
        assert_eq!(parse(b"#!/bin/sh\necho hi\n"), None);
        assert_eq!(parse(b"\x7fELF\x02\x01\x01"), None);
        assert_eq!(parse(b""), None);
        assert_eq!(parse(b"#!pseudo"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall "), None);
        // No newline.
        assert_eq!(parse(b"#!pseudobsd-multicall coreutils"), None);
        // Empty name, dot names, a slash, a space, a CR.
        assert_eq!(parse(b"#!pseudobsd-multicall \n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall .\n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall ..\n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall ../coreutils\n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall /data/x\n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall a b\n"), None);
        assert_eq!(parse(b"#!pseudobsd-multicall coreutils\r\n"), None);
        // Magic missing its space.
        assert_eq!(parse(b"#!pseudobsd-multicallcoreutils\n"), None);
    }

    #[test]
    fn parse_reads_at_most_alias_max_bytes() {
        // Magic (22 bytes) + 41-byte name + '\n' = 64 bytes: fits.
        let mut ok = ALIAS_MAGIC.to_vec();
        ok.extend_from_slice(&vec![b'a'; ALIAS_MAX - ALIAS_MAGIC.len() - 1]);
        ok.push(b'\n');
        assert_eq!(ok.len(), ALIAS_MAX);
        assert!(parse(&ok).is_some());
        // One byte longer: the '\n' falls past ALIAS_MAX.
        let mut long = ALIAS_MAGIC.to_vec();
        long.extend_from_slice(&vec![b'a'; ALIAS_MAX - ALIAS_MAGIC.len()]);
        long.push(b'\n');
        assert_eq!(parse(&long), None);
    }

    /// A fresh, empty directory under the system temp dir.
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "psshd-alias-176-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Bytes that start with the ELF magic (the loader is not run here).
    fn fake_elf() -> Vec<u8> {
        let mut v = ELF_MAGIC.to_vec();
        v.extend_from_slice(b"\x02\x01\x01 fake payload");
        v
    }

    #[test]
    fn open_program_elf_is_unchanged() {
        let d = scratch("elf");
        std::fs::write(d.join("coreutils"), fake_elf()).unwrap();
        let m = open_program(&d.join("coreutils")).unwrap();
        assert_eq!(m.as_bytes(), fake_elf().as_slice());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_program_follows_one_alias_in_its_own_dir() {
        let d = scratch("follow");
        std::fs::write(d.join("coreutils"), fake_elf()).unwrap();
        std::fs::write(d.join("basename"), b"#!pseudobsd-multicall coreutils\n").unwrap();
        let m = open_program(&d.join("basename")).unwrap();
        assert_eq!(m.as_bytes(), fake_elf().as_slice());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_program_missing_target_is_not_found() {
        let d = scratch("missing");
        std::fs::write(d.join("basename"), b"#!pseudobsd-multicall coreutils\n").unwrap();
        let e = open_program(&d.join("basename")).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(e.to_string().contains("target"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_program_target_not_elf_is_refused() {
        let d = scratch("notelf");
        std::fs::write(d.join("coreutils"), b"#!/bin/sh\n").unwrap();
        std::fs::write(d.join("basename"), b"#!pseudobsd-multicall coreutils\n").unwrap();
        let e = open_program(&d.join("basename")).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("not an ELF"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_program_alias_to_alias_is_refused() {
        let d = scratch("chain");
        std::fs::write(d.join("coreutils"), fake_elf()).unwrap();
        std::fs::write(d.join("mid"), b"#!pseudobsd-multicall coreutils\n").unwrap();
        std::fs::write(d.join("basename"), b"#!pseudobsd-multicall mid\n").unwrap();
        let e = open_program(&d.join("basename")).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("no chains"), "{e}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn open_program_other_non_elf_is_handed_back_unchanged() {
        let d = scratch("script");
        std::fs::write(d.join("script"), b"#!/bin/sh\necho hi\n").unwrap();
        let m = open_program(&d.join("script")).unwrap();
        assert_eq!(m.as_bytes(), b"#!/bin/sh\necho hi\n");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
