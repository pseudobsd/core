//! #171: the real OpenSSH `sftp` client creating symlinks on psshd's SFTP backend. The
//! client sends SSH_FXP_SYMLINK's two paths in the reverse of the draft's order, which a
//! test written against the russh-sftp client cannot show. `sftp -D` runs the server as a
//! local child: no ssh, no network. Skipped, saying so, where there is no `sftp`.

use std::fs;
use std::path::Path;
use std::process::Command;

#[test]
fn openssh_sftp_symlink_makes_a_relative_link() {
    let dir = std::env::temp_dir().join(format!("psshd-sftp-openssh-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::write(dir.join("bin/coreutils"), b"elf\n").unwrap();
    // As tools/pseudobsd-install.sh writes them: a bare target, an absolute link path, and
    // `-rm` first, over an older install's full copy (cat) or nothing at all (sort). The
    // `get` reads through the link; the `rm` of a link must leave its target alone.
    let bin = dir.join("bin");
    fs::write(bin.join("cat"), b"an older copy\n").unwrap();
    let batch = format!(
        "-rm {0}/sort\nsymlink coreutils {0}/sort\n-rm {0}/cat\nln -s coreutils {0}/cat\n\
         get {0}/sort {1}/through\nsymlink coreutils {0}/gone\nrm {0}/gone\n",
        bin.display(),
        dir.display()
    );
    fs::write(dir.join("batch"), batch).unwrap();

    let out = Command::new("sftp")
        .arg("-D")
        .arg(env!("CARGO_BIN_EXE_sftp-stdio"))
        .arg("-b")
        .arg(dir.join("batch"))
        .current_dir(&dir)
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("SKIPPED: no sftp client on this host");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        Err(e) => panic!("sftp: {e}"),
    };
    assert!(
        out.status.success(),
        "sftp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    for name in ["sort", "cat"] {
        assert_eq!(fs::read_link(bin.join(name)).unwrap(), Path::new("coreutils"), "{name}");
        assert_eq!(fs::read(bin.join(name)).unwrap(), b"elf\n", "{name}");
    }
    assert_eq!(fs::read(bin.join("coreutils")).unwrap(), b"elf\n");
    assert_eq!(fs::read(dir.join("through")).unwrap(), b"elf\n");
    assert!(fs::symlink_metadata(bin.join("gone")).is_err());
    fs::remove_dir_all(&dir).unwrap();
}
