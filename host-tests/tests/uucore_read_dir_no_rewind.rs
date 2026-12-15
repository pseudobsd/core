//! ITEM-170: uucore's `DirFd::read_dir` (the path `rm -r`, `du`, `chmod -R`,
//! `chown -R` and `chgrp -R` take) must never call `rewinddir(3)`.
//!
//! On the PS5, ps5-std-rt replaces `fdopendir`/`readdir`/`closedir`/`dirfd`
//! with its own `Dir` struct but not `rewinddir`, so the SDK libc's
//! `rewinddir` -> `_seekdir` runs on a struct it does not own and SIGSEGVs
//! (`rm -rf` of a non-empty directory, crash dump NPXS40158_1796764845;
//! docs/records/dir-rewind-170.md). nix's borrowing `Dir::iter()` calls
//! `rewinddir` on drop; the vendored uucore uses the owning iterator and an
//! `lseek` instead.
//!
//! The host's own `rewinddir` is harmless, so this test binary defines its own
//! `rewinddir`, which the linker prefers to libc's for every call made from
//! this binary (nix's included), and counts the calls. A control step checks
//! that the counter really sees a direct `libc::rewinddir` call, so a pass is
//! not vacuous.

use std::collections::BTreeSet;
use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicUsize, Ordering};

use uucore::safe_traversal::{DirFd, SymlinkBehavior};

static REWINDS: AtomicUsize = AtomicUsize::new(0);

/// Counts calls instead of rewinding. libc names the x86_64 macOS symbol
/// `rewinddir$INODE64` (libc crate `src/unix/mod.rs`), so export that name there.
#[cfg_attr(
    all(target_os = "macos", target_arch = "x86_64"),
    export_name = "rewinddir$INODE64"
)]
#[cfg_attr(not(all(target_os = "macos", target_arch = "x86_64")), no_mangle)]
pub extern "C" fn rewinddir(_dirp: *mut libc::DIR) {
    REWINDS.fetch_add(1, Ordering::SeqCst);
}

fn scratch_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("psshd-170-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    d
}

#[test]
fn read_dir_never_rewinds_and_reads_twice() {
    let d = scratch_dir("readdir");
    for name in ["a", "b", "g"] {
        std::fs::write(d.join(name), b"x").unwrap();
    }

    // Control: the interposer sees a direct libc::rewinddir call.
    let cpath = CString::new(d.as_os_str().as_bytes()).unwrap();
    let dirp = unsafe { libc::opendir(cpath.as_ptr()) };
    assert!(!dirp.is_null());
    unsafe {
        libc::rewinddir(dirp);
        libc::closedir(dirp);
    }
    assert_eq!(
        REWINDS.swap(0, Ordering::SeqCst),
        1,
        "the test's rewinddir did not intercept libc::rewinddir"
    );

    let want: BTreeSet<OsString> = ["a", "b", "g"].iter().map(OsString::from).collect();
    let dir_fd = DirFd::open(&d, SymlinkBehavior::Follow).unwrap();
    let first: BTreeSet<OsString> = dir_fd.read_dir().unwrap().into_iter().collect();
    // The second read on the same DirFd sees every entry again: read_dir
    // seeks the shared file offset back to 0 itself.
    let second: BTreeSet<OsString> = dir_fd.read_dir().unwrap().into_iter().collect();
    let rewinds = REWINDS.load(Ordering::SeqCst);
    drop(dir_fd);
    let _ = std::fs::remove_dir_all(&d);

    assert_eq!(first, want);
    assert_eq!(second, want);
    assert_eq!(rewinds, 0, "DirFd::read_dir called rewinddir {rewinds} time(s)");
}
