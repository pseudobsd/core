//! Child-safe helpers shared by the rescue builtins (`ls`, `cat`, `cp`,
//! `rm`, `mkdir`, `ps`, `kill`, and the ones after them). Child-safe: see `super` (mod.rs) for
//! the rules. Everything here lives on the stack, except the one 64 KiB
//! `getdents` buffer, a static (`DIRENT_BUF` says why): no heap, no std
//! lock, no panic path (slices are taken with `get`, never by index).
//!
//! Why raw syscalls on the console: the PS5 payload SDK v0.45 headers
//! describe a FreeBSD 11 ABI (`sys/stat.h` `struct stat` has a 32-bit
//! `ino_t`/`dev_t` and a 16-bit `nlink_t`; `sys/dirent.h` `struct dirent`
//! has a 32-bit `d_fileno` and an 8-bit `d_namlen`), while the `libc`
//! crate (0.2.191, build.rs) defaults to the FreeBSD 12 layouts. So on the
//! console `stat`, `lstat`, `fstat` and `getdents` go through
//! `libc::syscall` with this file's own FreeBSD 11 `repr(C)` structs, and
//! the layout is pinned by a size assert. Calls that take no struct
//! (`open`, `write`, `mkdir`, `unlink`, `rmdir`) use the `libc` crate's
//! functions on both sides; the `O_*` flags they take are pinned against
//! the SDK's `sys/fcntl.h` by const asserts below. On the host (tests) the `libc` crate's own `lstat` and
//! `opendir`/`readdir` are used; `readdir` may allocate there, which is
//! fine because host tests run the builtin in the test process, not in a
//! forked child.

use core::ffi::c_int;
use std::io::Write;

/// Largest path (with its NUL) a builtin accepts: FreeBSD `PATH_MAX`.
pub const PATH_CAP: usize = 1024;

/// The calling thread's errno, read without allocating.
pub fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

// ---- NUL-terminated path on the stack ---------------------------------

/// Largest directory-entry name (with its NUL): FreeBSD `NAME_MAX` + 1
/// (the FreeBSD 11 `d_namlen` is a `u8`).
pub const NAME_CAP: usize = 256;

/// A NUL-terminated path in a fixed stack buffer. `push`/`pop` let a tree
/// walk reuse one buffer for every depth instead of one per level.
pub struct CPath {
    buf: [u8; PATH_CAP],
    len: usize,
}

impl CPath {
    /// `s` plus a NUL. `Err(ENAMETOOLONG)` if it does not fit,
    /// `Err(EINVAL)` if `s` holds a NUL byte.
    pub fn new(s: &[u8]) -> Result<CPath, i32> {
        CPath::join(s, &[])
    }

    /// `dir` + `/` + `name` plus a NUL (no `/` added when `name` is empty
    /// or `dir` already ends in one). Errors as `new`.
    pub fn join(dir: &[u8], name: &[u8]) -> Result<CPath, i32> {
        let mut p = CPath {
            buf: [0; PATH_CAP],
            len: 0,
        };
        p.append(dir)?;
        p.push(name)?;
        Ok(p)
    }

    /// Append raw bytes, keeping the NUL after them. On error the path is
    /// unchanged.
    fn append(&mut self, s: &[u8]) -> Result<(), i32> {
        if s.contains(&0) {
            return Err(libc::EINVAL);
        }
        // Keep one byte for the NUL.
        if self.len + s.len() + 1 > PATH_CAP {
            return Err(libc::ENAMETOOLONG);
        }
        for &b in s {
            if let Some(slot) = self.buf.get_mut(self.len) {
                *slot = b;
            }
            self.len += 1;
        }
        if let Some(slot) = self.buf.get_mut(self.len) {
            *slot = 0;
        }
        Ok(())
    }

    /// Append `/` + `name` (no `/` when `name` is empty or the path is
    /// empty or already ends in one). On error the path is unchanged.
    pub fn push(&mut self, name: &[u8]) -> Result<(), i32> {
        let old = self.len;
        if !name.is_empty() && self.len > 0 && self.as_bytes().last() != Some(&b'/') {
            self.append(b"/")?;
        }
        if let Err(e) = self.append(name) {
            self.truncate(old);
            return Err(e);
        }
        Ok(())
    }

    /// Undo one `push` of a non-empty, `/`-free name: cut at the last `/`,
    /// but never below `floor` (the length of the walk's root, which keeps
    /// a root ending in `/` intact).
    pub fn pop(&mut self, floor: usize) {
        let cut = self.as_bytes().iter().rposition(|&b| b == b'/').unwrap_or(0);
        self.truncate(if cut < floor { floor } else { cut });
    }

    fn truncate(&mut self, len: usize) {
        if len < self.len {
            self.len = len;
            if let Some(slot) = self.buf.get_mut(len) {
                *slot = 0;
            }
        }
    }

    /// The path without its NUL.
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn as_ptr(&self) -> *const libc::c_char {
        self.buf.as_ptr() as *const libc::c_char
    }
}

// ---- lstat --------------------------------------------------------------

/// What the builtins need from `lstat`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Meta {
    pub mode: u32,
    pub uid: u32,
    pub size: i64,
    pub mtime: i64,
    /// Device and inode, to tell when two paths are one file (`cp`).
    pub dev: u64,
    pub ino: u64,
    /// `st_blksize`: `Dir` checks it against the `getdents` buffer.
    pub blksize: i64,
}

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFLNK: u32 = 0o120000;

impl Meta {
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

/// FreeBSD 11 amd64 `struct stat`, field for field from PS5 payload SDK
/// v0.45 `target/include/sys/stat.h` (its trailing pad bitfields are zero
/// wide on amd64, where `struct timespec` is 16 bytes).
#[cfg(target_vendor = "sie")]
#[repr(C)]
struct Stat11 {
    st_dev: u32,
    st_ino: u32,
    st_mode: u16,
    st_nlink: u16,
    st_uid: u32,
    st_gid: u32,
    st_rdev: u32,
    st_atim: [i64; 2],
    st_mtim: [i64; 2],
    st_ctim: [i64; 2],
    st_size: i64,
    st_blocks: i64,
    st_blksize: i32,
    st_flags: u32,
    st_gen: u32,
    st_lspare: i32,
    st_birthtim: [i64; 2],
}

// FreeBSD 11 amd64 sizeof(struct stat) is 120.
#[cfg(target_vendor = "sie")]
const _: () = assert!(core::mem::size_of::<Stat11>() == 120);

/// SDK `sys/syscall.h`: `SYS_stat` 188, `SYS_fstat` 189, `SYS_lstat` 190,
/// `SYS_getdents` 272 (the FreeBSD 11 numbers, which take the FreeBSD 11
/// structs above).
#[cfg(target_vendor = "sie")]
const SYS_STAT: c_int = 188;
#[cfg(target_vendor = "sie")]
const SYS_LSTAT: c_int = 190;
#[cfg(target_vendor = "sie")]
const SYS_FSTAT: c_int = 189;
#[cfg(target_vendor = "sie")]
const SYS_GETDENTS: c_int = 272;

#[cfg(target_vendor = "sie")]
fn meta11(st: &Stat11) -> Meta {
    Meta {
        mode: st.st_mode as u32,
        uid: st.st_uid,
        size: st.st_size,
        mtime: st.st_mtim[0],
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        blksize: st.st_blksize as i64,
    }
}

#[cfg(not(target_vendor = "sie"))]
fn meta_host(st: &libc::stat) -> Meta {
    Meta {
        mode: st.st_mode as u32,
        uid: st.st_uid,
        size: st.st_size,
        mtime: st.st_mtime,
        dev: st.st_dev as u64,
        ino: st.st_ino,
        blksize: st.st_blksize as i64,
    }
}

/// `lstat(path)`: a symlink is described, not followed. `Err(errno)` on
/// failure.
pub fn lstat(path: &CPath) -> Result<Meta, i32> {
    stat_impl(path, false)
}

/// `stat(path)`: a symlink is followed. `Err(errno)` on failure.
pub fn stat(path: &CPath) -> Result<Meta, i32> {
    stat_impl(path, true)
}

fn stat_impl(path: &CPath, follow: bool) -> Result<Meta, i32> {
    #[cfg(target_vendor = "sie")]
    {
        let nr = if follow { SYS_STAT } else { SYS_LSTAT };
        // SAFETY: an all-integer struct; zero is a valid value.
        let mut st: Stat11 = unsafe { core::mem::zeroed() };
        // SAFETY: NUL-terminated path; `st` is a writable 120-byte struct.
        let r = unsafe { libc::syscall(nr, path.as_ptr(), &mut st as *mut Stat11) };
        if r != 0 {
            return Err(errno());
        }
        Ok(meta11(&st))
    }
    #[cfg(not(target_vendor = "sie"))]
    {
        // SAFETY: an all-integer struct; zero is a valid value.
        let mut st: libc::stat = unsafe { core::mem::zeroed() };
        // SAFETY: NUL-terminated path; `st` is the libc layout for this host.
        let r = unsafe {
            if follow {
                libc::stat(path.as_ptr(), &mut st)
            } else {
                libc::lstat(path.as_ptr(), &mut st)
            }
        };
        if r != 0 {
            return Err(errno());
        }
        Ok(meta_host(&st))
    }
}

// ---- directory and file creation / removal ----------------------------

// The `O_*` values the builtins pass, as the SDK's `sys/fcntl.h` defines
// them (FreeBSD 11 and 12 agree; this pins it for the console build).
#[cfg(target_vendor = "sie")]
const _: () = assert!(
    libc::O_RDONLY == 0x0000
        && libc::O_WRONLY == 0x0001
        && libc::O_CREAT == 0x0200
        && libc::O_TRUNC == 0x0400
);

/// Turn a 0-or--1 libc return into `Result`.
fn check(r: c_int) -> Result<(), i32> {
    if r == 0 {
        Ok(())
    } else {
        Err(errno())
    }
}

/// `mkdir(path, mode)` (the umask applies). `Err(errno)` on failure.
pub fn mkdir(path: &CPath, mode: u32) -> Result<(), i32> {
    // SAFETY: NUL-terminated path.
    check(unsafe { libc::mkdir(path.as_ptr(), mode as libc::mode_t) })
}

/// `unlink(path)`. `Err(errno)` on failure.
pub fn unlink(path: &CPath) -> Result<(), i32> {
    // SAFETY: NUL-terminated path.
    check(unsafe { libc::unlink(path.as_ptr()) })
}

/// `rmdir(path)`. `Err(errno)` on failure.
pub fn rmdir(path: &CPath) -> Result<(), i32> {
    // SAFETY: NUL-terminated path.
    check(unsafe { libc::rmdir(path.as_ptr()) })
}

/// `rename(from, to)`. `Err(errno)` on failure (`EXDEV` across file
/// systems).
pub fn rename(from: &CPath, to: &CPath) -> Result<(), i32> {
    // SAFETY: NUL-terminated paths.
    check(unsafe { libc::rename(from.as_ptr(), to.as_ptr()) })
}

// ---- file descriptors -----------------------------------------------------

/// An open descriptor, closed on drop.
pub struct Fd(pub c_int);

impl Fd {
    /// `open(path, O_RDONLY)`. `Err(errno)` on failure.
    pub fn open_read(path: &CPath) -> Result<Fd, i32> {
        loop {
            // SAFETY: NUL-terminated path.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
            if fd >= 0 {
                return Ok(Fd(fd));
            }
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }

    /// `open(path, O_WRONLY | O_CREAT | O_TRUNC, mode)` (the umask
    /// applies). `Err(errno)` on failure.
    pub fn create(path: &CPath, mode: u32) -> Result<Fd, i32> {
        loop {
            // SAFETY: NUL-terminated path; the variadic mode is passed as
            // an unsigned int, as C's default promotions would.
            let fd = unsafe {
                libc::open(
                    path.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    mode as libc::c_uint,
                )
            };
            if fd >= 0 {
                return Ok(Fd(fd));
            }
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }

    /// `write(2)` all of `buf`, retrying on EINTR and short writes.
    pub fn write_all(&self, mut buf: &[u8]) -> Result<(), i32> {
        while !buf.is_empty() {
            // SAFETY: `buf` is a live slice of `buf.len()` bytes.
            let n = unsafe { libc::write(self.0, buf.as_ptr() as *const libc::c_void, buf.len()) };
            if n < 0 {
                let e = errno();
                if e != libc::EINTR {
                    return Err(e);
                }
                continue;
            }
            if n == 0 {
                return Err(libc::EIO);
            }
            buf = buf.get(n as usize..).unwrap_or(&[]);
        }
        Ok(())
    }

    /// `fstat` of this descriptor. `Err(errno)` on failure.
    pub fn meta(&self) -> Result<Meta, i32> {
        #[cfg(target_vendor = "sie")]
        {
            // SAFETY: an all-integer struct; zero is a valid value.
            let mut st: Stat11 = unsafe { core::mem::zeroed() };
            // SAFETY: our descriptor; `st` is a writable 120-byte struct.
            let r = unsafe { libc::syscall(SYS_FSTAT, self.0, &mut st as *mut Stat11) };
            if r != 0 {
                return Err(errno());
            }
            Ok(meta11(&st))
        }
        #[cfg(not(target_vendor = "sie"))]
        {
            // SAFETY: an all-integer struct; zero is a valid value.
            let mut st: libc::stat = unsafe { core::mem::zeroed() };
            // SAFETY: our descriptor; `st` is the libc layout for this host.
            if unsafe { libc::fstat(self.0, &mut st) } != 0 {
                return Err(errno());
            }
            Ok(meta_host(&st))
        }
    }

    /// One `read(2)` into `buf`, retrying on EINTR. `Ok(0)` is EOF.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, i32> {
        loop {
            // SAFETY: `buf` is a live, writable slice of `buf.len()` bytes.
            let n = unsafe { libc::read(self.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let e = errno();
            if e != libc::EINTR {
                return Err(e);
            }
        }
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: we own this descriptor.
        unsafe { libc::close(self.0) };
    }
}

// ---- directory reading ---------------------------------------------------

/// Walk the FreeBSD 11 `struct dirent` records in `buf` (one `getdents`
/// result: `u32 d_fileno, u16 d_reclen, u8 d_type, u8 d_namlen,
/// d_name[]`, SDK `sys/dirent.h`), calling `f(name)` for each live entry
/// (`d_fileno != 0`). Stops early, returning `false`, when `f` does; a
/// malformed record (zero or overrunning `d_reclen`, a name past its
/// record) ends the walk. Pure, so the host tests drive it with a fixture.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
pub fn walk_dirents_fbsd11(buf: &[u8], f: &mut dyn FnMut(&[u8]) -> bool) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(hdr) = buf.get(pos..pos + 8) else {
            return true;
        };
        let (Some(f0), Some(f1), Some(f2), Some(f3), Some(r0), Some(r1), Some(nl)) = (
            hdr.first(),
            hdr.get(1),
            hdr.get(2),
            hdr.get(3),
            hdr.get(4),
            hdr.get(5),
            hdr.get(7),
        ) else {
            return true;
        };
        let fileno = u32::from_ne_bytes([*f0, *f1, *f2, *f3]);
        let reclen = u16::from_ne_bytes([*r0, *r1]) as usize;
        let namlen = *nl as usize;
        if reclen < 8 || 8 + namlen > reclen {
            return true;
        }
        let Some(name) = buf.get(pos + 8..pos + 8 + namlen) else {
            return true;
        };
        if pos + reclen > buf.len() {
            return true;
        }
        if fileno != 0 && !f(name) {
            return false;
        }
        pos += reclen;
    }
}

/// An open directory, read entry by entry with no heap on the console.
pub struct Dir {
    #[cfg(target_vendor = "sie")]
    fd: Fd,
    #[cfg(not(target_vendor = "sie"))]
    dir: *mut libc::DIR,
}

/// Size of the `getdents` buffer. `getdents`/`getdirentries` fail with
/// EINVAL when the buffer is smaller than the directory's block size
/// (getdirentries(2): "nbytes must be greater than or equal to the block
/// size associated with the file"). Checked on the console 2026-11-19:
/// `/data` is a nullfs mount of `/user/data` with `st_blksize` 65536, and
/// every `getdents` there below 65536 bytes returned EINVAL while 65536
/// worked; `/` and `/system` (exfatfs) took any size. So the buffer is 64
/// KiB, too big for the 64 KiB child stack: it is a static (`DIRENT`).
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
pub const DIRENT_BUF: usize = 64 * 1024;

/// The one `getdents` buffer. A static, not a stack array (see
/// `DIRENT_BUF`). Without RFMEM each child has its own copy of it; inside
/// one child, `DIRENT_BUSY` keeps two walks from sharing it (no builtin
/// nests `Dir::for_each` today; a nested call gets EBUSY, not corrupt
/// names).
#[cfg(target_vendor = "sie")]
#[repr(C, align(8))]
struct DirentBuf([u8; DIRENT_BUF]);

#[cfg(target_vendor = "sie")]
static mut DIRENT: DirentBuf = DirentBuf([0; DIRENT_BUF]);

#[cfg(target_vendor = "sie")]
static DIRENT_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// `Ok` when a `getdents` buffer of `cap` bytes can read a directory whose
/// `st_blksize` is `blksize`; else `Err(blksize_err(blksize))`, so the
/// caller reports the block size instead of the kernel's bare EINVAL.
/// Pure, so the host tests drive it with sizes the Mac never produces.
pub fn dirent_buf_fits(blksize: i64, cap: usize) -> Result<(), i32> {
    if blksize > cap as i64 {
        Err(blksize_err(blksize))
    } else {
        Ok(())
    }
}

/// The error for a directory block size larger than the `getdents`
/// buffer: the negated size (clamped to `i32`). Real errno values are
/// positive, so `report` tells the two apart and names the size.
pub fn blksize_err(blksize: i64) -> i32 {
    -(blksize.clamp(1, i32::MAX as i64) as i32)
}

impl Dir {
    pub fn open(path: &CPath) -> Result<Dir, i32> {
        #[cfg(target_vendor = "sie")]
        {
            let fd = Fd::open_read(path)?;
            dirent_buf_fits(fd.meta()?.blksize, DIRENT_BUF)?;
            Ok(Dir { fd })
        }
        #[cfg(not(target_vendor = "sie"))]
        {
            // SAFETY: NUL-terminated path.
            let dir = unsafe { libc::opendir(path.as_ptr()) };
            if dir.is_null() {
                return Err(errno());
            }
            Ok(Dir { dir })
        }
    }

    /// Back to the first entry.
    pub fn rewind(&mut self) -> Result<(), i32> {
        #[cfg(target_vendor = "sie")]
        {
            // SAFETY: plain syscall on our descriptor.
            if unsafe { libc::lseek(self.fd.0, 0, libc::SEEK_SET) } < 0 {
                return Err(errno());
            }
            Ok(())
        }
        #[cfg(not(target_vendor = "sie"))]
        {
            // SAFETY: `dir` is open.
            unsafe { libc::rewinddir(self.dir) };
            Ok(())
        }
    }

    /// Call `f(name)` for every entry (`.` and `..` included) until `f`
    /// returns `false` or the directory ends. `Err(errno)` on a read error.
    pub fn for_each(&mut self, f: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), i32> {
        #[cfg(target_vendor = "sie")]
        {
            use core::sync::atomic::Ordering;
            if DIRENT_BUSY.swap(true, Ordering::Acquire) {
                return Err(libc::EBUSY);
            }
            // SAFETY: DIRENT_BUSY gives this call sole use of DIRENT until
            // the flag is cleared below; nothing else touches it.
            let buf: &mut [u8; DIRENT_BUF] = unsafe { &mut (*core::ptr::addr_of_mut!(DIRENT)).0 };
            let r = (|| loop {
                // SAFETY: `buf` is writable for DIRENT_BUF bytes.
                let n = unsafe {
                    libc::syscall(
                        SYS_GETDENTS,
                        self.fd.0,
                        buf.as_mut_ptr(),
                        DIRENT_BUF as c_int,
                    )
                };
                if n < 0 {
                    let e = errno();
                    if e == libc::EINTR {
                        continue;
                    }
                    return Err(e);
                }
                if n == 0 {
                    return Ok(());
                }
                let got = buf.get(..n as usize).unwrap_or(&[]);
                if !walk_dirents_fbsd11(got, f) {
                    return Ok(());
                }
            })();
            DIRENT_BUSY.store(false, Ordering::Release);
            r
        }
        #[cfg(not(target_vendor = "sie"))]
        {
            loop {
                // readdir signals an error only through errno.
                // SAFETY: errno is this thread's.
                unsafe {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    {
                        *libc::__errno_location() = 0;
                    }
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    {
                        *libc::__error() = 0;
                    }
                }
                // SAFETY: `dir` is open.
                let e = unsafe { libc::readdir(self.dir) };
                if e.is_null() {
                    let err = errno();
                    return if err == 0 { Ok(()) } else { Err(err) };
                }
                // SAFETY: readdir returned a live entry with a NUL-ended name.
                let name = unsafe { core::ffi::CStr::from_ptr((*e).d_name.as_ptr()) };
                if !f(name.to_bytes()) {
                    return Ok(());
                }
            }
        }
    }
}

/// The `n`th entry (0-based, `.` and `..` not counted) of directory
/// `dir`, copied into `name`; `Ok(Some(len))`, or `Ok(None)` past the
/// last entry. Opens and closes the directory on every call, so a tree
/// walk holds no open descriptor (and no `getdents` buffer) per level:
/// `rm -r` asks for entry 0 again after each removal, `cp -r` counts up.
pub fn nth_entry(dir: &CPath, n: u32, name: &mut [u8; NAME_CAP]) -> Result<Option<usize>, i32> {
    let mut d = Dir::open(dir)?;
    let mut idx = 0u32;
    let mut found: Option<usize> = None;
    d.for_each(&mut |e| {
        if e == b"." || e == b".." {
            return true;
        }
        if idx < n {
            idx += 1;
            return true;
        }
        let len = e.len().min(NAME_CAP - 1);
        for (slot, b) in name.iter_mut().zip(e.iter().take(len)) {
            *slot = *b;
        }
        found = Some(len);
        false
    })?;
    Ok(found)
}

#[cfg(not(target_vendor = "sie"))]
impl Drop for Dir {
    fn drop(&mut self) {
        // SAFETY: `dir` is open and dropped once.
        unsafe { libc::closedir(self.dir) };
    }
}

// ---- output helpers -------------------------------------------------------

/// `v` in decimal into the tail of `buf`; returns the digits.
pub fn fmt_u64(buf: &mut [u8; 20], mut v: u64) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        if let Some(slot) = buf.get_mut(i) {
            *slot = b'0' + (v % 10) as u8;
        }
        v /= 10;
        if v == 0 || i == 0 {
            break;
        }
    }
    buf.get(i..).unwrap_or(&[])
}

/// A small fixed line buffer; bytes past its end are dropped (the fixed
/// columns it holds never get there).
pub struct Line {
    buf: [u8; 96],
    len: usize,
}

impl Line {
    pub fn new() -> Line {
        Line { buf: [0; 96], len: 0 }
    }
    pub fn push(&mut self, b: &[u8]) {
        for &c in b {
            if let Some(s) = self.buf.get_mut(self.len) {
                *s = c;
                self.len += 1;
            }
        }
    }
    pub fn pad(&mut self, n: usize) {
        for _ in 0..n {
            self.push(b" ");
        }
    }
    /// `v` in decimal.
    pub fn num(&mut self, v: u64) {
        let mut nb = [0u8; 20];
        self.push(fmt_u64(&mut nb, v));
    }
    /// `v` in decimal, at least two digits.
    pub fn num2(&mut self, v: u64) {
        self.numw(v, 2);
    }
    /// `v` in decimal, zero-padded to at least `width` digits (C's `%0*llu`).
    pub fn numw(&mut self, v: u64, width: usize) {
        let mut nb = [0u8; 20];
        let d = fmt_u64(&mut nb, v);
        for _ in d.len()..width {
            self.push(b"0");
        }
        self.push(d);
    }
    /// `v` in decimal with a `-` when negative.
    pub fn inum(&mut self, v: i64) {
        if v < 0 {
            self.push(b"-");
        }
        self.num(v.unsigned_abs());
    }
    pub fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }
}

/// A short reason for `errno`, as zsshd's messages word it.
pub fn errno_text(e: i32) -> &'static [u8] {
    match e {
        libc::ENOENT => b"no such file or directory",
        libc::ENOTDIR => b"not a directory",
        libc::EISDIR => b"is a directory",
        libc::EACCES => b"permission denied",
        libc::EPERM => b"operation not permitted",
        libc::ENAMETOOLONG => b"file name too long",
        libc::ELOOP => b"too many levels of symbolic links",
        libc::EINVAL => b"invalid argument",
        libc::EIO => b"input/output error",
        libc::EEXIST => b"file exists",
        libc::ENOTEMPTY => b"directory not empty",
        libc::ENOSPC => b"no space left on device",
        libc::EROFS => b"read-only file system",
        libc::EBUSY => b"device busy",
        libc::ESRCH => b"no such process",
        _ => b"error",
    }
}

/// Write `"<cmd>: <name>: <reason>\n"` (plus ` <errno>` for an errno with
/// no text). Builtins have stdout only, so errors go there. `Err` if the
/// write fails.
pub fn report(out: &mut dyn Write, cmd: &[u8], name: &[u8], e: i32) -> std::io::Result<()> {
    out.write_all(cmd)?;
    out.write_all(b": ")?;
    out.write_all(name)?;
    out.write_all(b": ")?;
    if e < 0 {
        let mut nb = [0u8; 20];
        out.write_all(b"directory block size ")?;
        out.write_all(fmt_u64(&mut nb, e.unsigned_abs() as u64))?;
        out.write_all(b" is larger than the ")?;
        out.write_all(fmt_u64(&mut nb, DIRENT_BUF as u64))?;
        return out.write_all(b"-byte directory read buffer\n");
    }
    let text = errno_text(e);
    out.write_all(text)?;
    if text == b"error" {
        let mut nb = [0u8; 20];
        out.write_all(b" ")?;
        out.write_all(fmt_u64(&mut nb, e.unsigned_abs() as u64))?;
    }
    out.write_all(b"\n")
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn cpath_joins_and_bounds() {
        let p = CPath::join(b"/tmp", b"x").unwrap();
        let s = unsafe { core::ffi::CStr::from_ptr(p.as_ptr()) };
        assert_eq!(s.to_bytes(), b"/tmp/x");
        let p = CPath::join(b"/", b"x").unwrap();
        let s = unsafe { core::ffi::CStr::from_ptr(p.as_ptr()) };
        assert_eq!(s.to_bytes(), b"/x");
        assert!(CPath::new(&[b'a'; PATH_CAP - 1]).is_ok());
        assert_eq!(CPath::new(&[b'a'; PATH_CAP]).err(), Some(libc::ENAMETOOLONG));
        assert_eq!(CPath::new(b"a\0b").err(), Some(libc::EINVAL));
    }

    #[test]
    fn cpath_push_pop_round_trips() {
        let mut p = CPath::new(b"/tmp").unwrap();
        let floor = p.len();
        p.push(b"a").unwrap();
        p.push(b"bb").unwrap();
        assert_eq!(p.as_bytes(), b"/tmp/a/bb");
        let s = unsafe { core::ffi::CStr::from_ptr(p.as_ptr()) };
        assert_eq!(s.to_bytes(), b"/tmp/a/bb");
        p.pop(floor);
        assert_eq!(p.as_bytes(), b"/tmp/a");
        let s = unsafe { core::ffi::CStr::from_ptr(p.as_ptr()) };
        assert_eq!(s.to_bytes(), b"/tmp/a");
        p.pop(floor);
        assert_eq!(p.as_bytes(), b"/tmp");
        // A root ending in `/` keeps it.
        let mut r = CPath::new(b"d/").unwrap();
        let floor = r.len();
        r.push(b"x").unwrap();
        assert_eq!(r.as_bytes(), b"d/x");
        r.pop(floor);
        assert_eq!(r.as_bytes(), b"d/");
        // A push that does not fit leaves the path as it was.
        let mut q = CPath::new(&[b'a'; PATH_CAP - 3]).unwrap();
        assert_eq!(q.push(b"bc").err(), Some(libc::ENAMETOOLONG));
        assert_eq!(q.len(), PATH_CAP - 3);
    }

    #[test]
    fn fmt_u64_formats() {
        let mut b = [0u8; 20];
        assert_eq!(fmt_u64(&mut b, 0), b"0");
        assert_eq!(fmt_u64(&mut b, 4096), b"4096");
        assert_eq!(fmt_u64(&mut b, u64::MAX), b"18446744073709551615");
    }

    /// One FreeBSD 11 dirent record: header, name, NUL, padded to 4.
    fn rec(v: &mut Vec<u8>, fileno: u32, name: &[u8]) {
        let reclen = (8 + name.len() + 1 + 3) & !3;
        v.extend_from_slice(&fileno.to_ne_bytes());
        v.extend_from_slice(&(reclen as u16).to_ne_bytes());
        v.push(8); // d_type DT_REG
        v.push(name.len() as u8);
        v.extend_from_slice(name);
        v.resize(v.len() + reclen - 8 - name.len(), 0);
    }

    #[test]
    fn walk_dirents_reads_records_and_skips_deleted() {
        let mut v = Vec::new();
        rec(&mut v, 2, b".");
        let gone = v.len();
        rec(&mut v, 7, b"gone");
        // Mark "gone" deleted (d_fileno 0).
        v[gone..gone + 4].copy_from_slice(&0u32.to_ne_bytes());
        rec(&mut v, 9, b"a-long-file-name.txt");
        let mut names: Vec<Vec<u8>> = Vec::new();
        assert!(walk_dirents_fbsd11(&v, &mut |n| {
            names.push(n.to_vec());
            true
        }));
        assert_eq!(names, vec![b".".to_vec(), b"a-long-file-name.txt".to_vec()]);
    }

    #[test]
    fn walk_dirents_stops_on_malformed_record() {
        let mut v = Vec::new();
        rec(&mut v, 3, b"ok");
        // A record claiming a zero length must not loop forever.
        v.extend_from_slice(&[5, 0, 0, 0, 0, 0, 8, 1, b'x', 0, 0, 0]);
        let mut n = 0;
        assert!(walk_dirents_fbsd11(&v, &mut |_| {
            n += 1;
            true
        }));
        assert_eq!(n, 1);
        // Truncated buffer: name runs past the end.
        let mut t = Vec::new();
        rec(&mut t, 3, b"abcdef");
        t.truncate(10);
        let mut m = 0;
        walk_dirents_fbsd11(&t, &mut |_| {
            m += 1;
            true
        });
        assert_eq!(m, 0);
    }

    /// 38.8: the console's `/data` (nullfs, `st_blksize` 65536) refused
    /// every `getdents` below 65536 bytes with EINVAL. The buffer must
    /// cover that block size; a bigger one is reported by size.
    #[test]
    fn dirent_buf_covers_the_console_data_block_size() {
        const { assert!(DIRENT_BUF >= 65536) };
        assert_eq!(dirent_buf_fits(65536, DIRENT_BUF), Ok(()));
        assert_eq!(dirent_buf_fits(4096, DIRENT_BUF), Ok(()));
        assert_eq!(dirent_buf_fits(0, DIRENT_BUF), Ok(()));
        // The old 4096-byte buffer against /data's block size.
        assert_eq!(dirent_buf_fits(65536, 4096), Err(blksize_err(65536)));
        // An injected block size past the buffer: a named error, not EINVAL.
        let e = dirent_buf_fits(131072, DIRENT_BUF).unwrap_err();
        assert_ne!(e, libc::EINVAL);
        let mut out = Vec::new();
        report(&mut out, b"ls", b"/x", e).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ls: /x: directory block size 131072 is larger than the 65536-byte directory read buffer\n"
        );
        assert_eq!(blksize_err(i64::MAX), -i32::MAX);
    }

    /// A full 64 KiB `getdents` result walks to its end, a padding record
    /// included (on the console `/data` answered a small directory with
    /// n = 65536; the records inside were not dumped).
    #[test]
    fn walk_dirents_reads_a_full_64k_block() {
        let mut v = Vec::new();
        rec(&mut v, 2, b".");
        rec(&mut v, 3, b"..");
        rec(&mut v, 9, b"sub");
        // One deleted record pads the block out to 64 KiB.
        let pad = DIRENT_BUF - v.len();
        assert!(pad <= u16::MAX as usize);
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(&(pad as u16).to_ne_bytes());
        v.push(0);
        v.push(0);
        v.resize(DIRENT_BUF, 0);
        let mut names: Vec<Vec<u8>> = Vec::new();
        assert!(walk_dirents_fbsd11(&v, &mut |n| {
            names.push(n.to_vec());
            true
        }));
        assert_eq!(names, vec![b".".to_vec(), b"..".to_vec(), b"sub".to_vec()]);
    }

    #[test]
    fn report_formats_known_and_unknown_errno() {
        let mut out = Vec::new();
        report(&mut out, b"cat", b"x", libc::ENOENT).unwrap();
        assert_eq!(out, b"cat: x: no such file or directory\n");
        let mut out = Vec::new();
        report(&mut out, b"ls", b"y", 9999).unwrap();
        assert_eq!(out, b"ls: y: error 9999\n");
    }
}
