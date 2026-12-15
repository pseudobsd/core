//! `df [-a] [-h] [-T] [PATH...]` rescue builtin (#159, `-T` #182), written from zsshd's `df`
//! behaviour (`src/app/shell.c` `cmd_df`, `src/app/diskfmt.c`), not its
//! code. Child-safe: see `super` (mod.rs) for the rules. No heap: one
//! stack `FsRow` at a time, a 2 KiB stack output buffer and, for the mount
//! list on the console, an anonymous mapping (`for_each_mount`).
//!
//! Same as zsshd: columns `Filesystem Size Used Avail Use% Mounted on`
//! (`-T` adds a `Type` column after Filesystem: the kernel's `f_fstypename`),
//! sizes in KiB (`-h`: K/M/G... with one decimal under 10, rounded up);
//! with PATH operands one row per path (the file system holding it; an
//! unreadable path is reported and the status is 1); without, every mount,
//! skipping zero-size file systems and `/mnt/sandbox/` mounts unless `-a`.
//! The console holds over 1000 mounts (1086 on 2026-12-07, #161 Stage A),
//! most of them per-app sandboxes listed before `/data`, so the listing reads
//! every one: the buffer is sized from the kernel's own count.
//!
//! Differences from zsshd: an unreadable path's message comes first, on
//! stdout (builtins have stdout only), then the table; the mount list
//! holds at most `MOUNTS_CAP` entries (a note says when more were left
//! out; the console buffer is an anonymous mapping sized from the count, so
//! only a list past `MOUNTS_CAP` is cut); a name longer than `NAME_CAP` bytes
//! is cut there.
//!
//! Why raw syscalls on the console: the SDK's `struct statfs` is the
//! FreeBSD 11 layout (88-byte names), the `libc` crate's is FreeBSD 12's
//! (1024-byte names), as with `stat` in `sys.rs`.

use std::io::Write;

use super::sys::{fmt_u64, report, CPath, Line};

/// Longest mount name kept (with room for the host's longer ones).
const NAME_CAP: usize = 128;

/// `MFSNAMELEN`: the file system type name's buffer (NUL included).
const TYPE_CAP: usize = 16;

/// Most mounts the no-operand listing reads (a bound on the console's
/// mapping: 8192 rows are 3.7 MiB). Was 128 (a static), which on the console
/// listed only the first 128 of 1086 mounts and so left out `/data`,
/// `/devlog/system` and `/mnt/ext1` (#161 Stage A, 2026-12-07).
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
pub const MOUNTS_CAP: usize = 8192;

/// Rows added to the counted total, for mounts made between the count and
/// the read.
#[cfg_attr(not(target_vendor = "sie"), allow(dead_code))]
const MOUNTS_SLACK: usize = 64;

/// What `for_each_mount` hands its callback: every mount once to size the
/// columns, then `Header`, then every mount again to print.
enum Ev<'a> {
    Width(&'a FsRow),
    Header,
    Row(&'a FsRow),
}

/// One file system's numbers and names, as `df` prints them.
struct FsRow {
    bsize: u64,
    blocks: u64,
    bfree: u64,
    bavail: i64,
    from: [u8; NAME_CAP],
    from_len: usize,
    on: [u8; NAME_CAP],
    on_len: usize,
    /// `f_fstypename` (`MFSNAMELEN` 16 on the console and on the hosts).
    typ: [u8; TYPE_CAP],
    typ_len: usize,
}

impl FsRow {
    fn typ(&self) -> &[u8] {
        self.typ.get(..self.typ_len).unwrap_or(&[])
    }
    fn from(&self) -> &[u8] {
        self.from.get(..self.from_len).unwrap_or(&[])
    }
    fn on(&self) -> &[u8] {
        self.on.get(..self.on_len).unwrap_or(&[])
    }
    /// Shown without `-a`: not a zero-size pseudo file system, not a
    /// per-app sandbox mount.
    fn shown(&self) -> bool {
        self.blocks != 0 && !self.on().starts_with(b"/mnt/sandbox/")
    }
}

/// Copy a NUL-terminated C name (at most `src.len()` bytes) into `dst`.
fn copy_name<const N: usize>(dst: &mut [u8; N], src: &[libc::c_char]) -> usize {
    let mut n = 0;
    for (&c, slot) in src.iter().zip(dst.iter_mut()) {
        if c == 0 {
            break;
        }
        *slot = c as u8;
        n += 1;
    }
    n
}

// ---- the console: FreeBSD 11 statfs through raw syscalls ------------------

/// FreeBSD 11 amd64 `struct statfs`, field for field from PS5 payload SDK
/// v0.45 `target/include/sys/mount.h` (`MFSNAMELEN` 16, `MNAMELEN` 88;
/// `uid_t` 32-bit, `fsid_t` two `int32_t`).
#[cfg(target_vendor = "sie")]
#[repr(C)]
struct Statfs11 {
    f_version: u32,
    f_type: u32,
    f_flags: u64,
    f_bsize: u64,
    f_iosize: u64,
    f_blocks: u64,
    f_bfree: u64,
    f_bavail: i64,
    f_files: u64,
    f_ffree: i64,
    f_syncwrites: u64,
    f_asyncwrites: u64,
    f_syncreads: u64,
    f_asyncreads: u64,
    f_spare: [u64; 10],
    f_namemax: u32,
    f_owner: u32,
    f_fsid: [i32; 2],
    f_charspare: [libc::c_char; 80],
    f_fstypename: [libc::c_char; 16],
    f_mntfromname: [libc::c_char; 88],
    f_mntonname: [libc::c_char; 88],
}

// FreeBSD 11 amd64 sizeof(struct statfs): 8 + 12*8 + 80 + 4 + 4 + 8 + 80 + 16 + 88 + 88.
#[cfg(target_vendor = "sie")]
const _: () = assert!(core::mem::size_of::<Statfs11>() == 472);

/// SDK `sys/syscall.h`: `SYS_getfsstat` 395, `SYS_statfs` 396 (the FreeBSD
/// 11 numbers, which take `Statfs11`); `sys/mount.h` `MNT_NOWAIT` 2.
#[cfg(target_vendor = "sie")]
const SYS_GETFSSTAT: libc::c_int = 395;
#[cfg(target_vendor = "sie")]
const SYS_STATFS: libc::c_int = 396;
#[cfg(target_vendor = "sie")]
const MNT_NOWAIT: libc::c_int = 2;

#[cfg(target_vendor = "sie")]
fn row11(st: &Statfs11) -> FsRow {
    let mut r = FsRow {
        bsize: st.f_bsize,
        blocks: st.f_blocks,
        bfree: st.f_bfree,
        bavail: st.f_bavail,
        from: [0; NAME_CAP],
        from_len: 0,
        on: [0; NAME_CAP],
        on_len: 0,
        typ: [0; TYPE_CAP],
        typ_len: 0,
    };
    r.from_len = copy_name(&mut r.from, &st.f_mntfromname);
    r.on_len = copy_name(&mut r.on, &st.f_mntonname);
    r.typ_len = copy_name(&mut r.typ, &st.f_fstypename);
    r
}

#[cfg(target_vendor = "sie")]
fn statfs_path(path: &CPath) -> Result<FsRow, i32> {
    // SAFETY: an all-integer struct; zero is a valid value.
    let mut st: Statfs11 = unsafe { core::mem::zeroed() };
    // SAFETY: NUL-terminated path; `st` is a writable 472-byte struct.
    let r = unsafe { libc::syscall(SYS_STATFS, path.as_ptr(), &mut st as *mut Statfs11) };
    if r != 0 {
        return Err(super::sys::errno());
    }
    Ok(row11(&st))
}

/// Read the mount list once (up to `MOUNTS_CAP`), then call `f` with every
/// mount as `Width`, then `Header`, then every mount as `Row`. Returns
/// `(listed, total)`: total is larger when the list was cut.
///
/// The buffer is an anonymous mapping sized from the kernel's count (plus
/// `MOUNTS_SLACK`), unmapped before returning: `mmap`/`munmap` are system
/// calls, not the allocator, so this stays child-safe (mod.rs rules), and no
/// static sits in every psshd's image. 1086 rows were 500 KiB, past the
/// 64 KiB child stack.
#[cfg(target_vendor = "sie")]
fn for_each_mount(f: &mut dyn FnMut(Ev)) -> Result<(usize, usize), i32> {
    // SAFETY: a NULL buffer only counts.
    let total = unsafe { libc::syscall(SYS_GETFSSTAT, core::ptr::null_mut::<Statfs11>(), 0i64, MNT_NOWAIT) };
    if total < 0 {
        return Err(super::sys::errno());
    }
    let cap = (total as usize + MOUNTS_SLACK).min(MOUNTS_CAP);
    let len = cap * core::mem::size_of::<Statfs11>();
    // The libc wrappers, not `syscall`: the SDK's `syscall` returns a 32-bit
    // int and cannot carry an address. `mmap`/`munmap` are the libkernel
    // system-call stubs (no allocator, no lock); first run in a builtin
    // child on the console by #161 Stage B.
    // SAFETY: a fresh private anonymous mapping; -1 fd as MAP_ANON needs.
    let p = unsafe {
        libc::mmap(
            core::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(super::sys::errno());
    }
    struct Unmap(*mut libc::c_void, usize);
    impl Drop for Unmap {
        fn drop(&mut self) {
            // SAFETY: the mapping made above, unmapped once.
            unsafe { libc::munmap(self.0, self.1) };
        }
    }
    let _unmap = Unmap(p, len);
    let buf = p.cast::<Statfs11>();
    // SAFETY: `buf` is writable for `len` bytes.
    let n = unsafe { libc::syscall(SYS_GETFSSTAT, buf, len as i64, MNT_NOWAIT) };
    if n < 0 {
        return Err(super::sys::errno());
    }
    let listed = (n as usize).min(cap);
    for pass in 0..2 {
        if pass == 1 {
            f(Ev::Header);
        }
        for i in 0..listed {
            // SAFETY: the kernel filled the first `n` (>= `listed`) entries.
            let r = row11(unsafe { &*buf.add(i) });
            f(if pass == 0 { Ev::Width(&r) } else { Ev::Row(&r) });
        }
    }
    // A full buffer may mean mounts were added past the slack since the
    // count: say so (at least one more) rather than print no note.
    let more = if listed == cap { listed + 1 } else { listed };
    Ok((listed, (total as usize).max(more)))
}

// ---- the host (tests): the libc crate's statfs ----------------------------
//
// macOS and FreeBSD hosts have `getfsstat` and mount names in `statfs`;
// Linux (the CI host-test job) has neither, so there `df` is a stub.

#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn row_host(st: &libc::statfs) -> FsRow {
    let mut r = FsRow {
        bsize: st.f_bsize as u64,
        blocks: st.f_blocks,
        bfree: st.f_bfree,
        bavail: st.f_bavail as i64,
        from: [0; NAME_CAP],
        from_len: 0,
        on: [0; NAME_CAP],
        on_len: 0,
        typ: [0; TYPE_CAP],
        typ_len: 0,
    };
    r.from_len = copy_name(&mut r.from, &st.f_mntfromname);
    r.on_len = copy_name(&mut r.on, &st.f_mntonname);
    r.typ_len = copy_name(&mut r.typ, &st.f_fstypename);
    r
}

#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn statfs_path(path: &CPath) -> Result<FsRow, i32> {
    // SAFETY: an all-integer struct; zero is a valid value.
    let mut st: libc::statfs = unsafe { core::mem::zeroed() };
    // SAFETY: NUL-terminated path; `st` is the libc layout for this host.
    if unsafe { libc::statfs(path.as_ptr(), &mut st) } != 0 {
        return Err(super::sys::errno());
    }
    Ok(row_host(&st))
}

/// Host stand-in: allocates, which is fine in the test process.
#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn for_each_mount(f: &mut dyn FnMut(Ev)) -> Result<(usize, usize), i32> {
    // SAFETY: a NULL buffer only counts.
    let total = unsafe { libc::getfsstat(core::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if total < 0 {
        return Err(super::sys::errno());
    }
    // SAFETY: an all-integer struct; zero is a valid value.
    let mut v: Vec<libc::statfs> = (0..total).map(|_| unsafe { core::mem::zeroed() }).collect();
    let bytes = (v.len() * core::mem::size_of::<libc::statfs>()) as _;
    // SAFETY: `v` is writable for `bytes` bytes.
    let n = unsafe { libc::getfsstat(v.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
    if n < 0 {
        return Err(super::sys::errno());
    }
    let listed = n as usize;
    for pass in 0..2 {
        if pass == 1 {
            f(Ev::Header);
        }
        for st in v.iter().take(listed) {
            let r = row_host(st);
            f(if pass == 0 { Ev::Width(&r) } else { Ev::Row(&r) });
        }
    }
    Ok((listed, listed))
}

#[cfg(all(not(target_vendor = "sie"), not(any(target_os = "macos", target_os = "freebsd"))))]
fn statfs_path(_path: &CPath) -> Result<FsRow, i32> {
    Err(libc::ENOSYS)
}

#[cfg(all(not(target_vendor = "sie"), not(any(target_os = "macos", target_os = "freebsd"))))]
fn for_each_mount(_f: &mut dyn FnMut(Ev)) -> Result<(usize, usize), i32> {
    Err(libc::ENOSYS)
}

// ---- numbers and the table --------------------------------------------------

/// `blocks` of `bsize` bytes in KiB, saturating.
fn kblocks(blocks: u64, bsize: u64) -> u64 {
    if bsize >= 1024 {
        blocks.saturating_mul(bsize / 1024)
    } else {
        blocks.saturating_mul(bsize) / 1024
    }
}

/// Use% as zsshd: `used / (used + avail)` rounded up; `None` for no space.
fn use_pct(used: u64, avail: u64) -> Option<u64> {
    let total = used.checked_add(avail)?;
    if total == 0 {
        return None;
    }
    Some((used as u128 * 100).div_ceil(total as u128) as u64)
}

/// `bytes` in K/M/G/T/P/E (powers of 1024): one decimal below 10 units,
/// rounded up, as zsshd's `diskfmt_human`.
fn human(bytes: u64) -> Line {
    const UNITS: &[u8; 6] = b"KMGTPE";
    let unit_ch = |i: u32| *UNITS.get(i as usize).unwrap_or(&b'?');
    let mut b = Line::new();
    if bytes < 1024 {
        b.num(bytes);
        return b;
    }
    let mut u = 1u32;
    while u < 6 && (bytes >> (10 * (u + 1))) != 0 {
        u += 1;
    }
    let unit = 1u64 << (10 * u);
    let (q, rem) = (bytes / unit, bytes % unit);
    let tenths = q * 10 + (rem * 10).div_ceil(unit);
    if tenths < 100 {
        b.num(tenths / 10);
        b.push(b".");
        b.num(tenths % 10);
        b.push(&[unit_ch(u - 1)]);
        return b;
    }
    let whole = q + u64::from(rem != 0);
    if whole >= 1024 && u < 6 {
        b.push(b"1.0");
        b.push(&[unit_ch(u)]);
        return b;
    }
    b.num(whole);
    b.push(&[unit_ch(u - 1)]);
    b
}

/// Write `s` right-aligned in `w` columns.
fn right(out: &mut dyn Write, s: &[u8], w: usize) -> std::io::Result<()> {
    for _ in s.len()..w {
        out.write_all(b" ")?;
    }
    out.write_all(s)
}

/// Write `s` left-aligned in `w` columns.
fn left(out: &mut dyn Write, s: &[u8], w: usize) -> std::io::Result<()> {
    out.write_all(s)?;
    for _ in s.len()..w {
        out.write_all(b" ")?;
    }
    Ok(())
}

/// A size column: KiB, or `-h` units.
fn size_col(out: &mut dyn Write, kb: u64, h: bool) -> std::io::Result<()> {
    out.write_all(b" ")?;
    if h {
        right(out, human(kb.saturating_mul(1024)).bytes(), 10)
    } else {
        let mut nb = [0u8; 20];
        right(out, fmt_u64(&mut nb, kb), 10)
    }
}

/// `tw` is the Type column's width, 0 without `-T`.
fn header(out: &mut dyn Write, w: usize, tw: usize) -> std::io::Result<()> {
    left(out, b"Filesystem", w)?;
    if tw != 0 {
        out.write_all(b" ")?;
        left(out, b"Type", tw)?;
    }
    out.write_all(b"       Size       Used      Avail  Use% Mounted on\n")
}

fn row(out: &mut dyn Write, r: &FsRow, w: usize, tw: usize, h: bool) -> std::io::Result<()> {
    let total = kblocks(r.blocks, r.bsize);
    let used = kblocks(r.blocks.saturating_sub(r.bfree), r.bsize);
    let avail = kblocks(r.bavail.max(0) as u64, r.bsize);
    left(out, r.from(), w)?;
    if tw != 0 {
        out.write_all(b" ")?;
        left(out, r.typ(), tw)?;
    }
    size_col(out, total, h)?;
    size_col(out, used, h)?;
    size_col(out, avail, h)?;
    out.write_all(b" ")?;
    match use_pct(used, avail) {
        Some(p) => {
            let mut nb = [0u8; 20];
            let d = fmt_u64(&mut nb, p);
            right(out, d, 4)?;
            out.write_all(b"%")?;
        }
        None => right(out, b"-", 5)?,
    }
    out.write_all(b" ")?;
    out.write_all(r.on())?;
    out.write_all(b"\n")
}

/// The Filesystem column's width: its longest name, at least 10.
const MIN_W: usize = 10;

/// The Type column's width under `-T`: its longest name, at least 4.
const MIN_TW: usize = 4;

/// A stack buffer in front of the builtin's unbuffered `out` (a raw `write`
/// per call): a row is about 50 small writes, and 1086 mounts under `-a`
/// would be about 50k syscalls and SSH packets against the builtin time
/// limit. No heap; the caller flushes it once at the end.
struct BufOut<'a> {
    inner: &'a mut dyn Write,
    buf: [u8; 2048],
    len: usize,
}

impl Write for BufOut<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.len + data.len() > self.buf.len() {
            self.flush()?;
        }
        if data.len() >= self.buf.len() {
            return self.inner.write(data);
        }
        let end = self.len + data.len();
        if let Some(dst) = self.buf.get_mut(self.len..end) {
            dst.copy_from_slice(data);
            self.len = end;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let n = self.len;
        self.len = 0;
        self.inner.write_all(self.buf.get(..n).unwrap_or(&[]))?;
        self.inner.flush()
    }
}

/// `df [-a] [-h] [-T] [PATH...]`. Status 0; 1 on an unknown option, an
/// unreadable path or mount table, or a failed write.
pub fn do_df(out: &mut dyn Write, args: &[&str]) -> i32 {
    let mut b = BufOut { inner: out, buf: [0; 2048], len: 0 };
    let rc = do_df_unbuffered(&mut b, args);
    match b.flush() {
        Ok(()) => rc,
        Err(_) => 1,
    }
}

fn do_df_unbuffered(out: &mut dyn Write, args: &[&str]) -> i32 {
    let (mut all, mut h, mut t) = (false, false, false);
    let mut start = 0;
    for a in args {
        let b = a.as_bytes();
        if b.len() < 2 || b.first() != Some(&b'-') {
            break;
        }
        start += 1;
        if b == b"--" {
            break;
        }
        for &o in b.get(1..).unwrap_or(&[]) {
            match o {
                b'a' => all = true,
                b'h' => h = true,
                b'T' => t = true,
                _ => {
                    let _ = out.write_all(b"df: unknown option\nusage: df [-a] [-h] [-T] [path...]\n");
                    return 1;
                }
            }
        }
    }
    let ops = args.get(start..).unwrap_or(&[]);
    df_table(out, ops, all, h, t).unwrap_or(1)
}

fn df_table(out: &mut dyn Write, ops: &[&str], all: bool, h: bool, t: bool) -> std::io::Result<i32> {
    if !ops.is_empty() {
        // Two passes (width, then rows) instead of keeping the rows: no heap.
        let mut rc = 0;
        let mut w = MIN_W;
        let mut tw = if t { MIN_TW } else { 0 };
        for a in ops {
            let name = a.as_bytes();
            match CPath::new(name).and_then(|p| statfs_path(&p)) {
                Ok(r) => {
                    w = w.max(r.from().len());
                    if t {
                        tw = tw.max(r.typ().len());
                    }
                }
                Err(e) => {
                    report(out, b"df", name, e)?;
                    rc = 1;
                }
            }
        }
        header(out, w, tw)?;
        for a in ops {
            if let Ok(r) = CPath::new(a.as_bytes()).and_then(|p| statfs_path(&p)) {
                row(out, &r, w, tw, h)?;
            }
        }
        return Ok(rc);
    }
    let mut w = MIN_W;
    let mut tw = if t { MIN_TW } else { 0 };
    let mut werr: std::io::Result<()> = Ok(());
    let listed = for_each_mount(&mut |ev| match ev {
        Ev::Width(r) => {
            if all || r.shown() {
                w = w.max(r.from().len());
                if t {
                    tw = tw.max(r.typ().len());
                }
            }
        }
        Ev::Header => werr = header(out, w, tw),
        Ev::Row(r) => {
            if werr.is_ok() && (all || r.shown()) {
                werr = row(out, r, w, tw, h);
            }
        }
    });
    let (seen, total) = match listed {
        Ok(t) => t,
        Err(e) => {
            report(out, b"df", b"cannot read the mount table", e)?;
            return Ok(1);
        }
    };
    werr?;
    if total > seen {
        let mut nb = [0u8; 20];
        out.write_all(b"df: ")?;
        out.write_all(fmt_u64(&mut nb, (total - seen) as u64))?;
        out.write_all(b" more mounts not listed\n")?;
    }
    Ok(0)
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    fn hs(bytes: u64) -> String {
        String::from_utf8(human(bytes).bytes().to_vec()).unwrap()
    }

    #[test]
    fn human_matches_zsshd_diskfmt() {
        assert_eq!(hs(0), "0");
        assert_eq!(hs(1023), "1023");
        assert_eq!(hs(1024), "1.0K");
        assert_eq!(hs(1025), "1.1K");
        assert_eq!(hs(10 * 1024 - 1), "10K");
        assert_eq!(hs(10 * 1024), "10K");
        assert_eq!(hs(1024 * 1024 - 1), "1.0M");
        assert_eq!(hs(1536 * 1024), "1.5M");
        assert_eq!(hs(800 * 1024 * 1024 * 1024), "800G");
        assert_eq!(hs(u64::MAX), "16E");
    }

    #[test]
    fn numbers() {
        assert_eq!(kblocks(10, 4096), 40);
        assert_eq!(kblocks(10, 512), 5);
        assert_eq!(kblocks(u64::MAX, 4096), u64::MAX);
        assert_eq!(use_pct(0, 0), None);
        assert_eq!(use_pct(1, 2), Some(34));
        assert_eq!(use_pct(50, 50), Some(50));
        assert_eq!(use_pct(u64::MAX, 1), None);
    }

    fn sample(from: &[u8], on: &[u8], blocks: u64) -> FsRow {
        let mut r = FsRow {
            bsize: 4096,
            blocks,
            bfree: blocks / 4,
            bavail: (blocks / 4) as i64,
            from: [0; NAME_CAP],
            from_len: from.len(),
            on: [0; NAME_CAP],
            on_len: on.len(),
            typ: [0; TYPE_CAP],
            typ_len: 3,
        };
        r.typ[..3].copy_from_slice(b"ufs");
        r.from[..from.len()].copy_from_slice(from);
        r.on[..on.len()].copy_from_slice(on);
        r
    }

    #[test]
    fn rows_line_up_with_the_header() {
        let mut out = Vec::new();
        let r = sample(b"/dev/ssd0.user", b"/user", 1000);
        header(&mut out, 14, 0).unwrap();
        row(&mut out, &r, 14, 0, false).unwrap();
        row(&mut out, &r, 14, 0, true).unwrap();
        let s = String::from_utf8(out).unwrap();
        let want = "Filesystem           Size       Used      Avail  Use% Mounted on\n\
                    /dev/ssd0.user       4000       3000       1000   75% /user\n\
                    /dev/ssd0.user       4.0M       3.0M      1000K   75% /user\n";
        assert_eq!(s, want);
        let mut out = Vec::new();
        header(&mut out, 14, 4).unwrap();
        row(&mut out, &r, 14, 4, false).unwrap();
        let s = String::from_utf8(out).unwrap();
        let want = "Filesystem     Type       Size       Used      Avail  Use% Mounted on\n\
                    /dev/ssd0.user ufs        4000       3000       1000   75% /user\n";
        assert_eq!(s, want);
        assert!(r.shown());
        assert!(!sample(b"devfs", b"/dev", 0).shown());
        assert!(!sample(b"x", b"/mnt/sandbox/NPXS40028_000/app0", 9).shown());
    }

    // Linux (the CI host-test job) has no getfsstat: df is a stub there.
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn df_paths_and_errors() {
        let tmp = std::env::temp_dir();
        let ts = tmp.to_str().unwrap();
        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &[ts]), 0);
        let s = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2, "{s}");
        assert!(lines[0].starts_with("Filesystem") && lines[0].ends_with("Use% Mounted on"));
        assert!(lines[1].ends_with('/') || lines[1].contains(" /"), "{s}");

        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &["-h", "/no/such/path", ts]), 1);
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("df: /no/such/path: no such file or directory\nFilesystem"), "{s}");
        assert_eq!(s.lines().count(), 3, "{s}");

        // -T adds the type column; the root file system has a non-empty type.
        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &["-T", "/"]), 0);
        let s = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 2, "{s}");
        let (h, r) = (lines[0].split_whitespace().collect::<Vec<_>>(), lines[1].split_whitespace().collect::<Vec<_>>());
        assert_eq!(h[..2], ["Filesystem", "Type"], "{s}");
        assert_eq!(r.len(), 7, "{s}"); // Filesystem Type Size Used Avail Use% Mounted-on
        assert!(r[1].chars().all(|c| c.is_ascii_alphanumeric()) && !r[1].is_empty(), "{s}");

        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &["-x"]), 1);
        assert!(out.starts_with(b"df: unknown option\n"));
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn df_lists_mounts() {
        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &[]), 0);
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("Filesystem"), "{s}");
        // The root file system is always there and never zero-size.
        assert!(s.lines().any(|l| l.ends_with(" /")), "{s}");
        let mut out = Vec::new();
        assert_eq!(do_df(&mut out, &["-ah"]), 0);
        let n_all = String::from_utf8(out).unwrap().lines().count();
        assert!(n_all >= s.lines().count());
    }
}
