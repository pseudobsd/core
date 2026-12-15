//! `ps` rescue builtin, ported from zsshd `cmd_ps` (`src/app/shell.c`)
//! and `ps_state_letter` (`src/app/proc.c`), MIT. Child-safe: see `super`
//! (mod.rs) for the rules.
//!
//! The process table comes from `sysctl {CTL_KERN, KERN_PROC,
//! KERN_PROC_PROC}` (SDK `sys/sysctl.h`: 1, 14, 8), one `struct
//! kinfo_proc` per process. As with `stat` in `sys.rs`, the console's
//! layout is the PS5 payload SDK v0.45's FreeBSD 11 one, not the `libc`
//! crate's: `KINFO_PROC_SIZE` 1088 (`machine/proc.h`), and the field
//! offsets below were computed by compiling `sys/user.h` with
//! `clang -target x86_64-pc-freebsd11 -isystem <sdk>/target/include`
//! (`offsetof`, 2026-11-19). The host test fixture
//! (`testdata/kinfo_proc_fbsd11.bin`) is built the same way by
//! `testdata/kinfo_proc_fbsd11.c`, so a wrong offset here fails a test.
//! The `__sysctl` call is a raw syscall (SDK `sys/syscall.h`
//! `SYS___sysctl` 202).
//!
//! **Where the table goes, and why not the stack.** The child runs on a
//! 64 KiB stack (`child.rs` `CHILD_STACK_SIZE`) and allocates nothing.
//! At 1088 bytes a record, that stack could hold some 50 records with
//! nothing else on it, too few for a console process table. So the table
//! is read into `PS_TABLE`, a fixed `static` in `.bss` of
//! `PS_MAX_PROCS` records (272 KiB): the same mechanism `child.rs` uses
//! for `CHILD_STACK`. Without RFMEM each child gets its own copy-on-write
//! copy of the parent's memory, so only the child that runs `ps` ever
//! touches those pages, the parent never does, and two children never
//! share them. It is a fixed buffer like a stack one: no allocator, no
//! lock, no growth.
//!
//! **Overflow is loud.** `ps` asks the kernel for the table's size first
//! (a null buffer). If the table is larger than `PS_TABLE`, or grows past
//! it between the two calls (`ENOMEM`), `ps` still lists the records that
//! fit, then prints `ps: process table did not fit: ...` with both sizes
//! and exits 1. It never drops rows silently. A record the walk cannot
//! read (a `ki_structsize` below 1088 or past the data) also ends the
//! listing with a message and status 1.
//!
//! Differences from zsshd: no `TITLEID` column (zsshd calls
//! `sceKernelGetAppInfo` per row; psshd's child does not call SDK library
//! functions whose locking is not known); options are refused rather than
//! ignored; on the host `ps` reports "not supported" (the host's
//! `kinfo_proc` is not FreeBSD 11's), and the tests drive the row
//! formatter with the fixture instead.

// On the host only the tests call the table walker (do_ps reports "not
// supported" there).
#![cfg_attr(not(target_vendor = "sie"), allow(dead_code))]

use std::io::{self, Write};

use super::sys::{fmt_u64, Line};

/// FreeBSD 11 amd64 `sizeof(struct kinfo_proc)` (SDK `machine/proc.h`
/// `KINFO_PROC_SIZE`).
pub const KINFO_PROC_SIZE: usize = 1088;
/// Offsets into `struct kinfo_proc` (SDK `sys/user.h`, by `offsetof`).
const OFF_STRUCTSIZE: usize = 0; // int
const OFF_PID: usize = 72; // pid_t
const OFF_PPID: usize = 76; // pid_t
const OFF_RSSIZE: usize = 264; // segsz_t (int64), pages
const OFF_STAT: usize = 388; // char
const OFF_COMM: usize = 447; // char[COMMLEN + 1]
/// `COMMLEN` 19 + NUL.
const COMM_CAP: usize = 20;

/// How many records `PS_TABLE` holds.
pub const PS_MAX_PROCS: usize = 256;
/// `PS_TABLE`'s size in bytes.
pub const PS_TABLE_BYTES: usize = PS_MAX_PROCS * KINFO_PROC_SIZE;

/// The table buffer (see the module doc): `.bss`, touched only in the
/// child's copy-on-write copy.
#[cfg(target_vendor = "sie")]
static mut PS_TABLE: [u8; PS_TABLE_BYTES] = [0; PS_TABLE_BYTES];

/// Page size to fall back on if `hw.pagesize` cannot be read: the PS5's
/// 16 KiB, as zsshd's `cmd_ps` falls back.
const FALLBACK_PAGE_KIB: u64 = 16;

/// `ps`: `PID PPID STAT RSS COMMAND` for every process. Status 0; 1 on a
/// sysctl error, a table that did not fit, a malformed record, an
/// operand, or a failed write.
pub fn do_ps(out: &mut dyn Write, args: &[&str]) -> i32 {
    if !args.is_empty() {
        let _ = out.write_all(b"ps: usage: ps (no options)\n");
        return 1;
    }
    #[cfg(target_vendor = "sie")]
    {
        ps_console(out)
    }
    #[cfg(not(target_vendor = "sie"))]
    {
        let _ = out.write_all(b"ps: not supported on this host\n");
        1
    }
}

#[cfg(target_vendor = "sie")]
fn ps_console(out: &mut dyn Write) -> i32 {
    use super::sys::report;
    use core::ffi::c_int;

    const CTL_KERN: c_int = 1;
    const KERN_PROC: c_int = 14;
    const KERN_PROC_PROC: c_int = 8;
    const CTL_HW: c_int = 6;
    const HW_PAGESIZE: c_int = 7;

    let mut page: c_int = 0;
    let mut plen = core::mem::size_of::<c_int>();
    let page_kib = match sysctl(&[CTL_HW, HW_PAGESIZE], &mut page as *mut c_int as *mut u8, &mut plen) {
        Ok(()) if page >= 1024 => page as u64 / 1024,
        _ => FALLBACK_PAGE_KIB,
    };

    let mib = [CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0];
    let mut need = 0usize;
    if let Err(e) = sysctl(&mib, core::ptr::null_mut(), &mut need) {
        let _ = report(out, b"ps", b"sysctl", e);
        return 1;
    }
    // SAFETY: the child's own copy of the static (module doc); nothing
    // else in this process touches it while `ps` runs.
    let table: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(PS_TABLE) as *mut u8, PS_TABLE_BYTES)
    };
    let mut got = PS_TABLE_BYTES;
    let overflow = match sysctl(&mib, table.as_mut_ptr(), &mut got) {
        Ok(()) => need > PS_TABLE_BYTES,
        // The kernel copies what fits, sets `got` to it, and says ENOMEM.
        Err(libc::ENOMEM) => true,
        Err(e) => {
            let _ = report(out, b"ps", b"sysctl", e);
            return 1;
        }
    };
    let data = table.get(..got.min(PS_TABLE_BYTES)).unwrap_or(&[]);
    let mut rc = match write_table(out, data, page_kib) {
        Ok(Walk::Clean(_)) => 0,
        Ok(Walk::Malformed(_)) => 1,
        Err(_) => return 1,
    };
    if overflow {
        if write_overflow(out, need, got).is_err() {
            return 1;
        }
        rc = 1;
    }
    rc
}

/// `__sysctl(mib, old, oldlen, NULL, 0)` as a raw syscall. `Err(errno)`.
#[cfg(target_vendor = "sie")]
fn sysctl(mib: &[core::ffi::c_int], old: *mut u8, len: &mut usize) -> Result<(), i32> {
    /// SDK `sys/syscall.h` `SYS___sysctl`.
    const SYS___SYSCTL: core::ffi::c_int = 202;
    // SAFETY: `mib` is live for `mib.len()` ints; `old` is null or
    // writable for `*len` bytes; `len` is a live usize.
    let r = unsafe {
        libc::syscall(
            SYS___SYSCTL,
            mib.as_ptr(),
            mib.len() as core::ffi::c_uint,
            old,
            len as *mut usize,
            core::ptr::null::<u8>(),
            0usize,
        )
    };
    if r != 0 {
        return Err(super::sys::errno());
    }
    Ok(())
}

/// `ps: process table did not fit: listed <got/1088> of about
/// <need/1088> processes (buffer holds <PS_MAX_PROCS>)\n`.
pub fn write_overflow(out: &mut dyn Write, need: usize, got: usize) -> io::Result<()> {
    let mut nb = [0u8; 20];
    out.write_all(b"ps: process table did not fit: listed ")?;
    out.write_all(fmt_u64(&mut nb, (got / KINFO_PROC_SIZE) as u64))?;
    out.write_all(b" of about ")?;
    let about = need.div_ceil(KINFO_PROC_SIZE).max(got / KINFO_PROC_SIZE + 1);
    out.write_all(fmt_u64(&mut nb, about as u64))?;
    out.write_all(b" processes (buffer holds ")?;
    out.write_all(fmt_u64(&mut nb, PS_MAX_PROCS as u64))?;
    out.write_all(b")\n")
}

/// How a table walk ended. Both carry the number of rows printed.
#[derive(Debug, PartialEq, Eq)]
pub enum Walk {
    /// Every byte was consumed by whole records.
    Clean(usize),
    /// A record could not be read; a message was printed after the rows.
    Malformed(usize),
}

fn rd_i32(b: &[u8], off: usize) -> Option<i32> {
    let s = b.get(off..off + 4)?;
    Some(i32::from_ne_bytes([*s.first()?, *s.get(1)?, *s.get(2)?, *s.get(3)?]))
}

fn rd_i64(b: &[u8], off: usize) -> Option<i64> {
    let s = b.get(off..off + 8)?;
    let mut a = [0u8; 8];
    for (d, v) in a.iter_mut().zip(s) {
        *d = *v;
    }
    Some(i64::from_ne_bytes(a))
}

/// zsshd's `ps_state_letter`: `ki_stat` (SDK `sys/proc.h` SIDL..SLOCK).
pub fn state_letter(stat: u8) -> u8 {
    match stat {
        1 => b'I',
        2 => b'R',
        3 => b'S',
        4 => b'T',
        5 => b'Z',
        6 => b'W',
        7 => b'L',
        _ => b'?',
    }
}

/// Print the header and one row per FreeBSD 11 `kinfo_proc` record in
/// `buf` (a `KERN_PROC` sysctl result), zsshd's columns: `%5d %5d %c
/// %7ldK %s`. Records are stepped by their own `ki_structsize`, which
/// must be at least `KINFO_PROC_SIZE`. Pure, so the host tests drive it
/// with the fixture. `Err` only if a write fails.
pub fn write_table(out: &mut dyn Write, buf: &[u8], page_kib: u64) -> io::Result<Walk> {
    out.write_all(b"  PID  PPID STAT      RSS COMMAND\n")?;
    let mut off = 0usize;
    let mut rows = 0usize;
    while off < buf.len() {
        let rec_size = rd_i32(buf, off + OFF_STRUCTSIZE).unwrap_or(0);
        let rec = match usize::try_from(rec_size) {
            Ok(n) if n >= KINFO_PROC_SIZE && off + n <= buf.len() => n,
            _ => {
                let mut nb = [0u8; 20];
                out.write_all(b"ps: unreadable process record at byte ")?;
                out.write_all(fmt_u64(&mut nb, off as u64))?;
                out.write_all(b"\n")?;
                return Ok(Walk::Malformed(rows));
            }
        };
        let r = buf.get(off..off + rec).unwrap_or(&[]);
        write_row(out, r, page_kib)?;
        rows += 1;
        off += rec;
    }
    Ok(Walk::Clean(rows))
}

fn write_row(out: &mut dyn Write, r: &[u8], page_kib: u64) -> io::Result<()> {
    let pid = rd_i32(r, OFF_PID).unwrap_or(0);
    let ppid = rd_i32(r, OFF_PPID).unwrap_or(0);
    let rss_pages = rd_i64(r, OFF_RSSIZE).unwrap_or(0);
    let stat = r.get(OFF_STAT).copied().unwrap_or(0);
    let comm_raw = r.get(OFF_COMM..OFF_COMM + COMM_CAP).unwrap_or(&[]);
    // ki_comm is NUL-terminated within its 20 bytes; a full one is not.
    let comm_len = comm_raw.iter().position(|&b| b == 0).unwrap_or(comm_raw.len());
    let comm = comm_raw.get(..comm_len).unwrap_or(&[]);

    let mut line = Line::new();
    let mut nb = [0u8; 20];
    push_right(&mut line, &mut nb, pid as i64, 5);
    line.push(b" ");
    push_right(&mut line, &mut nb, ppid as i64, 5);
    line.push(b" ");
    line.push(&[state_letter(stat)]);
    line.push(b"    ");
    let kib = (rss_pages.max(0) as u64).saturating_mul(page_kib);
    let digits = fmt_u64(&mut nb, kib);
    line.pad(7usize.saturating_sub(digits.len()));
    line.push(digits);
    line.push(b"K ");
    line.push(comm);
    line.push(b"\n");
    out.write_all(line.bytes())
}

/// `v` right-aligned in `width` columns (`%<width>d`).
fn push_right(line: &mut Line, nb: &mut [u8; 20], v: i64, width: usize) {
    let digits = fmt_u64(nb, v.unsigned_abs());
    let len = digits.len() + usize::from(v < 0);
    line.pad(width.saturating_sub(len));
    if v < 0 {
        line.push(b"-");
    }
    line.push(digits);
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    /// Three records (pids 1, 54321, 99999) laid out by the SDK's own
    /// headers; see testdata/kinfo_proc_fbsd11.c.
    const FIXTURE: &[u8] = include_bytes!("testdata/kinfo_proc_fbsd11.bin");

    fn table(buf: &[u8], page_kib: u64) -> (Walk, String) {
        let mut out = Vec::new();
        let w = write_table(&mut out, buf, page_kib).unwrap();
        (w, String::from_utf8(out).unwrap())
    }

    #[test]
    fn ps_formats_sdk_layout_fixture_rows() {
        assert_eq!(FIXTURE.len(), 3 * KINFO_PROC_SIZE);
        let (w, s) = table(FIXTURE, 16);
        assert_eq!(w, Walk::Clean(3));
        assert_eq!(
            s,
            "  PID  PPID STAT      RSS COMMAND\n\
             \x20   1     0 S        160K init\n\
             54321     1 R    1975296K SceShellCore\n\
             99999 54321 Z          0K abcdefghijklmnopqrs\n"
        );
    }

    #[test]
    fn ps_reports_a_truncated_record_after_the_rows_it_read() {
        // One whole record, then 100 bytes of the next.
        let cut = &FIXTURE[..KINFO_PROC_SIZE + 100];
        let (w, s) = table(cut, 4);
        assert_eq!(w, Walk::Malformed(1));
        assert!(s.contains("    1     0 S         40K init\n"), "{s}");
        assert!(s.ends_with("ps: unreadable process record at byte 1088\n"), "{s}");
    }

    #[test]
    fn ps_reports_a_short_structsize() {
        let mut v = FIXTURE.to_vec();
        v[KINFO_PROC_SIZE..KINFO_PROC_SIZE + 4].copy_from_slice(&512i32.to_ne_bytes());
        let (w, s) = table(&v, 16);
        assert_eq!(w, Walk::Malformed(1));
        assert!(s.ends_with("ps: unreadable process record at byte 1088\n"), "{s}");
    }

    #[test]
    fn ps_empty_table_is_header_only() {
        let (w, s) = table(&[], 16);
        assert_eq!(w, Walk::Clean(0));
        assert_eq!(s, "  PID  PPID STAT      RSS COMMAND\n");
    }

    #[test]
    fn ps_overflow_message_names_both_sizes() {
        let mut out = Vec::new();
        write_overflow(&mut out, 300 * KINFO_PROC_SIZE, PS_TABLE_BYTES).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ps: process table did not fit: listed 256 of about 300 processes (buffer holds 256)\n"
        );
    }

    #[test]
    fn ps_state_letters_match_zsshd() {
        assert_eq!(state_letter(1), b'I');
        assert_eq!(state_letter(3), b'S');
        assert_eq!(state_letter(7), b'L');
        assert_eq!(state_letter(0), b'?');
        assert_eq!(state_letter(8), b'?');
    }

    #[test]
    fn ps_refuses_operands_and_host() {
        let mut out = Vec::new();
        assert_eq!(do_ps(&mut out, &["-ax"]), 1);
        assert_eq!(out, b"ps: usage: ps (no options)\n");
        let mut out = Vec::new();
        assert_eq!(do_ps(&mut out, &[]), 1);
        assert_eq!(out, b"ps: not supported on this host\n");
    }
}
