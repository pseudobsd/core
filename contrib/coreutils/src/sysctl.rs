// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! `sysctl` applet (#187): read kernel variables by name, written from the documented
//! sysctl(3) / sysctl(8) behaviour, not from any other implementation's source.
//!
//! `sysctl [-n] [-a] [name ...]`. A name may also be a MIB by number (`4.2.6.11`). A named leaf prints `name: value` (`-n`: the value
//! alone); a named node prints every leaf under it; `-a` walks the whole tree. Integers,
//! strings and 64-bit numbers are printed as text; an opaque structure is written as its
//! raw bytes with no name and no newline (so `sysctl net.x | hexdump -C` works), and is
//! skipped in a walk. Read-only: `name=value` is refused.
//!
//! How it reaches the kernel (the #187 build question): neither `sysctlbyname` nor
//! `libc::sysctl` is used on the console. It is the one raw `__sysctl` syscall (SDK
//! `sys/syscall.h` `SYS___sysctl` 202), the way psshd's `uptime` reads `kern.boottime`
//! live, and the name lookup is the kernel's own `{CTL_SYSCTL, name2oid}` = `{0, 3}`.
//! The host build calls `libc::sysctl` (macOS and FreeBSD hosts only).
//!
//! The other `{0, n}` entries used are `{0, 1}` oid-name, `{0, 2}` next-oid and `{0, 4}`
//! oid-format, whose first four bytes are the entry's kind word (the low four bits are the
//! `CTLTYPE_*` value of SDK `sys/sysctl.h`). Those numbers are the FreeBSD/macOS layout
//! of `kern_sysctl.c`; they are not defined in the SDK header.

use crate::iohelp::os_msg;
use std::ffi::OsString;
use std::io::{self, Write};

const USAGE: &str = "usage: sysctl [-n] [-a] [name ...]";

// SDK sys/sysctl.h CTLTYPE_*.
const CTLTYPE: u32 = 0xf;
const T_NODE: u32 = 1;
const T_INT: u32 = 2;
const T_STRING: u32 = 3;
const T_S64: u32 = 4;
const T_OPAQUE: u32 = 5;
const T_UINT: u32 = 6;
const T_LONG: u32 = 7;
const T_ULONG: u32 = 8;
const T_U64: u32 = 9;
const T_U8: u32 = 0xa;
const T_U16: u32 = 0xb;
const T_S8: u32 = 0xc;
const T_S16: u32 = 0xd;
const T_S32: u32 = 0xe;
const T_U32: u32 = 0xf;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Opts {
    pub value_only: bool,
    pub all: bool,
    pub names: Vec<String>,
}

pub fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut flags_done = false;
    for a in args.iter().skip(1) {
        if !flags_done && a == "--" {
            flags_done = true;
        } else if !flags_done && a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'n' => o.value_only = true,
                    'a' => o.all = true,
                    other => return Err(format!("unknown option -- {other}\n{USAGE}")),
                }
            }
        } else if a.contains('=') {
            return Err(format!("{a}: read-only, cannot set a value"));
        } else {
            o.names.push(a.clone());
        }
    }
    if !o.all && o.names.is_empty() {
        return Err(USAGE.to_string());
    }
    Ok(o)
}

// ---- the kernel call ---------------------------------------------------------

/// One `__sysctl`. `old`/`oldlen` as in sysctl(3) (null `old` asks for the size).
#[cfg(target_vendor = "sie")]
fn raw(mib: &[libc::c_int], old: *mut u8, oldlen: &mut usize, new: &[u8]) -> Result<(), i32> {
    const SYS___SYSCTL: libc::c_int = 202;
    let newp = if new.is_empty() { core::ptr::null() } else { new.as_ptr() };
    // SAFETY: `mib` is live for `mib.len()` ints; `old` is null or writable for `*oldlen`
    // bytes (callers pass a buffer of that size); `oldlen` is a live usize; `newp` is null
    // or live for `new.len()` bytes.
    let r = unsafe {
        libc::syscall(
            SYS___SYSCTL,
            mib.as_ptr(),
            mib.len() as libc::c_uint,
            old,
            oldlen as *mut usize,
            newp,
            new.len(),
        )
    };
    if r != 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(())
    }
}

#[cfg(all(not(target_vendor = "sie"), any(target_os = "macos", target_os = "freebsd")))]
fn raw(mib: &[libc::c_int], old: *mut u8, oldlen: &mut usize, new: &[u8]) -> Result<(), i32> {
    let mut m = mib.to_vec();
    let newp = if new.is_empty() { core::ptr::null_mut() } else { new.as_ptr() as *mut libc::c_void };
    // SAFETY: as the console version; `m` is a private copy of the MIB.
    let r = unsafe {
        libc::sysctl(m.as_mut_ptr(), m.len() as libc::c_uint, old as *mut libc::c_void, oldlen, newp, new.len())
    };
    if r != 0 {
        Err(io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO))
    } else {
        Ok(())
    }
}

#[cfg(all(not(target_vendor = "sie"), not(any(target_os = "macos", target_os = "freebsd"))))]
fn raw(_mib: &[libc::c_int], _old: *mut u8, _oldlen: &mut usize, _new: &[u8]) -> Result<(), i32> {
    Err(libc::ENOSYS)
}

const CTL_SYSCTL: libc::c_int = 0;
const NAME: libc::c_int = 1;
const NEXT: libc::c_int = 2;
const NAME2OID: libc::c_int = 3;
const OIDFMT: libc::c_int = 4;
// Next-entry selectors `-a` tries, in order (#187 live defect 2: `{0,2}` returned no entry on the
// console). `{0,100}` is FreeBSD's next-without-skip (not live-checked; `{0,7}` was dropped: it is
// FreeBSD's oid-label, not a next query). When all fail, `-a` enumerates by probing child numbers with `{0,1}` (below).
const NEXT_SELECTORS: [libc::c_int; 2] = [NEXT, 100];
/// A zero-byte reply to a next-oid query (reported as this value, not an errno).
const EMPTY_REPLY: i32 = -1;

fn err_text(e: i32) -> String {
    if e == EMPTY_REPLY {
        "empty reply".to_string()
    } else {
        os_msg(&io::Error::from_raw_os_error(e))
    }
}

fn int_array(buf: &[u8]) -> Vec<libc::c_int> {
    buf.as_chunks::<4>().0.iter().map(|c| libc::c_int::from_ne_bytes(*c)).collect()
}

/// A MIB given by number (`4.2.6.11`): every dot-separated part a decimal integer. The kernel's
/// name lookup knows names only, so a numeric operand skips it (#192: an entry with no name, or
/// a name the lookup refuses, can still be read by its number).
pub fn numeric_mib(name: &str) -> Option<Vec<libc::c_int>> {
    if name.is_empty() {
        return None;
    }
    let mut mib = Vec::new();
    for part in name.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        mib.push(part.parse::<libc::c_int>().ok()?);
    }
    (mib.len() <= 24).then_some(mib)
}

/// A dotted name to its MIB.
fn name_to_mib(name: &str) -> Result<Vec<libc::c_int>, i32> {
    if name.is_empty() || name.contains('\0') {
        return Err(libc::ENOENT);
    }
    let mut buf = [0u8; 4 * 24];
    let mut len = buf.len();
    raw(&[CTL_SYSCTL, NAME2OID], buf.as_mut_ptr(), &mut len, name.as_bytes())?;
    Ok(int_array(&buf[..len]))
}

/// The dotted name of a MIB.
fn mib_to_name(mib: &[libc::c_int]) -> Result<String, i32> {
    let mut q = vec![CTL_SYSCTL, NAME];
    q.extend_from_slice(mib);
    let mut buf = vec![0u8; 1024];
    let mut len = buf.len();
    raw(&q, buf.as_mut_ptr(), &mut len, &[])?;
    let end = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
    Ok(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// The next entry after `mib` in tree order, by selector `sel`; `Ok(None)` at the end of the
/// tree (ENOENT); a zero-byte reply is `EMPTY_REPLY` and any other kernel error is returned, so
/// a walk cannot end silently on a refused query.
fn next_oid(sel: libc::c_int, mib: &[libc::c_int]) -> Result<Option<Vec<libc::c_int>>, i32> {
    let mut q = vec![CTL_SYSCTL, sel];
    q.extend_from_slice(mib);
    let mut buf = [0u8; 4 * 64];
    let mut len = buf.len();
    match raw(&q, buf.as_mut_ptr(), &mut len, &[]) {
        Ok(()) if len == 0 => Err(EMPTY_REPLY),
        Ok(()) => Ok(Some(int_array(&buf[..len]))),
        Err(libc::ENOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The entry's kind word (`CTLTYPE_*` in the low four bits).
fn kind_of(mib: &[libc::c_int]) -> Result<u32, i32> {
    let mut q = vec![CTL_SYSCTL, OIDFMT];
    q.extend_from_slice(mib);
    let mut buf = vec![0u8; 1024];
    let mut len = buf.len();
    raw(&q, buf.as_mut_ptr(), &mut len, &[])?;
    if len < 4 {
        return Err(libc::EINVAL);
    }
    Ok(u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]))
}

/// The entry's value bytes, growing the buffer if the value changes size between calls.
fn read_value(mib: &[libc::c_int]) -> Result<Vec<u8>, i32> {
    let mut len = 0usize;
    raw(mib, core::ptr::null_mut(), &mut len, &[])?;
    let mut cap = len + len / 8 + 64;
    for _ in 0..6 {
        let mut buf = vec![0u8; cap];
        let mut got = cap;
        match raw(mib, buf.as_mut_ptr(), &mut got, &[]) {
            Ok(()) => {
                buf.truncate(got);
                return Ok(buf);
            }
            Err(e) if e == libc::ENOMEM => cap *= 2,
            Err(e) => return Err(e),
        }
    }
    Err(libc::ENOMEM)
}

// ---- value text (pure) -------------------------------------------------------

/// A decoded value: text, or raw bytes for an opaque structure.
#[derive(Debug, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Raw(Vec<u8>),
}

/// Decode `bytes` by `kind`. A number whose byte count does not match its kind is left raw.
pub fn decode(kind: u32, bytes: &[u8]) -> Value {
    fn num<const N: usize>(b: &[u8]) -> Option<[u8; N]> {
        b.try_into().ok()
    }
    let text = match kind & CTLTYPE {
        T_STRING => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
        }
        T_INT | T_S32 => num::<4>(bytes).map(|a| i32::from_ne_bytes(a).to_string()),
        T_UINT | T_U32 => num::<4>(bytes).map(|a| u32::from_ne_bytes(a).to_string()),
        T_S64 | T_LONG => num::<8>(bytes).map(|a| i64::from_ne_bytes(a).to_string()),
        T_U64 | T_ULONG => num::<8>(bytes).map(|a| u64::from_ne_bytes(a).to_string()),
        T_U8 => num::<1>(bytes).map(|a| a[0].to_string()),
        T_S8 => num::<1>(bytes).map(|a| (a[0] as i8).to_string()),
        T_U16 => num::<2>(bytes).map(|a| u16::from_ne_bytes(a).to_string()),
        T_S16 => num::<2>(bytes).map(|a| i16::from_ne_bytes(a).to_string()),
        _ => None,
    };
    match text {
        Some(t) => Value::Text(t),
        None => Value::Raw(bytes.to_vec()),
    }
}

/// The kind to assume when the kernel gives none: 4 bytes are an int, 8 a long; printable
/// text (optionally NUL-ended) is a string; anything else is an opaque structure.
pub fn guess_kind(bytes: &[u8]) -> u32 {
    let nul_ended = bytes.last() == Some(&0);
    let text = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let texty = !text.is_empty() && text.iter().all(|&b| (0x20..=0x7e).contains(&b));
    if texty && (nul_ended || (bytes.len() != 4 && bytes.len() != 8)) {
        T_STRING
    } else if bytes.len() == 4 {
        T_INT
    } else if bytes.len() == 8 {
        T_LONG
    } else {
        T_OPAQUE
    }
}

/// The bytes to print for one variable.
pub fn render(name: &str, v: &Value, value_only: bool) -> Vec<u8> {
    match v {
        Value::Text(t) if value_only => format!("{t}\n").into_bytes(),
        Value::Text(t) => format!("{name}: {t}\n").into_bytes(),
        Value::Raw(b) => b.clone(),
    }
}

// ---- the tool ----------------------------------------------------------------

/// Print one leaf. `quiet` skips opaque structures and swallows read errors (a walk).
fn print_leaf(out: &mut dyn Write, mib: &[libc::c_int], name: &str, o: &Opts, walk: bool) -> Result<(), i32> {
    // If the kernel has no `{0,4}` oid-format entry, the kind is guessed from the value below,
    // so a named read still works (the format entry is Inferred for the console kernel).
    let kind = kind_of(mib).ok();
    if let Some(k) = kind {
        if k & CTLTYPE == T_NODE || (walk && k & CTLTYPE == T_OPAQUE) {
            return Ok(());
        }
    }
    let bytes = read_value(mib)?;
    let v = decode(kind.unwrap_or_else(|| guess_kind(&bytes)), &bytes);
    // A walk prints text only: a raw value there (an opaque structure, or a number whose size
    // did not match its kind) would put binary into the listing.
    if walk && matches!(v, Value::Raw(_)) {
        return Ok(());
    }
    out.write_all(&render(name, &v, o.value_only)).map_err(|_| libc::EPIPE)
}

/// Every leaf at or under `prefix`, in tree order, by next-entry selector `sel`. A leaf that
/// cannot be read is skipped. Failures go to `diag`, one line each, for the caller to print.
fn walk(
    out: &mut dyn Write,
    prefix: &[libc::c_int],
    start: Vec<libc::c_int>,
    o: &Opts,
    steps: &mut usize,
    sel: libc::c_int,
    diag: &mut Vec<String>,
) -> Result<(), i32> {
    let mut cur = start;
    let first = cur.clone();
    let mut name_fail = 0usize;
    let mut read_fail = 0usize;
    // A guard against a kernel that never ends the walk: real trees are a few thousand entries.
    for _ in 0..200_000 {
        let next = match next_oid(sel, &cur) {
            Ok(Some(n)) => n,
            Ok(None) => {
                if *steps == 0 {
                    diag.push(format!("next-oid {{0,{sel}}} after {cur:?}: no entry (ENOENT)"));
                }
                break;
            }
            Err(e) => {
                diag.push(format!("next-oid {{0,{sel}}} after {cur:?}: {}", err_text(e)));
                return Err(e);
            }
        };
        if !next.starts_with(prefix) {
            break;
        }
        *steps += 1;
        match mib_to_name(&next) {
            Ok(name) => match print_leaf(out, &next, &name, o, true) {
                Err(libc::EPIPE) => return Err(libc::EPIPE),
                Err(e) => {
                    if read_fail == 0 {
                        diag.push(format!("{name}: {}", err_text(e)));
                    }
                    read_fail += 1;
                }
                Ok(()) => {}
            },
            Err(e) => {
                if name_fail == 0 {
                    diag.push(format!("oid-name of {next:?}: {}", err_text(e)));
                }
                name_fail += 1;
            }
        }
        cur = next;
    }
    if name_fail + read_fail > 0 {
        diag.push(format!("{name_fail} oid-name and {read_fail} value reads failed in {} entries", *steps));
    }
    if *steps == 0 && prefix.is_empty() {
        diag.push(format!("the next-oid walk {{0,{sel}}} from {first:?} found no entry"));
        return Err(libc::ENOENT);
    }
    Ok(())
}

/// Child numbers probed under a node: every static number (below the kernel's first dynamic one,
/// 0x100), then dynamic ones until `DYN_MISS_LIMIT` misses in a row.
const STATIC_MAX: libc::c_int = 255;
const DYN_MISS_LIMIT: libc::c_int = 16;
const PROBE_DEPTH: usize = 12;
const PROBE_MAX_ENTRIES: usize = 20_000;

/// The no-next-oid walk (#187 live defect 2): for each child number under `prefix`, ask `{0,1}`
/// oid-name whether the entry exists, print a leaf, recurse into a node. Tree order, because
/// numbers are probed ascending. An entry whose `{0,4}` format is unreadable is both read and
/// descended into.
fn probe_walk(
    out: &mut dyn Write,
    prefix: &[libc::c_int],
    parent: &str,
    o: &Opts,
    steps: &mut usize,
    diag: &mut Vec<String>,
) -> Result<(), i32> {
    let mut i: libc::c_int = 1;
    let mut misses = 0;
    // Real trees are a few thousand entries; a lookup that "finds" everything must not run away.
    while *steps < PROBE_MAX_ENTRIES && (i <= STATIC_MAX || misses < DYN_MISS_LIMIT) {
        let mut mib = prefix.to_vec();
        mib.push(i);
        i += 1;
        let found = match mib_to_name(&mib) {
            // The name must extend the parent's: a lookup that answers for a number under a leaf
            // (macOS does for some) would otherwise recurse forever.
            Ok(name)
                if name.split('.').count() == mib.len()
                    && !name.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
                    && (parent.is_empty() || name.starts_with(&format!("{parent}."))) =>
            {
                Some(name)
            }
            Ok(_) => None,
            Err(e) => {
                // ENOENT is the plain "no such entry"; another errno (macOS gives EINVAL under
                // some nodes) is also a miss, noted once so a refused lookup stays visible.
                if e != libc::ENOENT && diag.len() < 8 && !diag.iter().any(|d| d.starts_with("oid-name probe")) {
                    diag.push(format!("oid-name probe of {mib:?}: {}", err_text(e)));
                }
                None
            }
        };
        let Some(name) = found else {
            if i - 1 > STATIC_MAX {
                misses += 1;
            }
            continue;
        };
        misses = 0;
        *steps += 1;
        let is_node = match kind_of(&mib) {
            Ok(k) => k & CTLTYPE == T_NODE,
            // No readable format: a value that cannot be read is taken for a node.
            Err(_) => read_value(&mib).is_err(),
        };
        if is_node {
            if mib.len() < PROBE_DEPTH {
                probe_walk(out, &mib, &name, o, steps, diag)?;
            }
        } else if let Err(e) = print_leaf(out, &mib, &name, o, true) {
            if e == libc::EPIPE {
                return Err(e);
            }
            if diag.len() < 8 {
                diag.push(format!("{name}: {}", err_text(e)));
            }
        }
    }
    Ok(())
}

/// `-a`: the next-oid walk by each selector from `{1}` then from `{}`; if the kernel gives no
/// entry to any, the probe walk. What failed is printed to stderr only when nothing worked or a
/// fallback was used (one note line, so the live run records which path answered).
fn walk_all(out: &mut dyn Write, o: &Opts) -> Result<(), i32> {
    let mut steps = 0usize;
    let mut diag: Vec<String> = Vec::new();
    for sel in NEXT_SELECTORS {
        for start in [vec![1], vec![]] {
            let r = walk(out, &[], start, o, &mut steps, sel, &mut diag);
            if steps > 0 || r == Err(libc::EPIPE) {
                if sel != NEXT {
                    eprintln!("sysctl: note: next-oid {{0,{NEXT}}} refused, {{0,{sel}}} answered");
                }
                for d in &diag {
                    eprintln!("sysctl: {d}");
                }
                return r;
            }
        }
    }
    let r = probe_walk(out, &[], "", o, &mut steps, &mut diag);
    if steps > 0 {
        eprintln!("sysctl: note: next-oid refused, enumerated by oid-name probing ({steps} entries)");
        return if r == Err(libc::EPIPE) { r } else { Ok(()) };
    }
    for d in &diag {
        eprintln!("sysctl: {d}");
    }
    eprintln!("sysctl: -a found no entry by next-oid or by oid-name probing");
    Err(r.err().unwrap_or(libc::ENOENT))
}

pub fn uumain(args: impl Iterator<Item = OsString>) -> i32 {
    let args: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let o = match parse(&args) {
        Ok(o) => o,
        Err(m) => {
            eprintln!("sysctl: {m}");
            return 1;
        }
    };
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut status = 0;
    if o.all {
        match walk_all(&mut out, &o) {
            Err(libc::EPIPE) => return 1,
            Err(_) => status = 1,
            Ok(()) => {}
        }
    }
    for name in &o.names {
        let looked_up = match numeric_mib(name) {
            Some(m) => Ok(m),
            None => name_to_mib(name),
        };
        let mib = match looked_up {
            Ok(m) => m,
            Err(_) => {
                eprintln!("sysctl: unknown oid '{name}'");
                status = 1;
                continue;
            }
        };
        let is_node = kind_of(&mib).map(|k| k & CTLTYPE == T_NODE).unwrap_or(false);
        let res = if is_node {
            let mut diag = Vec::new();
            let mut steps = 0usize;
            let mut r = walk(&mut out, &mib, mib.clone(), &o, &mut steps, NEXT, &mut diag);
            if steps == 0 && r != Err(libc::EPIPE) {
                // The console refuses next-oid (#187 defect 2): list the node by probing.
                diag.clear();
                steps = 0;
                r = probe_walk(&mut out, &mib, &mib_to_name(&mib).unwrap_or_else(|_| name.clone()), &o, &mut steps, &mut diag);
            }
            for d in &diag {
                eprintln!("sysctl: {d}");
            }
            r
        } else {
            print_leaf(&mut out, &mib, name, &o, false)
        };
        match res {
            Ok(()) => {}
            Err(libc::EPIPE) => return 1,
            Err(e) => {
                eprintln!("sysctl: {name}: {}", os_msg(&io::Error::from_raw_os_error(e)));
                status = 1;
            }
        }
    }
    if out.flush().is_err() {
        return 1;
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_numbers_strings_and_opaque() {
        assert_eq!(decode(T_INT, &7i32.to_ne_bytes()), Value::Text("7".into()));
        assert_eq!(decode(T_UINT, &u32::MAX.to_ne_bytes()), Value::Text("4294967295".into()));
        assert_eq!(decode(T_LONG, &(-3i64).to_ne_bytes()), Value::Text("-3".into()));
        assert_eq!(decode(T_U64, &9u64.to_ne_bytes()), Value::Text("9".into()));
        assert_eq!(decode(T_STRING, b"FreeBSD\0\0"), Value::Text("FreeBSD".into()));
        assert_eq!(decode(T_OPAQUE, &[1, 2, 3]), Value::Raw(vec![1, 2, 3]));
        // A size that does not match the kind stays raw.
        assert_eq!(decode(T_INT, &[1, 2]), Value::Raw(vec![1, 2]));
        // Flag bits above the type nibble do not matter.
        assert_eq!(decode(T_INT | 0x8000_0000, &1i32.to_ne_bytes()), Value::Text("1".into()));
    }

    #[test]
    fn guess_kind_without_an_oid_format() {
        assert_eq!(guess_kind(b"FreeBSD\0"), T_STRING);
        assert_eq!(guess_kind(b"12.4-RELEASE"), T_STRING);
        assert_eq!(guess_kind(&1000i32.to_ne_bytes()), T_INT);
        assert_eq!(guess_kind(&1000i64.to_ne_bytes()), T_LONG);
        assert_eq!(guess_kind(&[1, 2, 3]), T_OPAQUE);
        assert_eq!(guess_kind(&[]), T_OPAQUE);
    }

    #[test]
    fn render_forms() {
        let v = Value::Text("x".into());
        assert_eq!(render("a.b", &v, false), b"a.b: x\n");
        assert_eq!(render("a.b", &v, true), b"x\n");
        assert_eq!(render("a.b", &Value::Raw(vec![0, 1]), false), vec![0, 1]);
    }

    #[test]
    fn numeric_operands() {
        assert_eq!(numeric_mib("4.2.6.11"), Some(vec![4, 2, 6, 11]));
        assert_eq!(numeric_mib("1"), Some(vec![1]));
        assert_eq!(numeric_mib("kern.ostype"), None);
        assert_eq!(numeric_mib("4..6"), None);
        assert_eq!(numeric_mib("4.2."), None);
        assert_eq!(numeric_mib("-1.2"), None);
        assert_eq!(numeric_mib(""), None);
        assert_eq!(numeric_mib("99999999999"), None);
        assert_eq!(numeric_mib(&["1"; 24].join(".")).map(|m| m.len()), Some(24));
        assert_eq!(numeric_mib(&["1"; 25].join(".")), None);
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    #[test]
    fn probe_walk_enumerates_without_next_oid() {
        // The #187 live-defect-2 fallback, run on the host kernel (which does have next-oid).
        let o = parse(&["sysctl".into(), "-a".into()]).unwrap();
        let (mut out, mut steps, mut diag) = (Vec::new(), 0usize, Vec::new());
        probe_walk(&mut out, &[], "", &o, &mut steps, &mut diag).unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(steps >= 100 && steps < PROBE_MAX_ENTRIES, "{steps} entries, diag {diag:?}");
        assert!(text.lines().any(|l| l.starts_with("kern.ostype: ")), "no kern.ostype");
        assert!(text.lines().any(|l| l.starts_with("hw.ncpu: ")), "no hw.ncpu");
        // Same node walk the next-oid path gives: both reach kern.ostype with one value.
        let mut out2 = Vec::new();
        walk(&mut out2, &[1], vec![1], &o, &mut 0, NEXT, &mut Vec::new()).unwrap();
        let get = |b: &[u8]| String::from_utf8_lossy(b).lines().find(|l| l.starts_with("kern.ostype: ")).map(String::from);
        assert_eq!(get(&out), get(&out2));
        // A node by probing (`sysctl kern` on a console with no next-oid).
        let (mut out3, mut st3) = (Vec::new(), 0usize);
        probe_walk(&mut out3, &[1], "kern", &o, &mut st3, &mut Vec::new()).unwrap();
        assert_eq!(get(&out3), get(&out2));
    }

    #[test]
    fn parse_options() {
        let a: Vec<String> = ["sysctl", "-n", "kern.ostype", "hw.ncpu"].map(String::from).to_vec();
        let o = parse(&a).unwrap();
        assert!(o.value_only && !o.all);
        assert_eq!(o.names, ["kern.ostype", "hw.ncpu"]);
        assert!(parse(&["sysctl".into()]).is_err());
        assert!(parse(&["sysctl".into(), "kern.x=1".into()]).is_err());
        assert!(parse(&["sysctl".into(), "-z".into()]).is_err());
        assert!(parse(&["sysctl".into(), "-a".into()]).unwrap().all);
    }
}
