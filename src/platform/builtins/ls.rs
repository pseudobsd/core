//! `ls` rescue builtin, ported from zsshd `cmd_ls` (`src/app/shell.c`,
//! MIT). Child-safe: see `super` (mod.rs) for the rules.
//!
//! One line per entry, sorted by name, `.` and `..` left out (as zsshd):
//!
//! ```text
//! drwxr-xr-x    - root  2026-11-19 18:20 dirname
//! .rw-r--r-- 4.9k 1000  2026-11-19 18:20 filename
//! ```
//!
//! Differences from zsshd, all because the child may not allocate or take
//! a lock: the names are sorted in a fixed stack arena (`NAME_ARENA`
//! bytes, at most `MAX_SORTED` entries; a bigger directory is listed
//! unsorted after a one-line note, never cut short); the time is UTC from
//! integer math (`localtime_r` and `strftime` may load the zone file and
//! allocate); there are no Nerd Font glyphs or colours (the output is an
//! exec channel, not a terminal). Paths are used as given (psshd has no
//! `cd`); no operand means `.`. Entries are `lstat`ed, so a symlink shows
//! as `l`; an operand that is a symlink to a directory is listed as the
//! directory.

use std::io::{self, Write};

use super::sys::{fmt_u64, lstat, report, CPath, Dir, Line, Meta};

/// Bytes of name storage for sorting (on the child's stack).
pub const NAME_ARENA: usize = 12 * 1024;
/// Most entries `ls` sorts; past this (or a full arena) it lists unsorted.
pub const MAX_SORTED: usize = 512;

/// `ls [PATH...]`. Status 0; 1 if any operand is missing or unreadable
/// (its message goes to `out` and the rest still list), or if a write
/// fails (stops at once).
pub fn do_ls(out: &mut dyn Write, args: &[&str]) -> i32 {
    let dot: [&str; 1] = ["."];
    let ops: &[&str] = if args.is_empty() { &dot } else { args };
    let mut rc = 0;
    for op in ops {
        match ls_one(out, op.as_bytes(), ops.len() > 1) {
            Ok(true) => {}
            Ok(false) => rc = 1,
            Err(_) => return 1,
        }
    }
    rc
}

/// List one operand. `Ok(false)` when it failed and a message was
/// written; `Err` when writing to `out` failed.
fn ls_one(out: &mut dyn Write, op: &[u8], header: bool) -> io::Result<bool> {
    let path = match CPath::new(op) {
        Ok(p) => p,
        Err(e) => return report(out, b"ls", op, e).map(|_| false),
    };
    let meta = match lstat(&path) {
        Ok(m) => m,
        Err(e) => return report(out, b"ls", op, e).map(|_| false),
    };
    if !meta.is_dir() && !meta.is_link() {
        return write_entry(out, &meta, op).map(|_| true);
    }
    let mut dir = match Dir::open(&path) {
        Ok(d) => d,
        // A symlink that is not to a directory: list the link itself.
        Err(_) if meta.is_link() => return write_entry(out, &meta, op).map(|_| true),
        Err(e) => return report(out, b"ls", op, e).map(|_| false),
    };
    if header {
        out.write_all(op)?;
        out.write_all(b":\n")?;
    }
    list_dir(out, &mut dir, op)
}

/// Sort space for one directory's names.
struct Names {
    arena: [u8; NAME_ARENA],
    used: usize,
    /// (start, len) into `arena`.
    ents: [(u16, u16); MAX_SORTED],
    n: usize,
}

fn name_at<'a>(arena: &'a [u8], ent: Option<&(u16, u16)>) -> &'a [u8] {
    match ent {
        Some(&(s, l)) => arena.get(s as usize..s as usize + l as usize).unwrap_or(&[]),
        None => &[],
    }
}

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

fn list_dir(out: &mut dyn Write, dir: &mut Dir, dirpath: &[u8]) -> io::Result<bool> {
    let mut names = Names {
        arena: [0; NAME_ARENA],
        used: 0,
        ents: [(0, 0); MAX_SORTED],
        n: 0,
    };
    let mut overflow = false;
    let read = dir.for_each(&mut |name| {
        if is_dot(name) {
            return true;
        }
        let start = names.used;
        let end = start + name.len();
        if names.n >= MAX_SORTED || end > NAME_ARENA {
            overflow = true;
            return false;
        }
        let (Some(dst), Some(slot)) = (names.arena.get_mut(start..end), names.ents.get_mut(names.n))
        else {
            overflow = true;
            return false;
        };
        dst.copy_from_slice(name);
        *slot = (start as u16, name.len() as u16);
        names.used = end;
        names.n += 1;
        true
    });
    if let Err(e) = read {
        return report(out, b"ls", dirpath, e).map(|_| false);
    }

    if overflow {
        return list_unsorted(out, dir, dirpath);
    }

    // Insertion sort of the (start, len) pairs by name bytes.
    let n = names.n;
    for i in 1..n {
        let mut j = i;
        while j > 0 {
            let a = names.ents.get(j - 1).copied();
            let b = names.ents.get(j).copied();
            let (Some(a), Some(b)) = (a, b) else { break };
            if name_at(&names.arena, Some(&a)) <= name_at(&names.arena, Some(&b)) {
                break;
            }
            if let Some(s) = names.ents.get_mut(j - 1) {
                *s = b;
            }
            if let Some(s) = names.ents.get_mut(j) {
                *s = a;
            }
            j -= 1;
        }
    }

    for i in 0..n {
        let name = name_at(&names.arena, names.ents.get(i));
        write_child(out, dirpath, name)?;
    }
    Ok(true)
}

/// Too many names to sort on the stack: say so, then list in directory
/// order. Every entry still prints.
fn list_unsorted(out: &mut dyn Write, dir: &mut Dir, dirpath: &[u8]) -> io::Result<bool> {
    let mut nb = [0u8; 20];
    out.write_all(b"ls: ")?;
    out.write_all(dirpath)?;
    out.write_all(b": more than ")?;
    out.write_all(fmt_u64(&mut nb, MAX_SORTED as u64))?;
    out.write_all(b" entries or names too long to sort; listing unsorted\n")?;
    if let Err(e) = dir.rewind() {
        return report(out, b"ls", dirpath, e).map(|_| false);
    }
    let mut werr: Option<io::Error> = None;
    let read = dir.for_each(&mut |name| {
        if is_dot(name) {
            return true;
        }
        match write_child(out, dirpath, name) {
            Ok(()) => true,
            Err(e) => {
                werr = Some(e);
                false
            }
        }
    });
    if let Some(e) = werr {
        return Err(e);
    }
    if let Err(e) = read {
        return report(out, b"ls", dirpath, e).map(|_| false);
    }
    Ok(true)
}

/// One entry of a directory listing: `lstat` `dirpath/name` and print it.
/// An entry that cannot be `lstat`ed (gone since the read, path too long)
/// prints with `?` fields, as zsshd prints it with zeroed fields.
fn write_child(out: &mut dyn Write, dirpath: &[u8], name: &[u8]) -> io::Result<()> {
    match CPath::join(dirpath, name).and_then(|p| lstat(&p)) {
        Ok(m) => write_entry(out, &m, name),
        Err(_) => {
            out.write_all(b"??????????    ? ?     ????-??-?? ??:?? ")?;
            out.write_all(name)?;
            out.write_all(b"\n")
        }
    }
}

/// `perms size owner date name\n`, zsshd's column order and widths
/// (`%s %4s %-5s %s `).
fn write_entry(out: &mut dyn Write, m: &Meta, name: &[u8]) -> io::Result<()> {
    let mut line = Line::new();
    line.push(&perms(m));
    line.push(b" ");
    let mut sb = [0u8; 8];
    let size: &[u8] = if m.is_dir() { b"-" } else { human_size(&mut sb, m.size) };
    line.pad(4usize.saturating_sub(size.len()));
    line.push(size);
    line.push(b" ");
    let mut ob = [0u8; 20];
    let owner: &[u8] = if m.uid == 0 { b"root" } else { fmt_u64(&mut ob, m.uid as u64) };
    line.push(owner);
    line.pad(5usize.saturating_sub(owner.len()));
    line.push(b" ");
    line.push(&utc_date(m.mtime));
    line.push(b" ");
    out.write_all(line.bytes())?;
    out.write_all(name)?;
    out.write_all(b"\n")
}

/// zsshd's permission string: `d` for a directory, `l` for a symlink, `.`
/// otherwise, then `rwxrwxrwx` with `-` for each clear bit.
fn perms(m: &Meta) -> [u8; 10] {
    let mut p = [b'-'; 10];
    if let Some(kind) = p.first_mut() {
        *kind = if m.is_dir() {
            b'd'
        } else if m.is_link() {
            b'l'
        } else {
            b'.'
        };
    }
    let rwx = *b"rwxrwxrwx";
    for (b, (slot, ch)) in p.iter_mut().skip(1).zip(rwx.iter()).enumerate() {
        if m.mode & (1 << (8 - b)) != 0 {
            *slot = *ch;
        }
    }
    p
}

/// zsshd's human size: bytes below 1000, else divide by 1024 into
/// k/M/G/T while >= 1000, one decimal below 10 (`4.9k`), none above
/// (`12k`). Integer tenths, rounded to nearest, in place of `double`.
fn human_size(buf: &mut [u8; 8], size: i64) -> &[u8] {
    let units = *b"kMGT";
    let mut x = (size.max(0) as u64).saturating_mul(10);
    let mut u: Option<u8> = None;
    for &unit in units.iter() {
        if x < 10_000 {
            break;
        }
        x = x.saturating_add(512) / 1024;
        u = Some(unit);
    }
    let mut nb = [0u8; 20];
    let mut len = 0usize;
    let mut put = |b: &[u8], len: &mut usize| {
        for &c in b {
            if let Some(s) = buf.get_mut(*len) {
                *s = c;
                *len += 1;
            }
        }
    };
    match u {
        None => put(fmt_u64(&mut nb, x / 10), &mut len),
        Some(unit) if x < 100 => {
            put(fmt_u64(&mut nb, x / 10), &mut len);
            put(b".", &mut len);
            put(fmt_u64(&mut nb, x % 10), &mut len);
            put(&[unit], &mut len);
        }
        Some(unit) => {
            put(fmt_u64(&mut nb, x.saturating_add(5) / 10), &mut len);
            put(&[unit], &mut len);
        }
    }
    buf.get(..len).unwrap_or(&[])
}

/// `YYYY-MM-DD HH:MM` (UTC) for a Unix time. Days to a civil date by
/// Howard Hinnant's `civil_from_days` (public domain), integer only.
fn utc_date(t: i64) -> [u8; 16] {
    // Clamp far outside any real file time so nothing below can overflow.
    let t = t.clamp(-(1i64 << 40), 1i64 << 40);
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    let (hh, mm) = (secs / 3600, (secs % 3600) / 60);

    let mut o = *b"0000-00-00 00:00";
    let mut put = |at: usize, width: usize, v: i64| {
        let mut v = v.unsigned_abs();
        for k in (0..width).rev() {
            if let Some(s) = o.get_mut(at + k) {
                *s = b'0' + (v % 10) as u8;
            }
            v /= 10;
        }
    };
    put(0, 4, y);
    put(5, 2, m);
    put(8, 2, d);
    put(11, 2, hh);
    put(14, 2, mm);
    o
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("psshd-ls-{}-{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn run(args: &[&str]) -> (i32, String) {
        let mut out = Vec::new();
        let rc = do_ls(&mut out, args);
        (rc, String::from_utf8(out).unwrap())
    }

    /// The name column of each output line (after the 5 fixed columns).
    fn names(s: &str) -> Vec<String> {
        s.lines().map(|l| l.rsplit(' ').next().unwrap().to_string()).collect()
    }

    #[test]
    fn ls_missing_path_is_status_1_with_message() {
        let d = tmp("missing");
        let p = d.join("nope");
        let ps = p.to_str().unwrap();
        let (rc, out) = run(&[ps]);
        assert_eq!(rc, 1);
        assert_eq!(out, format!("ls: {ps}: no such file or directory\n"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ls_empty_dir_prints_nothing() {
        let d = tmp("empty");
        let (rc, out) = run(&[d.to_str().unwrap()]);
        assert_eq!(rc, 0);
        assert_eq!(out, "");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ls_lists_sorted_with_zsshd_columns() {
        let d = tmp("sorted");
        std::fs::write(d.join("zeta"), b"hello").unwrap();
        std::fs::create_dir(d.join("alpha")).unwrap();
        std::fs::write(d.join("Mid"), vec![0u8; 5000]).unwrap();
        let (rc, out) = run(&[d.to_str().unwrap()]);
        assert_eq!(rc, 0);
        assert_eq!(names(&out), vec!["Mid", "alpha", "zeta"]);
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[0].starts_with(".rw"), "{}", lines[0]);
        assert_eq!(&lines[0][10..16], " 4.9k ");
        assert!(lines[1].starts_with("drwx"), "{}", lines[1]);
        assert_eq!(&lines[1][10..16], "    - ");
        assert_eq!(&lines[2][10..16], "    5 ");
        // perms(10) sp size(4) sp owner(>=5) sp date(16) sp name
        for l in &lines {
            let date = &l[l.len() - l.rsplit(' ').next().unwrap().len() - 17..][..16];
            assert_eq!(date.as_bytes()[4], b'-', "{l}");
            assert_eq!(date.as_bytes()[13], b':', "{l}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ls_file_operand_prints_one_line_with_the_given_name() {
        let d = tmp("file");
        let f = d.join("one");
        std::fs::write(&f, b"x").unwrap();
        let fs = f.to_str().unwrap();
        let (rc, out) = run(&[fs]);
        assert_eq!(rc, 0);
        assert_eq!(out.lines().count(), 1);
        assert!(out.ends_with(&format!(" {fs}\n")), "{out}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ls_dir_larger_than_the_sort_buffer_lists_every_entry_unsorted() {
        let d = tmp("big");
        let count = MAX_SORTED + 88;
        for i in 0..count {
            std::fs::write(d.join(format!("f{i:04}")), b"").unwrap();
        }
        let ds = d.to_str().unwrap();
        let (rc, out) = run(&[ds]);
        assert_eq!(rc, 0);
        let mut lines = out.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!("ls: {ds}: more than {MAX_SORTED} entries or names too long to sort; listing unsorted")
        );
        let mut got: Vec<String> = lines.map(|l| l.rsplit(' ').next().unwrap().to_string()).collect();
        got.sort();
        let want: Vec<String> = (0..count).map(|i| format!("f{i:04}")).collect();
        assert_eq!(got, want);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn ls_continues_past_a_bad_operand_with_headers() {
        let d = tmp("multi");
        std::fs::write(d.join("a"), b"").unwrap();
        let ds = d.to_str().unwrap();
        let missing = d.join("zz");
        let ms = missing.to_str().unwrap();
        let (rc, out) = run(&[ms, ds]);
        assert_eq!(rc, 1);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], format!("ls: {ms}: no such file or directory"));
        assert_eq!(lines[1], format!("{ds}:"));
        assert!(lines[2].ends_with(" a"));
        assert_eq!(lines.len(), 3);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// 38.8 was first reported as "fails without a trailing `/`, works
    /// with one" (the real cause was the getdents buffer size, `sys.rs`
    /// `DIRENT_BUF`). Both operand forms must list the same entries.
    #[test]
    fn ls_dir_operand_with_and_without_trailing_slash_lists_the_same() {
        let d = tmp("slash");
        std::fs::create_dir(d.join("sub")).unwrap();
        std::fs::write(d.join("f"), b"x").unwrap();
        let bare = d.to_str().unwrap().to_string();
        let slash = format!("{bare}/");
        let (rc1, out1) = run(&[&bare]);
        let (rc2, out2) = run(&[&slash]);
        assert_eq!((rc1, rc2), (0, 0));
        assert_eq!(names(&out1), vec!["f", "sub"]);
        assert_eq!(out1, out2);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn human_size_matches_zsshd() {
        let mut b = [0u8; 8];
        assert_eq!(human_size(&mut b, 0), b"0");
        assert_eq!(human_size(&mut b, 999), b"999");
        assert_eq!(human_size(&mut b, 1000), b"1.0k");
        assert_eq!(human_size(&mut b, 5000), b"4.9k");
        assert_eq!(human_size(&mut b, 12 * 1024), b"12k");
        assert_eq!(human_size(&mut b, 1024 * 1024), b"1.0M");
        let max = human_size(&mut b, i64::MAX);
        assert!(max.ends_with(b"T") && max.len() <= 8, "{max:?}");
        assert_eq!(human_size(&mut b, -1), b"0");
    }

    #[test]
    fn utc_date_known_points() {
        assert_eq!(&utc_date(0), b"1970-01-01 00:00");
        assert_eq!(&utc_date(951_782_400), b"2000-02-29 00:00");
        assert_eq!(&utc_date(1_700_000_000), b"2023-11-14 22:13");
        assert_eq!(&utc_date(-60), b"1969-12-31 23:59");
    }

    #[test]
    fn perms_string() {
        let m = Meta { mode: 0o040755, ..Meta::default() };
        assert_eq!(&perms(&m), b"drwxr-xr-x");
        let m = Meta { mode: 0o100640, ..Meta::default() };
        assert_eq!(&perms(&m), b".rw-r-----");
        let m = Meta { mode: 0o120777, ..Meta::default() };
        assert_eq!(&perms(&m), b"lrwxrwxrwx");
    }

    /// The psshd-format fixture the shell tools' `zsshd_parse_ls` test reads
    /// (`tools/fixtures/console/psshd-ls-maint-state.txt`, #161) is exactly what
    /// `write_entry` prints for these entries, so the shell parser is tested
    /// against this formatter's bytes, not hand-typed ones.
    #[test]
    fn psshd_ls_fixture_matches_the_formatter() {
        let fx = include_str!("../../../tools/fixtures/console/psshd-ls-maint-state.txt");
        let t = 1_796_686_860; // 2026-12-07 23:41 UTC
        let rows: [(u32, u32, i64, &str); 4] = [
            (0o100600, 0, 99, "authorized_keys"),
            (0o040700, 0, 512, "certs"),
            (0o100600, 0, 387, "host_key.ed25519"),
            (0o100600, 1000, 5000, "password"),
        ];
        let mut out = Vec::new();
        for (mode, uid, size, name) in rows {
            let m = Meta { mode, uid, size, mtime: t, ..Meta::default() };
            write_entry(&mut out, &m, name.as_bytes()).unwrap();
        }
        out.extend_from_slice(b"m-done\n");
        assert_eq!(String::from_utf8(out).unwrap(), fx);
    }
}
