// SPDX-License-Identifier: GPL-3.0-or-later
//
//! init's boot-environment parser (ITEM-095 #95.1): read a small
//! `KEY=VALUE` file, merge it with the built-in defaults, hand the
//! result to the spawn library as `Vec<CString>`. Design:
//! `docs/pseudobsd.md` "Boot environment (ITEM-095)".
//!
//! Pure except for `load`, which is the only function that touches the
//! filesystem. No clock, no globals. Portable: the logging callback
//! lets host tests drive `load` without the console's klog.
//!
//! Format (Decision 2):
//! - One `KEY=VALUE` per line.
//! - Blank lines and lines starting with `#` are ignored (not counted
//!   as skipped).
//! - `KEY` must match `[A-Za-z_][A-Za-z0-9_]*`.
//! - `VALUE` is the rest of the line, verbatim (no quotes, no `$`
//!   expansion, no escapes).
//! - NUL byte anywhere in the line: the line is skipped and counted.
//! - A malformed key or a line with no `=`: skipped and counted.
//! - A key repeated in the file keeps its last value (the entry stays
//!   at its first position in the file).
//! - Caps: file > 4 KiB, or > 32 entries after parse, means the whole
//!   file is ignored and the defaults alone are returned. One log line
//!   on each cap hit.
//! - Missing file: silent, defaults alone (the same rule as the psshd
//!   path override in `supervise.rs`).
//!
//! Merge order (Decision 3): start from `defaults` in their given
//! order; a loaded key equal to a default replaces that entry in
//! place; other loaded keys are appended in loaded order. The result
//! is a function of the two inputs alone.

// 95.2 wired `load` + `LoadStats` into the supervise loop; every pub
// item here is reachable from `init/src/main.rs` now, so the blanket
// dead-code allow 95.1 added is gone.

use std::ffi::CString;
use std::fs;
use std::io;

/// Cap on the env file's size. Past this the whole file is ignored.
pub const MAX_FILE_BYTES: usize = 4 * 1024;

/// Cap on the number of entries after parse. Past this the whole file
/// is ignored.
pub const MAX_ENTRIES: usize = 32;

/// What `load` accepted from the file. `n` is the number of entries
/// kept after parse (after duplicates collapsed, caps checked); it is
/// 0 when the file was absent, over a cap, or unreadable. `skipped` is
/// the number of lines that failed validation; it is 0 when the whole
/// file was ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadStats {
    pub path: String,
    pub n: usize,
    pub skipped: usize,
}

/// True when `k` matches `[A-Za-z_][A-Za-z0-9_]*`.
fn is_valid_key(k: &str) -> bool {
    let mut cs = k.chars();
    match cs.next() {
        Some(c) if c == '_' || c.is_ascii_alphabetic() => {}
        _ => return false,
    }
    cs.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Parse `s` into `(entries, skipped)` per Decision 2.
///
/// `entries` is in file order with duplicates collapsed: a key that
/// appears more than once keeps its LAST value but stays at its FIRST
/// position. `skipped` counts lines that failed validation (blank and
/// comment lines are not counted).
pub fn parse(s: &str) -> (Vec<(String, String)>, usize) {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut skipped: usize = 0;
    for line in s.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.contains('\0') {
            skipped += 1;
            continue;
        }
        let (k, v) = match line.split_once('=') {
            Some(kv) => kv,
            None => {
                skipped += 1;
                continue;
            }
        };
        if !is_valid_key(k) {
            skipped += 1;
            continue;
        }
        if let Some(existing) = entries.iter_mut().find(|(ek, _)| ek == k) {
            existing.1 = v.to_string();
        } else {
            entries.push((k.to_string(), v.to_string()));
        }
    }
    (entries, skipped)
}

/// Merge `defaults` with `loaded` per Decision 3. The output is one
/// `CString` per entry, spelled `KEY=VALUE\0`, in merge order: each
/// default in its given position (new value if the file supplied one),
/// then the file's other keys in loaded order.
///
/// Both inputs are expected to be NUL-free: `parse` guarantees that
/// for the loaded entries, and the defaults are compile-time
/// constants. A NUL would make `CString::new` fail, so we panic there;
/// this function is otherwise infallible.
pub fn merge(defaults: &[(&str, &str)], loaded: &[(String, String)]) -> Vec<CString> {
    let mut merged: Vec<(String, String)> = defaults
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    for (k, v) in loaded {
        if let Some(e) = merged.iter_mut().find(|(ek, _)| ek == k) {
            e.1 = v.clone();
        } else {
            merged.push((k.clone(), v.clone()));
        }
    }
    merged
        .into_iter()
        .map(|(k, v)| {
            CString::new(format!("{}={}", k, v))
                .expect("bootenv: NUL in key or value (parse should have rejected it)")
        })
        .collect()
}

/// Load `path`, merge with `defaults`, hand the result to the spawn
/// library as `Vec<CString>`. `log` receives one line on each cap hit
/// and on an unreadable file; a missing file is silent (the same rule
/// as the psshd path override).
pub fn load(
    path: &str,
    defaults: &[(&str, &str)],
    mut log: impl FnMut(&str),
) -> (Vec<CString>, LoadStats) {
    let stats_empty = || LoadStats {
        path: path.to_string(),
        n: 0,
        skipped: 0,
    };
    let contents = match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // Missing file: silent, defaults alone.
            return (merge(defaults, &[]), stats_empty());
        }
        Err(e) => {
            log(&format!(
                "init: env {} unreadable ({}), using defaults",
                path, e
            ));
            return (merge(defaults, &[]), stats_empty());
        }
        Ok(s) => s,
    };
    if contents.len() > MAX_FILE_BYTES {
        log(&format!(
            "init: env {} over cap ({} > {} bytes), using defaults",
            path,
            contents.len(),
            MAX_FILE_BYTES
        ));
        return (merge(defaults, &[]), stats_empty());
    }
    let (entries, skipped) = parse(&contents);
    if entries.len() > MAX_ENTRIES {
        log(&format!(
            "init: env {} over cap ({} > {} entries), using defaults",
            path,
            entries.len(),
            MAX_ENTRIES
        ));
        return (merge(defaults, &[]), stats_empty());
    }
    let n = entries.len();
    (
        merge(defaults, &entries),
        LoadStats {
            path: path.to_string(),
            n,
            skipped,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn defaults() -> Vec<(&'static str, &'static str)> {
        vec![
            ("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
            ("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
            ("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
        ]
    }

    fn cs(k: &str, v: &str) -> CString {
        CString::new(format!("{}={}", k, v)).unwrap()
    }

    fn temp_file(tag: &str, contents: Option<&[u8]>) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "init-bootenv-{}-{}-{}",
            tag,
            std::process::id(),
            // nanos tag to avoid collision between tests in one process
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_file(&p);
        if let Some(c) = contents {
            fs::write(&p, c).unwrap();
        }
        p
    }

    fn run_load(tag: &str, contents: Option<&[u8]>) -> (Vec<CString>, LoadStats, Vec<String>) {
        let p = temp_file(tag, contents);
        let mut lines: Vec<String> = Vec::new();
        let d = defaults();
        let (env, stats) = load(
            p.to_str().unwrap(),
            &d,
            |s: &str| lines.push(s.to_string()),
        );
        let _ = fs::remove_file(&p);
        (env, stats, lines)
    }

    // --- parse: comments and blanks ---

    #[test]
    fn parse_comments_and_blanks_are_ignored_not_counted() {
        let s = "\
# a comment at the start
\n\
A=1
\n\
# another comment
B=2
";
        let (entries, skipped) = parse(s);
        assert_eq!(
            entries,
            vec![("A".to_string(), "1".to_string()), ("B".to_string(), "2".to_string())]
        );
        assert_eq!(skipped, 0);
    }

    // --- parse: malformed key and missing '=' are skipped and counted ---

    #[test]
    fn parse_malformed_lines_skipped_and_counted() {
        // Well-formed lines around malformed ones still parse.
        let s = "\
A=1
9BAD=x
B=2
A B=x
C=3
no_equals_sign
D=4
";
        let (entries, skipped) = parse(s);
        assert_eq!(
            entries,
            vec![
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), "2".to_string()),
                ("C".to_string(), "3".to_string()),
                ("D".to_string(), "4".to_string()),
            ]
        );
        assert_eq!(skipped, 3);
    }

    // --- parse: NUL byte is skipped and counted ---

    #[test]
    fn parse_nul_byte_skipped_and_counted() {
        // Build the input from pieces so the literal does not need a
        // real NUL in source.
        let mut s = String::new();
        s.push_str("A=1\n");
        s.push_str("B=has\0nul\n");
        s.push_str("C=3\n");
        let (entries, skipped) = parse(&s);
        assert_eq!(
            entries,
            vec![("A".to_string(), "1".to_string()), ("C".to_string(), "3".to_string())]
        );
        assert_eq!(skipped, 1);
    }

    // --- parse: last duplicate wins, position of first wins ---

    #[test]
    fn parse_last_duplicate_wins_at_first_position() {
        let s = "\
A=1
B=2
A=3
C=4
A=5
";
        let (entries, skipped) = parse(s);
        // A keeps its first position; the value is 5 (the last).
        assert_eq!(
            entries,
            vec![
                ("A".to_string(), "5".to_string()),
                ("B".to_string(), "2".to_string()),
                ("C".to_string(), "4".to_string()),
            ]
        );
        assert_eq!(skipped, 0);
    }

    // --- parse: value is verbatim ---

    #[test]
    fn parse_value_is_verbatim() {
        // No quote stripping, no $ expansion, '=' inside value kept.
        let s = "A=\"q\"\nB=a=b=c\nC=$HOME\n";
        let (entries, _) = parse(s);
        assert_eq!(
            entries,
            vec![
                ("A".to_string(), "\"q\"".to_string()),
                ("B".to_string(), "a=b=c".to_string()),
                ("C".to_string(), "$HOME".to_string()),
            ]
        );
    }

    // --- merge: default overridden in place ---

    #[test]
    fn merge_default_overridden_in_place() {
        let d = defaults();
        let loaded = vec![("SHELL".to_string(), "/data/alt/sh".to_string())];
        let env = merge(&d, &loaded);
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", "/data/alt/sh"),
            ]
        );
    }

    // --- merge: keys appended in file order ---

    #[test]
    fn merge_other_keys_appended_in_loaded_order() {
        let d = defaults();
        let loaded = vec![
            ("TZ".to_string(), "UTC".to_string()),
            ("LANG".to_string(), "C".to_string()),
            ("TERM".to_string(), "dumb".to_string()),
        ];
        let env = merge(&d, &loaded);
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
                cs("TZ", "UTC"),
                cs("LANG", "C"),
                cs("TERM", "dumb"),
            ]
        );
    }

    // --- merge: default overridden plus appends ---

    #[test]
    fn merge_mixed_override_and_append() {
        let d = defaults();
        let loaded = vec![
            ("TZ".to_string(), "UTC".to_string()),
            ("HOME".to_string(), "/data/alt".to_string()),
            ("LANG".to_string(), "C".to_string()),
        ];
        let env = merge(&d, &loaded);
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", "/data/alt"),
                cs("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
                cs("TZ", "UTC"),
                cs("LANG", "C"),
            ]
        );
    }

    // --- load: missing file is silent, defaults alone ---

    #[test]
    fn load_missing_file_silent_defaults() {
        let p = temp_file("missing", None);
        let mut lines: Vec<String> = Vec::new();
        let d = defaults();
        let (env, stats) = load(
            p.to_str().unwrap(),
            &d,
            |s: &str| lines.push(s.to_string()),
        );
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
            ]
        );
        assert_eq!(stats.n, 0);
        assert_eq!(stats.skipped, 0);
        assert!(lines.is_empty(), "{:?}", lines);
    }

    // --- load: a well-formed file merges ---

    #[test]
    fn load_well_formed_file_merges() {
        let (env, stats, lines) = run_load(
            "wellformed",
            Some(b"# a comment\nSHELL=/data/alt/sh\nTZ=UTC\n"),
        );
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", "/data/alt/sh"),
                cs("TZ", "UTC"),
            ]
        );
        assert_eq!(stats.n, 2);
        assert_eq!(stats.skipped, 0);
        assert!(lines.is_empty(), "{:?}", lines);
    }

    // --- load: file > 4 KiB is ignored with one log line ---

    #[test]
    fn load_over_size_cap_ignored_one_log_line() {
        // One line of filler > 4 KiB.
        let mut body = String::from("A=");
        body.push_str(&"x".repeat(MAX_FILE_BYTES + 10));
        body.push('\n');
        let (env, stats, lines) = run_load("oversize", Some(body.as_bytes()));
        // Defaults alone.
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
            ]
        );
        assert_eq!(stats.n, 0);
        assert_eq!(stats.skipped, 0);
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("over cap"), "{:?}", lines);
        assert!(lines[0].contains("bytes"), "{:?}", lines);
    }

    // --- load: more than 32 entries is ignored with one log line ---

    #[test]
    fn load_over_entry_cap_ignored_one_log_line() {
        // 33 unique entries, each short, total well under 4 KiB.
        let mut body = String::new();
        for i in 0..(MAX_ENTRIES + 1) {
            body.push_str(&format!("K{}=v{}\n", i, i));
        }
        assert!(body.len() <= MAX_FILE_BYTES, "setup: body too big");
        let (env, stats, lines) = run_load("overcount", Some(body.as_bytes()));
        assert_eq!(
            env,
            vec![
                cs("PATH", concat!(crate::pseudobsd_prefix!(), "/bin")),
                cs("HOME", concat!(crate::pseudobsd_prefix!(), "/home")),
                cs("SHELL", concat!(crate::pseudobsd_prefix!(), "/bin/sh")),
            ]
        );
        assert_eq!(stats.n, 0);
        assert_eq!(stats.skipped, 0);
        assert_eq!(lines.len(), 1, "{:?}", lines);
        assert!(lines[0].contains("over cap"), "{:?}", lines);
        assert!(lines[0].contains("entries"), "{:?}", lines);
    }

    // --- load: exactly 32 entries is accepted ---

    #[test]
    fn load_exactly_entry_cap_accepted() {
        let mut body = String::new();
        for i in 0..MAX_ENTRIES {
            body.push_str(&format!("K{}=v{}\n", i, i));
        }
        let (_env, stats, lines) = run_load("maxcount", Some(body.as_bytes()));
        assert_eq!(stats.n, MAX_ENTRIES);
        assert!(lines.is_empty(), "{:?}", lines);
    }
}
