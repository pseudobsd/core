// SPDX-License-Identifier: GPL-3.0-or-later
//
//! sysutils's applet list and dispatch (ITEM-166).
//!
//! The binary runs the applet named by `basename(argv[0])` (one copy of
//! `sysutils.elf` installed per name, as coreutils), or `sysutils <applet>
//! [args...]`; `sysutils --list` prints the names. An unknown name prints a
//! usage line and exits 1.
//!
//! `ps`, `df`, `uptime` and `reboot [--check]` are psshd's rescue builtins
//! (`src/platform/builtins/`), the same functions the maintenance shell
//! runs; here they run in an ordinary loader-spawned process. `reboot` is
//! safe here because sysutils starts no children: the process that
//! `dlopen`s `libSceSystemService` has no later child to freeze
//! (CLAUDE.md "PS5 SDK rules"); the library is never linked. `clear` writes
//! zsshd's `cmd_clear` sequence. Everything that needs the PS5 runtime stays
//! behind `crate::platform` (the platform module boundary, src/platform/).
//!
//! `tools/pseudobsd-install.sh` reads `APPLETS` with sed: keep one
//! `"name",` per line between `pub const APPLETS` and `];`.

use std::io::Write;

use crate::platform::builtins::{do_df, do_kill, do_ps, do_reboot, do_uptime};

/// The applet names, one per line (read by `tools/pseudobsd-install.sh`).
pub const APPLETS: &[&str] = &[
    "ps",
    "df",
    "uptime",
    "clear",
    "reboot",
    "pgrep",
    "pkill",
    "killall",
    "w",
    "pidof",
];

/// An applet: write output to `out`, return the exit status.
pub type AppletFn = fn(&mut dyn Write, &[&str]) -> i32;

/// The applet named `name`, if there is one.
pub fn lookup(name: &str) -> Option<AppletFn> {
    let f: AppletFn = match name {
        "ps" => do_ps,
        "df" => do_df,
        "uptime" => do_uptime,
        "clear" => do_clear,
        "reboot" => do_reboot,
        "pgrep" => do_pgrep,
        "pkill" => do_pkill,
        "killall" => do_killall,
        "w" => do_w,
        "pidof" => do_pidof,
        _ => return None,
    };
    Some(f)
}

/// `clear`: zsshd's `cmd_clear` (erase the screen, cursor home). Arguments
/// are ignored, as zsshd ignored them.
pub fn do_clear(out: &mut dyn Write, _args: &[&str]) -> i32 {
    match out.write_all(b"\x1b[2J\x1b[H").and_then(|_| out.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

// ---- pgrep, pkill, killall (#186), pidof (#239) ----
//
// pidof matches whole names as killall does (the first 19 bytes of a longer one), skips its own pid,
// and prints the pids of all its names on one line.
//
// Built over `do_ps`'s text output (`  PID  PPID STAT      RSS COMMAND`) and `do_kill`, so nothing
// under `src/` changes (docs/records/process-tools-186.md). COMMAND is the
// kernel's `ki_comm`: at most 19 bytes, no arguments, so there is no `-f`, and a pattern longer
// than 19 bytes can only match as a prefix with `-x`. pgrep/pkill take the pattern as an extended
// regular expression searched anywhere in the name (BSD pgrep(1); #230: it was a literal substring
// before, so `pgrep .` matched only names with a dot); `-x` wraps it as `^(...)$`; an invalid one
// is status 2. The matcher is `ere` below: the C library's `regcomp`/`regexec` (the `regex` crate
// added 1.26 MB to this ELF, so it is not used).
// killall keeps exact names (BSD killall(1) is exact unless `-m`). The matcher never selects
// itself, pid 1 or a `psshd` row for pkill/killall (`do_kill` refuses its own parent, here the
// session's `sh`, so that is skipped too).

/// `ki_comm` capacity without the NUL (`COMMLEN`).
const COMM_MAX: usize = 19;

/// One row of `ps` output.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Proc {
    pub pid: i32,
    pub comm: String,
}

/// Rows of `do_ps` output: skips the header and any line that is not `PID PPID STAT RSS COMMAND`.
pub fn parse_ps(text: &str) -> Vec<Proc> {
    let mut v = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        let (Some(pid), Some(_ppid), Some(_stat), Some(rss)) = (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let Ok(pid) = pid.parse::<i32>() else { continue };
        if !rss.ends_with('K') {
            continue;
        }
        let comm = it.collect::<Vec<_>>().join(" ");
        v.push(Proc { pid, comm });
    }
    v
}

/// A compiled pattern: an extended regex (pgrep, pkill) or a whole name (killall).
pub enum Matcher {
    Re(ere::Ere),
    Name(String),
}

impl Matcher {
    /// pgrep/pkill: `pat` as a regex searched in the name, or with `exact` matching all of it. An
    /// `exact` pattern with no metacharacter and past `COMM_MAX` bytes is cut to the 19 bytes the
    /// kernel keeps (#186), so `-x` still finds a long name.
    pub fn regex(pat: &str, exact: bool) -> Result<Matcher, String> {
        let lit = !pat.bytes().any(|b| b"\\.[]()*+?{}|^$".contains(&b));
        let pat = if exact && lit { pat.get(..COMM_MAX).unwrap_or(pat) } else { pat };
        ere::Ere::new(pat, exact).map(Matcher::Re)
    }

    /// killall: the whole name (a pattern past `COMM_MAX` bytes is compared by its first
    /// `COMM_MAX`, which is all the kernel keeps).
    pub fn name(pat: &str) -> Matcher {
        Matcher::Name(pat.to_string())
    }

    fn is_match(&self, comm: &str) -> bool {
        match self {
            Matcher::Re(re) => re.is_match(comm),
            Matcher::Name(n) => comm == n || comm == n.get(..COMM_MAX).unwrap_or(n),
        }
    }
}

/// POSIX extended regexes through the C library's `regcomp`/`regexec` (#230): FreeBSD's own ERE on the
/// console (the SDK's `libc.a` has them; the `libc` crate declares none for FreeBSD, so they are
/// declared here), the host's on the Mac. `regex_t` is held as an opaque, over-sized, 8-aligned buffer
/// (FreeBSD and macOS use 32 bytes, glibc 64).
mod ere {
    use std::ffi::{c_char, c_int, c_void, CString};

    #[repr(C, align(8))]
    struct RegexT([u8; 128]);

    extern "C" {
        fn regcomp(preg: *mut RegexT, pattern: *const c_char, cflags: c_int) -> c_int;
        fn regexec(preg: *const RegexT, s: *const c_char, nmatch: usize, pmatch: *mut c_void, eflags: c_int) -> c_int;
        fn regerror(code: c_int, preg: *const RegexT, buf: *mut c_char, size: usize) -> usize;
        fn regfree(preg: *mut RegexT);
    }

    const REG_EXTENDED: c_int = 1;
    #[cfg(target_os = "linux")]
    const REG_NOSUB: c_int = 8;
    #[cfg(not(target_os = "linux"))]
    const REG_NOSUB: c_int = 4;

    pub struct Ere {
        re: Box<RegexT>,
    }

    impl Drop for Ere {
        fn drop(&mut self) {
            // SAFETY: `re` was filled by a successful `regcomp` and is freed once.
            unsafe { regfree(&mut *self.re) }
        }
    }

    fn compile(pat: &str) -> Result<Ere, String> {
        let c = CString::new(pat).map_err(|_| "pattern contains a NUL byte".to_string())?;
        let mut re = Box::new(RegexT([0; 128]));
        // SAFETY: `re` is a writable buffer at least as big as `regex_t`; `c` is NUL-terminated.
        let rc = unsafe { regcomp(&mut *re, c.as_ptr(), REG_EXTENDED | REG_NOSUB) };
        if rc != 0 {
            let mut buf = [0 as c_char; 160];
            // SAFETY: `buf` is writable for its length; regerror NUL-terminates within `size`.
            unsafe { regerror(rc, &*re, buf.as_mut_ptr(), buf.len()) };
            // SAFETY: regerror wrote a NUL-terminated string.
            let msg = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
            return Err(msg);
        }
        Ok(Ere { re })
    }

    impl Ere {
        /// Compiles `pat`; `whole` wraps it as `^(pat)$` (`-x`), as BSD pgrep does. The bare pattern is
        /// compiled first so a stray `)` cannot be hidden by the wrapper.
        pub fn new(pat: &str, whole: bool) -> Result<Ere, String> {
            let plain = compile(pat)?;
            if whole {
                compile(&format!("^({pat})$"))
            } else {
                Ok(plain)
            }
        }

        pub fn is_match(&self, name: &str) -> bool {
            let Ok(c) = CString::new(name) else { return false };
            // SAFETY: compiled regex, NUL-terminated subject, no match array (REG_NOSUB).
            unsafe { regexec(&*self.re, c.as_ptr(), 0, std::ptr::null_mut(), 0) == 0 }
        }
    }
}

/// The caller's own pid and its parent's.
#[derive(Clone, Copy)]
pub struct Me {
    pub pid: i32,
    pub parent: i32,
}

/// The processes any of `pats` matches, minus the caller and, with `protect`, pid 1, `psshd` and the
/// caller's parent (the session's `sh`: `do_kill` refuses to signal it, so it is never selected).
pub fn select(procs: &[Proc], pats: &[Matcher], me: Me, protect: bool) -> Vec<Proc> {
    procs
        .iter()
        .filter(|p| p.pid != me.pid)
        .filter(|p| !protect || (p.pid != 1 && p.comm != "psshd" && p.pid != me.parent))
        .filter(|p| pats.iter().any(|m| m.is_match(&p.comm)))
        .cloned()
        .collect()
}

/// zsshd's signal names (`kill.rs` `SIGNALS`; numbers from the PS5 SDK `sys/signal.h`).
const SIGNALS: &[(&str, i32)] = &[
    ("HUP", 1),
    ("INT", 2),
    ("QUIT", 3),
    ("ILL", 4),
    ("ABRT", 6),
    ("FPE", 8),
    ("KILL", 9),
    ("SEGV", 11),
    ("PIPE", 13),
    ("ALRM", 14),
    ("TERM", 15),
    ("USR1", 30),
    ("USR2", 31),
    ("STOP", 17),
    ("CONT", 19),
];

/// `9`, `KILL` or `SIGKILL`.
fn parse_sig(s: &str) -> Option<i32> {
    if !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().ok().filter(|n| *n <= 31);
    }
    let name = s.strip_prefix("SIG").unwrap_or(s);
    SIGNALS.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    Pgrep,
    Pkill,
    Killall,
    Pidof,
}

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Tool::Pgrep => "pgrep",
            Tool::Pkill => "pkill",
            Tool::Killall => "killall",
            Tool::Pidof => "pidof",
        }
    }
    fn usage(self) -> &'static str {
        match self {
            Tool::Pgrep => "usage: pgrep [-lx] <pattern>",
            Tool::Pkill => "usage: pkill [-x] [-SIGNAL | -s SIGNAL] <pattern>",
            Tool::Killall => "usage: killall [-SIGNAL | -s SIGNAL] <name>...",
            Tool::Pidof => "usage: pidof <name>...",
        }
    }
}

/// Sends `sig` to the pids in the slice; writes its own errors; returns the status (`do_kill`).
type Killer<'a> = &'a mut dyn FnMut(&mut dyn Write, i32, &[i32]) -> i32;

/// The whole of pgrep/pkill/killall over an already-read process list.
fn run_tool(tool: Tool, out: &mut dyn Write, args: &[&str], procs: &[Proc], me: Me, kill: Killer) -> i32 {
    let name = tool.name();
    let usage = |out: &mut dyn Write, why: &str| {
        let _ = if why.is_empty() {
            writeln!(out, "{name}: {}", tool.usage())
        } else {
            writeln!(out, "{name}: {why}\n{name}: {}", tool.usage())
        };
        2
    };
    let (mut exact, mut list, mut sig) = (tool == Tool::Killall, false, 15);
    let mut i = 0;
    while let Some(a) = args.get(i) {
        let Some(flags) = a.strip_prefix('-').filter(|f| !f.is_empty()) else { break };
        i += 1;
        if flags == "-" {
            break;
        }
        if tool == Tool::Pidof {
            return usage(out, &format!("unknown option -{flags}"));
        }
        if flags == "s" && tool != Tool::Pgrep {
            let Some(s) = args.get(i).and_then(|s| parse_sig(s)) else {
                return usage(out, "unknown signal");
            };
            sig = s;
            i += 1;
        } else if tool != Tool::Killall && flags.bytes().all(|b| b == b'x' || (b == b'l' && tool == Tool::Pgrep)) {
            exact |= flags.contains('x');
            list |= flags.contains('l');
        } else if tool != Tool::Pgrep {
            let Some(s) = parse_sig(flags) else { return usage(out, "unknown signal") };
            sig = s;
        } else {
            return usage(out, &format!("unknown option -{flags}"));
        }
    }
    let pats = args.get(i..).unwrap_or(&[]);
    let one_pattern = matches!(tool, Tool::Pgrep | Tool::Pkill);
    if pats.is_empty() || pats.iter().any(|p| p.is_empty()) || (one_pattern && pats.len() != 1) {
        return usage(out, "");
    }
    if tool == Tool::Pidof {
        let names: Vec<Matcher> = pats.iter().map(|p| Matcher::name(p)).collect();
        let m = select(procs, &names, me, false);
        if m.is_empty() {
            return 1;
        }
        let line = m.iter().map(|p| p.pid.to_string()).collect::<Vec<_>>().join(" ");
        return if writeln!(out, "{line}").is_err() { 2 } else { 0 };
    }
    let protect = tool != Tool::Pgrep;
    if tool == Tool::Killall {
        // One status over every name: a name that matched nothing is reported and makes it 1.
        let mut rc = 0;
        let mut pids = Vec::new();
        for pat in pats {
            let m = select(procs, &[Matcher::name(pat)], me, protect);
            if m.is_empty() {
                let _ = writeln!(out, "killall: {pat}: no process found");
                rc = 1;
            }
            pids.extend(m.iter().map(|p| p.pid));
        }
        pids.sort_unstable();
        pids.dedup();
        if !pids.is_empty() && kill(out, sig, &pids) != 0 {
            rc = 1;
        }
        return rc;
    }
    let mut res = Vec::new();
    for pat in pats {
        match Matcher::regex(pat, exact) {
            Ok(m) => res.push(m),
            Err(e) => {
                let _ = writeln!(out, "{name}: cannot compile regular expression `{pat}': {e}");
                return 2;
            }
        }
    }
    let m = select(procs, &res, me, protect);
    if m.is_empty() {
        return 1;
    }
    if tool == Tool::Pgrep {
        for p in &m {
            let r = if list { writeln!(out, "{} {}", p.pid, p.comm) } else { writeln!(out, "{}", p.pid) };
            if r.is_err() {
                return 2;
            }
        }
        return 0;
    }
    let pids: Vec<i32> = m.iter().map(|p| p.pid).collect();
    i32::from(kill(out, sig, &pids) != 0)
}

/// The real thing: `do_ps` for the table, `do_kill` for the signals.
fn run_real(tool: Tool, out: &mut dyn Write, args: &[&str]) -> i32 {
    let mut buf = Vec::new();
    let rc = do_ps(&mut buf, &[]);
    let text = String::from_utf8_lossy(&buf);
    let procs = parse_ps(&text);
    if rc != 0 || procs.is_empty() {
        let why = text.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("no output");
        let _ = writeln!(out, "{}: cannot read the process table: {why}", tool.name());
        return 2;
    }
    let mut kill = |out: &mut dyn Write, sig: i32, pids: &[i32]| -> i32 {
        let sigarg = format!("-{sig}");
        let strs: Vec<String> = pids.iter().map(|p| p.to_string()).collect();
        let mut a: Vec<&str> = vec![sigarg.as_str()];
        a.extend(strs.iter().map(String::as_str));
        do_kill(out, &a)
    };
    // SAFETY: plain syscall.
    let me = Me { pid: std::process::id() as i32, parent: unsafe { libc::getppid() } };
    run_tool(tool, out, args, &procs, me, &mut kill)
}

/// `pgrep [-lx] <pattern>`: pids whose name matches the extended regex (`-x`: all of the name), one per
/// line (`-l`: with the name). Status 0 if any matched, 1 none, 2 usage, a bad regex or an unreadable table.
pub fn do_pgrep(out: &mut dyn Write, args: &[&str]) -> i32 {
    run_real(Tool::Pgrep, out, args)
}

/// `pkill [-x] [-SIGNAL | -s SIGNAL] <pattern>`: signals (default TERM) the processes `pgrep` would
/// list, never pid 1 or psshd. `-0` only tests. Status 0 if some matched and every signal was sent.
pub fn do_pkill(out: &mut dyn Write, args: &[&str]) -> i32 {
    run_real(Tool::Pkill, out, args)
}

/// `killall [-SIGNAL | -s SIGNAL] <name>...`: signals every process named exactly `name`. Status 0 if
/// every name matched and every signal was sent, else 1 (a name with no process is reported).
pub fn do_killall(out: &mut dyn Write, args: &[&str]) -> i32 {
    run_real(Tool::Killall, out, args)
}

/// `w`: who is logged in and what they run. The console has no utmp and psshd exposes no session
/// list (`psshd::platform` has none, checked #191.6), so the table is always empty: the uptime
/// summary (`up ..., 0 users`) and FreeBSD's column header. No load averages or clock (no
/// `localtime`, and `getloadavg` is unchecked on the PS5 SDK). `-h` omits the header.
pub fn do_w(out: &mut dyn Write, args: &[&str]) -> i32 {
    let header = match args {
        [] => true,
        ["-h"] => false,
        _ => {
            let _ = writeln!(out, "w: usage: w [-h]");
            return 1;
        }
    };
    let mut buf = Vec::new();
    if do_uptime(&mut buf, &[]) != 0 {
        let _ = writeln!(out, "w: cannot read the uptime");
        return 1;
    }
    let up = String::from_utf8_lossy(&buf);
    let t = w_text(up.trim_end(), header);
    match out.write_all(t.as_bytes()).and_then(|_| out.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// The text of `w` for an `uptime` line such as `up 5 min`.
pub fn w_text(uptime_line: &str, header: bool) -> String {
    let mut t = format!("{uptime_line}, 0 users\n");
    if header {
        t.push_str("USER       TTY      FROM              LOGIN@  IDLE WHAT\n");
    }
    t
}

/// `pidof <name>...`: the pids of the processes named exactly one of the names, space-separated
/// on one line. Status 0 if any matched, 1 none, 2 usage or an unreadable table.
pub fn do_pidof(out: &mut dyn Write, args: &[&str]) -> i32 {
    run_real(Tool::Pidof, out, args)
}

/// Final path component of `argv0`.
fn basename(argv0: &str) -> &str {
    argv0.rsplit('/').next().unwrap_or(argv0)
}

fn usage(err: &mut dyn Write, what: &str) -> i32 {
    let _ = write!(err, "sysutils: {what}\nusage: <applet> [args...] or sysutils <applet> [args...]; applets:");
    for a in APPLETS {
        let _ = write!(err, " {a}");
    }
    let _ = writeln!(err);
    1
}

/// Run `argv` (argv[0] included) and return the exit status.
pub fn run(argv: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let name = argv.first().map(|a| basename(a)).unwrap_or("");
    // Installed as `sysutils` or `sysutils.elf`: the applet is argv[1].
    let (name, rest) = if name == "sysutils" || name == "sysutils.elf" {
        match argv.get(1).map(String::as_str) {
            None => return usage(err, "missing applet name"),
            Some("--list") => {
                for a in APPLETS {
                    if writeln!(out, "{a}").is_err() {
                        return 1;
                    }
                }
                return 0;
            }
            Some(n) => (n, argv.get(2..).unwrap_or(&[])),
        }
    } else {
        (name, argv.get(1..).unwrap_or(&[]))
    };
    let Some(f) = lookup(name) else {
        return usage(err, &format!("unknown applet '{name}'"));
    };
    let args: Vec<&str> = rest.iter().map(String::as_str).collect();
    f(out, &args)
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    fn run_s(argv: &[&str]) -> (i32, String, String) {
        let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let rc = run(&argv, &mut out, &mut err);
        (rc, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn every_listed_name_dispatches_and_nothing_else() {
        for a in APPLETS {
            assert!(lookup(a).is_some(), "{a} listed but not dispatched");
        }
        for n in ["", "sysutils", "PS", "rest", "ls"] {
            assert!(lookup(n).is_none(), "{n}");
        }
        let mut seen = std::collections::HashSet::new();
        for a in APPLETS {
            assert!(seen.insert(a), "{a} listed twice");
        }
    }

    /// The format tools/pseudobsd-install.sh parses: one `"name",` per line.
    #[test]
    fn applets_source_keeps_the_install_format() {
        let src = include_str!("applets.rs");
        let start = src.find("pub const APPLETS: ").unwrap();
        let block = &src[start..start + src[start..].find("];").unwrap()];
        let names: Vec<&str> = block
            .lines()
            .filter_map(|l| l.trim().strip_prefix('"').and_then(|l| l.strip_suffix("\",")))
            .collect();
        assert_eq!(names, APPLETS);
    }

    #[test]
    fn dispatches_on_argv0_basename() {
        let (rc, out, err) = run_s(&["/data/pseudobsd/bin/clear"]);
        assert_eq!((rc, out.as_str(), err.as_str()), (0, "\x1b[2J\x1b[H", ""));
        let (rc, out, _) = run_s(&["clear", "ignored"]);
        assert_eq!((rc, out.as_str()), (0, "\x1b[2J\x1b[H"));
        let (rc, out, _) = run_s(&["uptime"]);
        assert_eq!(rc, 0);
        assert!(out.starts_with("up "), "{out}");
        let (rc, out, _) = run_s(&["/x/uptime", "-v"]);
        assert_eq!(rc, 0);
        assert!(out.starts_with("kern.boottime: "), "{out}");
    }

    #[test]
    fn w_text_is_uptime_users_and_the_header() {
        assert_eq!(
            w_text("up 2 day(s), 3:10", true),
            "up 2 day(s), 3:10, 0 users\nUSER       TTY      FROM              LOGIN@  IDLE WHAT\n"
        );
        assert_eq!(w_text("up 5 min", false), "up 5 min, 0 users\n");
    }

    #[test]
    fn dispatches_as_sysutils_applet() {
        let (rc, out, _) = run_s(&["sysutils", "clear"]);
        assert_eq!((rc, out.as_str()), (0, "\x1b[2J\x1b[H"));
        let (rc, out, _) = run_s(&["/data/pseudobsd/bin/sysutils.elf", "uptime", "-s"]);
        assert_eq!(rc, 0);
        assert!(out.ends_with(" UTC\n"), "{out}");
        let (rc, out, _) = run_s(&["sysutils", "--list"]);
        assert_eq!(rc, 0);
        // Derived, not spelled out: tools/new-applet.sh (#185) adds a name to APPLETS.
        let want: String = APPLETS.iter().map(|a| format!("{a}\n")).collect();
        assert_eq!(out, want);
    }

    #[test]
    fn unknown_or_missing_applet_is_usage_rc_1() {
        let (rc, out, err) = run_s(&["/bin/frobnicate", "x"]);
        assert_eq!((rc, out.as_str()), (1, ""));
        assert!(err.starts_with("sysutils: unknown applet 'frobnicate'\nusage: "), "{err}");
        let want = format!("applets: {}", APPLETS.join(" "));
        assert!(err.trim_end().ends_with(&want), "{err}");
        let (rc, _, err) = run_s(&["sysutils"]);
        assert_eq!(rc, 1);
        assert!(err.starts_with("sysutils: missing applet name\n"), "{err}");
        let (rc, _, err) = run_s(&["sysutils", "nope"]);
        assert_eq!(rc, 1);
        assert!(err.starts_with("sysutils: unknown applet 'nope'\n"), "{err}");
        let (rc, _, err) = run_s(&[]);
        assert_eq!(rc, 1);
        assert!(err.starts_with("sysutils: unknown applet ''\n"), "{err}");
    }

    #[test]
    fn builtin_usage_errors_pass_through() {
        let (rc, out, _) = run_s(&["uptime", "-x"]);
        assert_eq!((rc, out.as_str()), (1, "uptime: usage: uptime [-s | -v]\n"));
        let (rc, out, _) = run_s(&["ps", "-ax"]);
        assert_eq!((rc, out.as_str()), (1, "ps: usage: ps (no options)\n"));
        // Never a real request here: the usage path only, and --check, which
        // on the host makes no request either.
        let (rc, out, _) = run_s(&["reboot", "now"]);
        assert_eq!((rc, out.as_str()), (1, "reboot: usage: reboot [--check]\n"));
        let (rc, out, _) = run_s(&["reboot", "--check"]);
        assert_eq!((rc, out.as_str()), (1, "reboot: only on the console\n"));
    }

    const PS: &str = "  PID  PPID STAT      RSS COMMAND\n\
         \x20   1     0 S        160K init\n\
        \x20  40     1 S       2048K psshd\n\
        \x20  50    40 S        512K sh\n\
        \x20  51    50 S        512K sleep\n\
        \x20  52    50 R        512K sleep\n\
        \x20  60     1 S       1024K bash\n\
        \x20  70     1 Z          0K abcdefghijklmnopqrs\n";

    /// Records what the fake killer was asked, returns `rc`.
    fn tool(t: Tool, args: &[&str], self_pid: i32, rc: i32) -> (i32, String, Vec<(i32, Vec<i32>)>) {
        tool_p(t, args, self_pid, 999, rc)
    }

    fn tool_p(t: Tool, args: &[&str], self_pid: i32, parent: i32, rc: i32) -> (i32, String, Vec<(i32, Vec<i32>)>) {
        let procs = parse_ps(PS);
        let mut calls = Vec::new();
        let mut out = Vec::new();
        let mut k = |_: &mut dyn Write, sig: i32, pids: &[i32]| {
            calls.push((sig, pids.to_vec()));
            rc
        };
        let r = run_tool(t, &mut out, args, &procs, Me { pid: self_pid, parent }, &mut k);
        (r, String::from_utf8(out).unwrap(), calls)
    }

    #[test]
    fn parse_ps_reads_do_ps_text_and_skips_the_header() {
        let v = parse_ps(PS);
        assert_eq!(v.len(), 7);
        assert_eq!(v[0], Proc { pid: 1, comm: "init".into() });
        assert_eq!(v[6], Proc { pid: 70, comm: "abcdefghijklmnopqrs".into() });
        assert!(parse_ps("ps: process table did not fit: listed 1 of about 9 processes\n").is_empty());
        assert!(parse_ps("").is_empty());
    }

    #[test]
    fn pgrep_lists_unanchored_matches_and_the_status_is_1_for_none() {
        assert_eq!(tool(Tool::Pgrep, &["sh"], 0, 0), (0, "40\n50\n60\n".into(), vec![]));
        assert_eq!(tool(Tool::Pgrep, &["-l", "sleep"], 0, 0), (0, "51 sleep\n52 sleep\n".into(), vec![]));
        assert_eq!(tool(Tool::Pgrep, &["-x", "sh"], 0, 0), (0, "50\n".into(), vec![]));
        assert_eq!(tool(Tool::Pgrep, &["-lx", "sh"], 0, 0), (0, "50 sh\n".into(), vec![]));
        assert_eq!(tool(Tool::Pgrep, &["nosuch"], 0, 0), (1, String::new(), vec![]));
        // pgrep lists pid 1 and psshd; only pkill/killall protect them.
        assert_eq!(tool(Tool::Pgrep, &["-x", "init"], 0, 0).1, "1\n");
        assert_eq!(tool(Tool::Pgrep, &["-x", "psshd"], 0, 0).1, "40\n");
    }

    #[test]
    fn pgrep_pattern_is_an_extended_regex_230() {
        // `.` matches every name (the console printed only names with a dot before #230).
        assert_eq!(tool(Tool::Pgrep, &["."], 0, 0).1, "1\n40\n50\n51\n52\n60\n70\n");
        assert_eq!(tool(Tool::Pgrep, &["-l", "^s"], 0, 0).1, "50 sh\n51 sleep\n52 sleep\n");
        // Anchored: `^sh$` is sh only, not bash or psshd; `sh$` is sh and bash.
        assert_eq!(tool(Tool::Pgrep, &["^sh$"], 0, 0).1, "50\n");
        assert_eq!(tool(Tool::Pgrep, &["sh$"], 0, 0).1, "50\n60\n");
        // -x wraps the regex as a whole-name match, alternation included.
        assert_eq!(tool(Tool::Pgrep, &["-x", "sh|bash"], 0, 0).1, "50\n60\n");
        assert_eq!(tool(Tool::Pgrep, &["-x", "s.*"], 0, 0).1, "50\n51\n52\n");
        assert_eq!(tool(Tool::Pgrep, &["-x", "s"], 0, 0).0, 1);
        assert_eq!(tool(Tool::Pgrep, &["sl[a-z]+p"], 0, 0).1, "51\n52\n");
        assert_eq!(tool(Tool::Pgrep, &["^slee?p$"], 0, 0).1, "51\n52\n");
        // A literal dot is only a dot when escaped.
        assert_eq!(tool(Tool::Pgrep, &["a\\.b"], 0, 0).0, 1);
    }

    #[test]
    fn pkill_uses_the_same_regex_and_still_skips_pid_1_psshd_and_itself_230() {
        // `.` selects everything but pid 1, psshd, the caller (51) and its parent (50 here).
        assert_eq!(tool_p(Tool::Pkill, &["."], 51, 50, 0).2, vec![(15, vec![52, 60, 70])]);
        assert_eq!(tool(Tool::Pkill, &["^sl"], 0, 0).2, vec![(15, vec![51, 52])]);
        assert_eq!(tool(Tool::Pkill, &["-x", "sh|bash"], 0, 0).2, vec![(15, vec![50, 60])]);
        assert_eq!(tool(Tool::Pkill, &["^(init|psshd)$"], 0, 0), (1, String::new(), vec![]));
    }

    #[test]
    fn killall_stays_exact_and_takes_no_regex_230() {
        assert_eq!(tool(Tool::Killall, &["sl.*"], 0, 0).0, 1);
        assert_eq!(tool(Tool::Killall, &["."], 0, 0).0, 1);
    }

    #[test]
    fn an_invalid_regex_is_status_2_and_signals_nothing_230() {
        for t in [Tool::Pgrep, Tool::Pkill] {
            let (rc, out, calls) = tool(t, &["a(b"], 0, 0);
            assert_eq!(rc, 2);
            assert!(out.starts_with(&format!("{}: cannot compile regular expression `a(b':", t.name())), "{out}");
            assert!(calls.is_empty());
            assert_eq!(tool(t, &["-x", "[a-"], 0, 0).0, 2);
        }
    }

    #[test]
    fn matching_never_selects_the_caller_and_a_long_exact_name_matches_its_19_bytes() {
        assert_eq!(tool(Tool::Pgrep, &["sleep"], 51, 0).1, "52\n");
        assert_eq!(tool(Tool::Pgrep, &["-x", "abcdefghijklmnopqrstuvwxyz"], 0, 0).1, "70\n");
        assert_eq!(tool(Tool::Pgrep, &["abcdefghijklmnopqrstuvwxyz"], 0, 0).0, 1);
    }

    #[test]
    fn pkill_signals_the_matches_default_term_and_skips_pid_1_and_psshd() {
        assert_eq!(tool(Tool::Pkill, &["sleep"], 0, 0), (0, String::new(), vec![(15, vec![51, 52])]));
        assert_eq!(tool(Tool::Pkill, &["-9", "sleep"], 0, 0).2, vec![(9, vec![51, 52])]);
        assert_eq!(tool(Tool::Pkill, &["-KILL", "-x", "sh"], 0, 0).2, vec![(9, vec![50])]);
        assert_eq!(tool(Tool::Pkill, &["-s", "SIGHUP", "bash"], 0, 0).2, vec![(1, vec![60])]);
        assert_eq!(tool(Tool::Pkill, &["-0", "bash"], 0, 0).2, vec![(0, vec![60])]);
        // init is pid 1 and psshd is the daemon: a pattern that selects only them signals nothing.
        assert_eq!(tool(Tool::Pkill, &["init"], 0, 0), (1, String::new(), vec![]));
        assert_eq!(tool(Tool::Pkill, &["psshd"], 0, 0), (1, String::new(), vec![]));
        assert_eq!(tool(Tool::Pkill, &["sh"], 0, 0).2, vec![(15, vec![50, 60])]);
        // None matched: status 1, nothing sent. A failed send: status 1.
        assert_eq!(tool(Tool::Pkill, &["-0", "nosuch"], 0, 0), (1, String::new(), vec![]));
        assert_eq!(tool(Tool::Pkill, &["-0", "bash"], 0, 1).0, 1);
    }

    #[test]
    fn killall_matches_whole_names_and_reports_a_missing_one() {
        assert_eq!(tool(Tool::Killall, &["sleep"], 0, 0), (0, String::new(), vec![(15, vec![51, 52])]));
        // `sh` is exact: not bash, not psshd.
        assert_eq!(tool(Tool::Killall, &["-0", "sh"], 0, 0).2, vec![(0, vec![50])]);
        assert_eq!(
            tool(Tool::Killall, &["-HUP", "bash", "sleep"], 0, 0).2,
            vec![(1, vec![51, 52, 60])]
        );
        let (rc, out, calls) = tool(Tool::Killall, &["-0", "nosuch"], 0, 0);
        assert_eq!((rc, out.as_str(), calls.len()), (1, "killall: nosuch: no process found\n", 0));
        let (rc, out, calls) = tool(Tool::Killall, &["bash", "nosuch"], 0, 0);
        assert_eq!((rc, out.as_str()), (1, "killall: nosuch: no process found\n"));
        assert_eq!(calls, vec![(15, vec![60])]);
        assert_eq!(tool(Tool::Killall, &["init"], 0, 0).0, 1);
        assert_eq!(tool(Tool::Killall, &["psshd"], 0, 0).0, 1);
    }

    #[test]
    fn pkill_and_killall_never_select_the_callers_parent() {
        // do_kill refuses its parent (the session's sh, pid 50 here), so a name that only it has
        // matches nothing, and one that others share signals only the others.
        assert_eq!(tool_p(Tool::Pkill, &["-x", "sh"], 51, 50, 0), (1, String::new(), vec![]));
        assert_eq!(tool_p(Tool::Pkill, &["sh"], 51, 50, 0).2, vec![(15, vec![60])]);
        let (rc, out, calls) = tool_p(Tool::Killall, &["-0", "sh"], 51, 50, 0);
        assert_eq!((rc, out.as_str(), calls.len()), (1, "killall: sh: no process found\n", 0));
        // pgrep still lists it.
        assert_eq!(tool_p(Tool::Pgrep, &["-x", "sh"], 51, 50, 0).1, "50\n");
    }

    #[test]
    fn pidof_prints_exact_matches_on_one_line_239() {
        let p = |a: &[&str], me: i32| tool(Tool::Pidof, a, me, 0);
        assert_eq!(p(&["sleep"], 0), (0, "51 52\n".into(), vec![]));
        // Exact: `sh` is not bash or psshd. Several names share one line, in table order.
        assert_eq!(p(&["sh"], 0).1, "50\n");
        assert_eq!(p(&["sleep", "init", "sleep"], 0).1, "1 51 52\n");
        // Itself is skipped; pid 1 and psshd are not protected (nothing is signalled).
        assert_eq!(p(&["sleep"], 51).1, "52\n");
        assert_eq!(p(&["psshd"], 0).1, "40\n");
        // The kernel keeps 19 bytes of a name.
        assert_eq!(p(&["abcdefghijklmnopqrstuvwxyz"], 0).1, "70\n");
        assert_eq!(p(&["nosuch"], 0), (1, String::new(), vec![]));
        assert_eq!(p(&["sl.*"], 0), (1, String::new(), vec![]));
        assert_eq!(p(&[], 0), (2, "pidof: usage: pidof <name>...\n".into(), vec![]));
        assert_eq!(p(&[""], 0).0, 2);
        assert!(p(&["-s", "sh"], 0).1.starts_with("pidof: unknown option -s\n"));
    }

    #[test]
    fn option_and_operand_errors_are_status_2_with_usage() {
        let u = |t, a: &[&str]| tool(t, a, 0, 0);
        assert_eq!(u(Tool::Pgrep, &[]), (2, "pgrep: usage: pgrep [-lx] <pattern>\n".into(), vec![]));
        assert!(u(Tool::Pgrep, &["-q", "x"]).1.starts_with("pgrep: unknown option -q\n"));
        assert_eq!(u(Tool::Pgrep, &["a", "b"]).0, 2);
        assert_eq!(u(Tool::Pgrep, &["-9", "a"]).0, 2);
        assert!(u(Tool::Pkill, &["-NOPE", "x"]).1.starts_with("pkill: unknown signal\n"));
        assert!(u(Tool::Pkill, &["-s"]).1.starts_with("pkill: unknown signal\n"));
        assert!(u(Tool::Pkill, &["-l", "x"]).1.starts_with("pkill: unknown signal\n"));
        assert_eq!(u(Tool::Pkill, &["-9"]).0, 2);
        assert_eq!(u(Tool::Pkill, &["a", "b"]).0, 2);
        assert_eq!(u(Tool::Killall, &[]).0, 2);
        assert_eq!(u(Tool::Killall, &["-x", "a"]).0, 2);
        assert_eq!(u(Tool::Killall, &[""]).0, 2);
        // `--` ends options; a name may then start with a dash.
        assert_eq!(u(Tool::Pgrep, &["--", "sh"]).1, "40\n50\n60\n");
    }
}
