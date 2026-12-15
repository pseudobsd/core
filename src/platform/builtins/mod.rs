//! psshd's rescue builtin layer: builtins run in the child side of `rfork_thread` (ITEM-004).
//!
//! A builtin is called from `child::child_entry` after the fork, so it
//! obeys the same rules as the child body (CLAUDE.md "Child-process
//! scheme"; zsshd `docs/rust.md` "Fork safety rules the child side must
//! obey"): allocate nothing, take no std lock, touch no `thread_local!`,
//! never panic. Its output goes through the `&mut dyn Write` it is handed;
//! in the child that is `child::ChildStdout`, a raw `libc::write` loop on
//! the child's stdout descriptor. Everything it reads (`args`) was built by
//! the parent before the fork: without RFMEM the child sees its own copy
//! of that memory.
//!
//! This is psshd's rescue layer (docs/pseudobsd.md "psshd's command
//! environment: layers"): the builtins live in psshd and stay here when the
//! spawn library moves to `PseudoBSD/core`. One file per builtin: `echo.rs`,
//! `ls.rs`, `cat.rs`, `cp.rs`, `rm.rs`, `mkdir.rs`, `rmdir.rs`, `mv.rs`, `ps.rs`,
//! `kill.rs`, `uptime.rs`, `df.rs`, `crash.rs` (the crash-as-exit-0 test builtin),
//! and `reboot.rs`; `sys.rs` holds the
//! child-safe helpers they share (stack paths, `stat`/`lstat`,
//! `getdents`, create/remove calls, number and line formatting); this file holds the table, `lookup`,
//! `split_sequence` and `split_command`.
//!
//! `reboot` is the one exception to "runs in the child": it is in
//! `PARENT_BUILTINS` and runs in the psshd process itself, because it must
//! `dlopen` `libSceSystemService` (allocates, takes the runtime linker's
//! lock) and raise the process's privileges; `reboot.rs` has the reasons
//! and the guard that keeps children away from that library.
//!
//! On the host the same functions run against any `Write` (a `Vec<u8>` in
//! the unit tests), which is what makes them testable without a console.

use std::io::Write;

mod cat;
mod cp;
// The crash-as-exit-0 test builtin is test tooling, not rescue tooling: the
// maintenance build (ITEM-161) leaves it out.
#[cfg(not(feature = "maint"))]
mod crash;
mod df;
mod echo;
mod kill;
mod ls;
mod mkdir;
mod mv;
mod ps;
mod reboot;
mod rm;
mod rmdir;
mod sys;
mod uptime;

pub use cat::do_cat;
pub use cp::do_cp;
#[cfg(not(feature = "maint"))]
pub use crash::do_crash;
pub use df::do_df;
pub use echo::do_echo;
pub use kill::do_kill;
pub use ls::do_ls;
pub use mkdir::do_mkdir;
pub use mv::do_mv;
pub use ps::do_ps;
pub use reboot::do_reboot;
pub use rm::do_rm;
pub use rmdir::do_rmdir;
pub use uptime::do_uptime;

/// A builtin: write output to `out`, return the exit status. The status
/// becomes the child's status byte (and `_exit` code), clamped to 0..=255
/// by `child.rs`.
pub type BuiltinFn = fn(&mut dyn Write, &[&str]) -> i32;

// ---- parent side: command lookup (std is fine here) -------------------

/// The builtins a session can run, by command name (#4.4). Looked up by the
/// parent before the fork; the child only ever sees the chosen `BuiltinFn`.
pub const BUILTINS: &[(&str, BuiltinFn)] = &[
    ("echo", do_echo),
    ("ls", do_ls),
    ("cat", do_cat),
    ("cp", do_cp),
    ("rm", do_rm),
    ("mkdir", do_mkdir),
    ("rmdir", do_rmdir),
    ("mv", do_mv),
    ("ps", do_ps),
    ("kill", do_kill),
    ("uptime", do_uptime),
    ("df", do_df),
    #[cfg(not(feature = "maint"))]
    ("crash", do_crash),
];

/// The builtin named `cmd`, if there is one.
pub fn lookup(cmd: &str) -> Option<BuiltinFn> {
    BUILTINS.iter().find(|(name, _)| *name == cmd).map(|(_, f)| *f)
}

/// Builtins that run in the psshd process itself, NOT in a child: same
/// signature, but std is fine in them and they are never handed to
/// `child::run_builtin`. Only `reboot` (see `reboot.rs` for why). Looked
/// up before `BUILTINS`; a name must be in one table only.
pub const PARENT_BUILTINS: &[(&str, BuiltinFn)] = &[("reboot", do_reboot)];

/// The parent-side builtin named `cmd`, if there is one.
pub fn lookup_parent(cmd: &str) -> Option<BuiltinFn> {
    PARENT_BUILTINS.iter().find(|(name, _)| *name == cmd).map(|(_, f)| *f)
}

/// The commands of one line, split at `;` (#159), in order, blank ones
/// skipped: `mkdir -p X; echo mkdir-done` is two commands. Run them in
/// order; the line's status is the last one's (0 when there is none), as
/// zsshd's `run_commands`. No quoting (as `split_command`), so a `;` is
/// always a separator.
pub fn split_sequence(line: &str) -> impl Iterator<Item = &str> {
    line.split(';').filter(|seg| !seg.trim().is_empty())
}

/// Split a command line into `(cmd, args)` on ASCII/Unicode whitespace. No
/// quoting, escapes, globbing or variables (ITEM-004 non-scope: not a real
/// shell). A trailing `\r` or `\n` is whitespace like any other. `None`
/// for a blank line.
pub fn split_command(line: &str) -> Option<(&str, Vec<&str>)> {
    let mut words = line.split_whitespace();
    let cmd = words.next()?;
    Some((cmd, words.collect()))
}

#[cfg(all(test, not(target_vendor = "sie")))]
mod tests {
    use super::*;

    #[test]
    fn split_command_splits_on_whitespace() {
        assert_eq!(
            split_command("echo  hello\tworld\r\n"),
            Some(("echo", vec!["hello", "world"]))
        );
        assert_eq!(split_command("crash"), Some(("crash", vec![])));
        assert_eq!(split_command("  echo"), Some(("echo", vec![])));
    }

    #[test]
    fn split_command_blank_is_none() {
        assert_eq!(split_command(""), None);
        assert_eq!(split_command(" \t\r\n"), None);
    }

    #[test]
    fn split_command_does_no_quoting() {
        assert_eq!(
            split_command("echo \"a b\""),
            Some(("echo", vec!["\"a", "b\""]))
        );
    }

    #[test]
    fn split_sequence_splits_at_semicolons() {
        let v: Vec<&str> = split_sequence("mkdir -p X; echo mkdir-done").collect();
        assert_eq!(v, vec!["mkdir -p X", " echo mkdir-done"]);
        let v: Vec<&str> = split_sequence(";a;; ;b;\r\n").collect();
        assert_eq!(v, vec!["a", "b"]);
        assert_eq!(split_sequence("echo hi").count(), 1);
        assert_eq!(split_sequence("").count(), 0);
        assert_eq!(split_sequence(" ; ;\n").count(), 0);
    }

    /// Run `line` as main.rs's `run_command` does (split at `;`, then
    /// `split_command` + `lookup`, status of the last), but in this
    /// process: the host stand-in for the forked dispatch.
    fn run_line(line: &str) -> (i32, Vec<u8>) {
        let mut out = Vec::new();
        let mut status = 0;
        for seg in split_sequence(line) {
            let Some((cmd, args)) = split_command(seg) else { continue };
            status = match lookup(cmd) {
                Some(f) => f(&mut out, &args),
                None => 127,
            };
        }
        (status, out)
    }

    /// tools/pseudobsd-install.sh's two `;` shapes (#159): both commands run.
    #[test]
    fn install_script_shapes_run_both_commands() {
        let d = std::env::temp_dir().join(format!("psshd-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let x = d.join("bin");
        let xs = x.to_str().unwrap();
        // `mkdir -p $PREFIX/$d; echo mkdir-done`, run twice: -p accepts an existing dir.
        for _ in 0..2 {
            let (st, out) = run_line(&format!("mkdir -p {xs}; echo mkdir-done"));
            assert_eq!(st, 0);
            assert_eq!(out, b"mkdir-done\n");
            assert!(x.is_dir());
        }
        // `rm -f $PREFIX/run/$f; echo rm-done`, with the file present and then absent.
        let f = d.join("pid");
        std::fs::write(&f, b"1").unwrap();
        let fs = f.to_str().unwrap();
        for _ in 0..2 {
            let (st, out) = run_line(&format!("rm -f {fs}; echo rm-done"));
            assert_eq!(st, 0);
            assert_eq!(out, b"rm-done\n");
            assert!(!f.exists());
        }
        // A failing first command does not stop the second; the status is the last one's.
        let (st, out) = run_line(&format!("rmdir {}/nope; echo after", d.to_str().unwrap()));
        assert_eq!(st, 0);
        assert!(out.ends_with(b"after\n"), "{}", String::from_utf8_lossy(&out));
        let (st, _) = run_line("echo a; nosuchcmd");
        assert_eq!(st, 127);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn lookup_parent_finds_reboot_only() {
        // Never call it on a real path here: check it by its usage error.
        let reboot = lookup_parent("reboot").expect("reboot is registered");
        let mut out = Vec::new();
        assert_eq!(reboot(&mut out, &["now"]), 1);
        assert_eq!(out, b"reboot: usage: reboot [--check]\n");
        assert!(lookup_parent("echo").is_none());
        assert!(lookup_parent("ls").is_none());
        assert!(lookup_parent("").is_none());
    }

    #[test]
    fn no_name_is_in_both_tables() {
        for (name, _) in PARENT_BUILTINS {
            assert!(lookup(name).is_none(), "{name} is in both tables");
        }
    }

    #[test]
    fn lookup_finds_registered_builtins_only() {
        // Fn-pointer equality is not guaranteed, so check `echo` by what it
        // does. `crash` must never run in the test process: presence only.
        let echo = lookup("echo").expect("echo is registered");
        let mut out = Vec::new();
        assert_eq!(echo(&mut out, &["hi"]), 0);
        assert_eq!(out, b"hi\n");
        #[cfg(not(feature = "maint"))]
        assert!(lookup("crash").is_some());
        #[cfg(feature = "maint")]
        assert!(lookup("crash").is_none(), "the maintenance build has no crash builtin");
        assert!(lookup("ls").is_some());
        assert!(lookup("cat").is_some());
        assert!(lookup("cp").is_some());
        assert!(lookup("rm").is_some());
        assert!(lookup("mkdir").is_some());
        assert!(lookup("ps").is_some());
        assert!(lookup("kill").is_some());
        assert!(lookup("reboot").is_none(), "reboot must never run in a child");
        assert!(lookup("mv").is_some());
        assert!(lookup("rmdir").is_some());
        assert!(lookup("uptime").is_some());
        assert!(lookup("df").is_some());
        assert!(lookup("touch").is_none());
        assert!(lookup("ECHO").is_none());
        assert!(lookup("").is_none());
    }
}
