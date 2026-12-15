// SPDX-License-Identifier: GPL-3.0-or-later
//
//! ITEM-048 #48.5c: a custom `exec` builtin, replacing brush's stock one
//! (`brush_builtins::exec::ExecCommand`, which is `pub(crate)` there and
//! so not reusable from this crate).
//!
//! Why this exists: psshd's spawn library needs to tell an explicitly-
//! redirected descriptor above 2 (`cat 10>&x`) apart from one just left
//! open by an earlier bare `exec N>` -- a distinction `brush_core`'s own
//! `LaunchRequest::open_files` does not carry. It is already the flat
//! merge of "this command's own local redirects" and "the shell's
//! persistent open files" (`ExecutionParameters::iter_fds`, brush-core
//! `interp.rs`), with no per-entry provenance tag, and the private half
//! that holds just the former (`ExecutionParameters.open_files`) is not
//! `pub`. So the distinction is reconstructed from the outside: only the
//! bare `exec N>` form (no command) ever makes a descriptor *persistent*
//! (`Shell::replace_open_files`), and only this builtin's own
//! implementation of that form can see the moment it happens. Each time
//! it runs, it records the resulting descriptor numbers (> 2) as
//! `ambient` in `AMBIENT_EXTRA_FDS`; `launcher::extra_fd_pairs`'s caller
//! (`spawner::start`) then drops any descriptor found there, passing
//! through only ones the current command itself added.
//!
//! Maintainer decision (2026-12-01 14:07 PST): "Drop implicit fds, close" -- a descriptor an
//! earlier `exec N>` left open is silently NOT passed to a child unless
//! THIS command's own redirect names it; an explicit one still goes
//! through the existing `SAFE_EXTRA_FDS`/forkd-routing checks exactly as
//! before (routing: `src/platform/process.rs` `spawn_routed`; since
//! ITEM-105 a forked `sh` child sends it to the server, and since ITEM-164
//! a non-forked caller routes it like any other command).
//!
//! Known, accepted narrowing (not exercised by any of this item's live
//! DoD cases): a stale `AMBIENT_EXTRA_FDS` entry for a descriptor number
//! that was closed (`exec N>&-`) and then explicitly reused by a later
//! command with the SAME number would be wrongly treated as ambient and
//! dropped instead of passed through and refused; `exec N>&-` with no
//! other `exec N>` in between is not reached by 48.6's test matrix.
//! Also: `exec cmd` with arguments, inside a subshell, only runs an
//! external program here -- brush's own stock builtin delegates to its
//! `command` builtin there, which can also run a builtin or function by
//! that name; `brush_builtins::command::CommandCommand` is `pub(crate)`
//! too, so that fuller behavior is not reachable from here either. Not
//! exercised by this item's live DoD cases (which run no subshell).

use std::borrow::Cow;
use std::os::fd::AsRawFd as _;
use std::sync::Mutex;

use brush_core::builtins::{Builtin, ContentOptions, ContentType, Invocation, ParseArgs, UsageError};
use brush_core::extensions::ProcessLauncher as _;
use brush_core::processes::ProcessWaitResult;
use brush_core::{ExecutionContext, ExecutionExitCode, ExecutionResult, ShellExtensions, commands};

/// Descriptor numbers (> 2) committed to the shell's *persistent* open
/// files by the last bare `exec N>` this process ran. Replaced (not
/// merged) on every bare `exec`, matching `Shell::replace_open_files`'s
/// own replace-the-whole-table semantics -- a descriptor `exec N>&-`
/// closes is simply absent from the new set.
///
/// Process-wide by design: contrib/sh runs single-threaded through brush
/// (CLAUDE.md "Child-process scheme"; spawner.rs's own "single-threaded
/// assumption" note), and one OS process is one shell session (a forked
/// `sh` child is a separate process with its own copy of this static via
/// the fork, never shared with its parent or siblings).
///
/// Each entry is `(shell_fd, raw_os_fd)`, not the shell fd number
/// alone (ask-claude.sh --diff review, 2026-12-01): a number-only set
/// would also treat an EXPLICIT redirect that happens to reuse an
/// already-ambient number (`exec 10>f; cmd 10>g`) as ambient and drop
/// it, which violates the rule ("unless the command names it").
/// `cmd`'s own `10>g` opens a genuinely different file, so its raw OS
/// fd differs from the one this set recorded for slot 10 under `f`;
/// `spawner::start` only treats a descriptor as ambient when BOTH the
/// shell fd and the raw OS fd match.
static AMBIENT_EXTRA_FDS: Mutex<Vec<(i32, i32)>> = Mutex::new(Vec::new());

/// Replace the known-ambient set. Called only by this builtin's bare-
/// `exec` branch.
fn set_ambient_extra_fds(fds: Vec<(i32, i32)>) {
    *AMBIENT_EXTRA_FDS.lock().unwrap_or_else(|e| e.into_inner()) = fds;
}

/// Whether `(fd, raw_fd)` is known to be ambient (left open by an
/// earlier bare `exec N>`, not named by the current command).
/// `spawner` checks this before adding a descriptor to
/// `Command::extra_fds`.
pub fn is_known_ambient(fd: i32, raw_fd: i32) -> bool {
    AMBIENT_EXTRA_FDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&(fd, raw_fd))
}

/// Clear the ambient set. Exposed plainly (not `#[cfg(test)]`): a
/// `tests/*.rs` integration test links this crate as an ordinary
/// dependency, built WITHOUT `--cfg test` for the dependency itself,
/// so a `#[cfg(test)]` item here would not exist for it to call
/// (ask-claude.sh --diff review, 2026-12-01). Production code never
/// calls it; the name says what it is for.
// Used by this file's tests and host-tests; the sh bin has no caller.
#[cfg_attr(not(test), allow(dead_code))]
pub fn clear_ambient_extra_fds_for_test() {
    AMBIENT_EXTRA_FDS.lock().unwrap_or_else(|e| e.into_inner()).clear();
}

/// `exec`'s parsed arguments: `-c` (empty environment), `-l` (login,
/// argv0 gets a leading `-`), `-a NAME` (explicit argv0), then the
/// command and its own arguments. Hand-parsed (brush-core takes no
/// position on a parsing engine; `winnow_args`/`brush-clap-adapter`, used
/// by brush's own builtins, are not dependencies of this crate).
pub struct ExecCommand {
    empty_environment: bool,
    exec_as_login: bool,
    name_for_argv0: Option<String>,
    args: Vec<String>,
}

impl ParseArgs for ExecCommand {
    fn content(
        name: &str,
        content_type: ContentType,
        _options: &ContentOptions,
    ) -> Result<String, brush_core::Error> {
        Ok(match content_type {
            ContentType::ShortDescription => format!("{name}: exec the provided command"),
            _ => format!("usage: {name} [-cl] [-a name] [command [arguments]]"),
        })
    }

    fn parse(invocation: Invocation<'_>) -> Result<Self, UsageError> {
        let mut empty_environment = false;
        let mut exec_as_login = false;
        let mut name_for_argv0 = None;
        let mut args: Vec<String> = Vec::new();

        let mut parsing_flags = true;
        let mut it = invocation.into_args().into_iter().map(|a| a.to_string());
        while let Some(a) = it.next() {
            if parsing_flags {
                if a == "--" {
                    parsing_flags = false;
                    continue;
                }
                if a.starts_with('-') && a != "-" {
                    // Clustered short options (`-cl`, `-cla NAME`), like
                    // bash's own `exec` (ask-claude.sh --diff review,
                    // 2026-12-01: the usage string already claimed
                    // `[-cl]`, so a caller writing `-cl` must work, not
                    // just `-c -l`).
                    let chars: Vec<char> = a[1..].chars().collect();
                    let mut i = 0;
                    while i < chars.len() {
                        match chars[i] {
                            'c' => empty_environment = true,
                            'l' => exec_as_login = true,
                            'a' => {
                                let rest: String = chars[i + 1..].iter().collect();
                                name_for_argv0 = Some(if rest.is_empty() {
                                    let Some(name) = it.next() else {
                                        return Err(UsageError::new(
                                            "exec: -a: option requires an argument",
                                        ));
                                    };
                                    name
                                } else {
                                    rest
                                });
                                i = chars.len();
                                continue;
                            }
                            c => {
                                return Err(UsageError::new(format!("exec: -{c}: invalid option")));
                            }
                        }
                        i += 1;
                    }
                    continue;
                }
            }
            parsing_flags = false;
            args.push(a);
        }

        Ok(Self { empty_environment, exec_as_login, name_for_argv0, args })
    }
}

impl<SE: ShellExtensions> Builtin<SE> for ExecCommand {
    type Error = brush_core::Error;

    async fn execute(
        self,
        context: ExecutionContext<'_, SE>,
    ) -> Result<ExecutionResult, Self::Error> {
        if self.args.is_empty() {
            // Bare `exec N>` (or no redirects at all): commit this
            // context's merged fd set as the shell's new persistent
            // open files, same as brush's own stock builtin -- and
            // record which (shell fd, raw OS fd) pairs above 2 are now
            // ambient. A descriptor whose raw fd cannot be borrowed
            // (already failed elsewhere) is simply not recorded as
            // ambient -- `is_known_ambient` then treats it as
            // "unknown", i.e. explicit, the safer default.
            let fds: Vec<_> = context.iter_fds().collect();
            let ambient: Vec<(i32, i32)> = fds
                .iter()
                .filter(|(fd, _)| *fd > 2)
                .filter_map(|(fd, file)| {
                    file.try_borrow_as_fd().ok().map(|raw| (*fd, raw.as_raw_fd()))
                })
                .collect();
            set_ambient_extra_fds(ambient);
            context.shell.replace_open_files(fds.into_iter());
            return Ok(ExecutionResult::success());
        }

        if context.shell.is_subshell() {
            if self.empty_environment || self.exec_as_login || self.name_for_argv0.is_some() {
                return brush_core::error::unimp(
                    "exec with options in a subshell not supported by this shell's exec builtin",
                );
            }
            // Narrowing: only runs an external program here (see the
            // module doc's "Known, accepted narrowing").
            let Some(program) = context.shell.resolve_external_command(&self.args[0]) else {
                return Ok(ExecutionExitCode::NotFound.into());
            };
            let argv0 = self.args[0].clone();
            let request = commands::compose_launch_request(
                &context,
                &program,
                &argv0,
                &self.args[1..],
                commands::ProgramEnvironment::Exported,
            );
            let mut child = context.shell.process_launcher().spawn(request)?;
            return match child.wait().await? {
                ProcessWaitResult::Completed(result) => Ok(result),
                ProcessWaitResult::Stopped => Ok(ExecutionResult::success()),
            };
        }

        let mut argv0 = Cow::Borrowed(self.name_for_argv0.as_ref().unwrap_or(&self.args[0]));
        if self.exec_as_login {
            argv0 = Cow::Owned(format!("-{argv0}"));
        }

        let Some(program) = context.shell.resolve_external_command(&self.args[0]) else {
            return Ok(ExecutionExitCode::NotFound.into());
        };

        let request = commands::compose_launch_request(
            &context,
            &program,
            argv0.as_str(),
            &self.args[1..],
            if self.empty_environment {
                commands::ProgramEnvironment::Empty
            } else {
                commands::ProgramEnvironment::Exported
            },
        );

        let exec_error = context.shell.process_launcher().exec(request);
        if exec_error.kind() == std::io::ErrorKind::NotFound {
            Ok(ExecutionExitCode::NotFound.into())
        } else {
            Err(exec_error.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<ExecCommand, UsageError> {
        ExecCommand::parse(Invocation::new("exec", args.iter().copied()))
    }

    #[test]
    fn plain_args_are_the_command() {
        let c = parse(&["cat", "f"]).unwrap();
        assert!(!c.empty_environment);
        assert!(!c.exec_as_login);
        assert_eq!(c.name_for_argv0, None);
        assert_eq!(c.args, vec!["cat".to_string(), "f".to_string()]);
    }

    #[test]
    fn no_args_is_the_bare_form() {
        let c = parse(&[]).unwrap();
        assert!(c.args.is_empty());
    }

    #[test]
    fn flags_before_the_command_are_parsed() {
        let c = parse(&["-c", "-l", "-a", "login", "sh"]).unwrap();
        assert!(c.empty_environment);
        assert!(c.exec_as_login);
        assert_eq!(c.name_for_argv0, Some("login".to_string()));
        assert_eq!(c.args, vec!["sh".to_string()]);
    }

    #[test]
    fn a_leading_dash_in_the_command_itself_is_not_a_flag_after_double_dash() {
        let c = parse(&["--", "-weirdname", "x"]).unwrap();
        assert_eq!(c.args, vec!["-weirdname".to_string(), "x".to_string()]);
    }

    #[test]
    fn unknown_flag_before_the_command_is_rejected() {
        assert!(parse(&["-z"]).is_err());
    }

    #[test]
    fn a_flag_only_after_the_command_is_its_own_argument() {
        // Once the command word is seen, everything after it (even
        // something starting with '-') belongs to the command, not to
        // exec's own flags.
        let c = parse(&["ls", "-l"]).unwrap();
        assert_eq!(c.args, vec!["ls".to_string(), "-l".to_string()]);
    }

    #[test]
    fn a_requires_an_argument() {
        assert!(parse(&["-a"]).is_err());
    }

    #[test]
    fn clustered_short_flags_are_parsed() {
        let c = parse(&["-cl", "sh"]).unwrap();
        assert!(c.empty_environment);
        assert!(c.exec_as_login);
        assert_eq!(c.args, vec!["sh".to_string()]);
    }

    #[test]
    fn clustered_short_flags_with_attached_a_name() {
        let c = parse(&["-claname", "sh"]).unwrap();
        assert!(c.empty_environment);
        assert!(c.exec_as_login);
        assert_eq!(c.name_for_argv0, Some("name".to_string()));
        assert_eq!(c.args, vec!["sh".to_string()]);
    }

    #[test]
    fn ambient_set_replaces_not_merges() {
        clear_ambient_extra_fds_for_test();
        set_ambient_extra_fds(vec![(10, 77)]);
        assert!(is_known_ambient(10, 77));
        assert!(!is_known_ambient(1023, 77));
        set_ambient_extra_fds(vec![(1023, 88)]);
        assert!(!is_known_ambient(10, 77), "a fresh bare exec replaces, not merges");
        assert!(is_known_ambient(1023, 88));
        clear_ambient_extra_fds_for_test();
        assert!(!is_known_ambient(1023, 88));
    }

    #[test]
    fn stdio_numbers_are_never_tracked_as_ambient() {
        clear_ambient_extra_fds_for_test();
        set_ambient_extra_fds(
            vec![(0, 0), (1, 1), (2, 2), (10, 77)]
                .into_iter()
                .filter(|(fd, _)| *fd > 2)
                .collect(),
        );
        assert!(!is_known_ambient(0, 0));
        assert!(!is_known_ambient(1, 1));
        assert!(!is_known_ambient(2, 2));
        assert!(is_known_ambient(10, 77));
        clear_ambient_extra_fds_for_test();
    }

    /// ITEM-048 #48.5c (ask-claude.sh --diff review, 2026-12-01): an
    /// explicit redirect that reuses an already-ambient SHELL fd
    /// number, but with a different underlying raw OS fd (a fresh
    /// `open()` elsewhere), must NOT be treated as ambient -- the pair
    /// comparison, not the number alone, is what `spawner::start`
    /// relies on for this.
    #[test]
    fn same_shell_fd_different_raw_fd_is_not_ambient() {
        clear_ambient_extra_fds_for_test();
        set_ambient_extra_fds(vec![(10, 77)]);
        assert!(is_known_ambient(10, 77));
        assert!(
            !is_known_ambient(10, 99),
            "same shell fd number, different raw fd: an explicit redirect, not ambient"
        );
        clear_ambient_extra_fds_for_test();
    }
}
