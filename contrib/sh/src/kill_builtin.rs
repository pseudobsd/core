// SPDX-License-Identifier: GPL-3.0-or-later
//
//! #229: a custom `kill` builtin, replacing brush's stock one
//! (`brush_builtins::kill::KillCommand`, `pub(crate)` there, so not reusable
//! from this crate; brush-builtins is a git dependency, not vendored).
//!
//! Why: brush's `kill` with no signal named sends SIGKILL
//! (`brush-builtins/src/kill.rs` at rev fbd1eb3, "Default signal is SIGKILL").
//! POSIX and FreeBSD `sh` send SIGTERM. On the console `kill $p` therefore
//! ended a `sleep` as `Signaled(9)` / rc 137 instead of 15 / 143
//! (`docs/records/sh-bg-pid-226.md` "#229 Step 1"). The only change from
//! brush's builtin is that default; the signal itself still goes through
//! brush-core's `sys::signal::kill_process` (and so through #223's signal
//! filter hook installed by `main`) and `Job::kill`. Hand-parsed, like
//! `exec_builtin.rs` (`winnow_args` is not a dependency of this crate).

use std::io::Write as _;

use brush_core::builtins::{Builtin, ContentOptions, ContentType, Invocation, ParseArgs, UsageError};
use brush_core::traps::TrapSignal;
use brush_core::{ExecutionContext, ExecutionExitCode, ExecutionResult, ShellExtensions, sys};

/// `kill`'s parsed arguments: `-s NAME`, `-n NUM`, `-l`/`-L`, `--`, then
/// operands and `-SIGSPEC` words in the order given.
pub struct KillCommand {
    signal_name: Option<String>,
    signal_number: Option<usize>,
    list_signals: bool,
    args: Vec<String>,
}

impl ParseArgs for KillCommand {
    fn content(
        name: &str,
        content_type: ContentType,
        _options: &ContentOptions,
    ) -> Result<String, brush_core::Error> {
        Ok(match content_type {
            ContentType::ShortDescription => format!("{name}: signal a job or process"),
            _ => format!(
                "usage: {name} [-s sigspec | -n signum | -sigspec] pid | jobspec ... | {name} -l [sigspec]"
            ),
        })
    }

    fn parse(invocation: Invocation<'_>) -> Result<Self, UsageError> {
        let mut signal_name = None;
        let mut signal_number = None;
        let mut list_signals = false;
        let mut args: Vec<String> = Vec::new();

        let mut options_done = false;
        let mut it = invocation.into_args().into_iter().map(|a| a.to_string());
        while let Some(a) = it.next() {
            if options_done {
                args.push(a);
            } else if a == "--" {
                options_done = true;
            } else if a == "-s" {
                let Some(v) = it.next() else {
                    return Err(UsageError::new("kill: -s: option requires an argument"));
                };
                signal_name = Some(v);
            } else if a == "-n" {
                let Some(v) = it.next() else {
                    return Err(UsageError::new("kill: -n: option requires an argument"));
                };
                let Ok(n) = v.parse::<usize>() else {
                    return Err(UsageError::new(format!("kill: {v}: invalid signal number")));
                };
                signal_number = Some(n);
            } else if a == "-l" || a == "-L" {
                list_signals = true;
            } else {
                // An operand, or a `-SIGSPEC` / `-9` word `execute` reads.
                args.push(a);
            }
        }

        Ok(Self { signal_name, signal_number, list_signals, args })
    }
}

/// The signal `kill` sends when none is named: SIGTERM, as POSIX and FreeBSD
/// `sh` do (brush's stock builtin sends SIGKILL; #229).
fn default_signal() -> TrapSignal {
    TrapSignal::try_from(15_i32).expect("15 is SIGTERM on every unix this builds for")
}

impl<SE: ShellExtensions> Builtin<SE> for KillCommand {
    type Error = brush_core::Error;

    async fn execute(
        self,
        context: ExecutionContext<'_, SE>,
    ) -> Result<ExecutionResult, Self::Error> {
        let mut signal_zero = false;
        let mut trap_signal = default_signal();

        if let Some(signal_name) = &self.signal_name {
            if let Ok(parsed) = TrapSignal::try_from(signal_name.as_str()) {
                trap_signal = parsed;
            } else {
                writeln!(
                    context.stderr(),
                    "{}: invalid signal name: {}",
                    context.command_name,
                    signal_name
                )?;
                return Ok(ExecutionExitCode::InvalidUsage.into());
            }
        }

        if let Some(signal_number) = &self.signal_number {
            if *signal_number == 0 {
                signal_zero = true;
            } else if let Ok(parsed) = i32::try_from(*signal_number)
                .map_err(|_| ())
                .and_then(|n| TrapSignal::try_from(n).map_err(|_| ()))
            {
                trap_signal = parsed;
            } else {
                writeln!(
                    context.stderr(),
                    "{}: invalid signal number: {}",
                    context.command_name,
                    signal_number
                )?;
                return Ok(ExecutionExitCode::InvalidUsage.into());
            }
        }

        if self.list_signals {
            return print_signals(&context, &self.args);
        }

        let mut pid_or_job_spec: Option<&String> = None;
        for arg in &self.args {
            if let Some(possible_sigspec) = arg.strip_prefix('-') {
                if possible_sigspec.parse::<i32>() == Ok(0) {
                    signal_zero = true;
                } else if let Ok(parsed) = possible_sigspec.parse::<TrapSignal>() {
                    signal_zero = false;
                    trap_signal = parsed;
                } else {
                    writeln!(
                        context.stderr(),
                        "{}: {}: invalid signal specification",
                        context.command_name,
                        possible_sigspec
                    )?;
                    return Ok(ExecutionResult::general_error());
                }
            } else if pid_or_job_spec.is_none() {
                pid_or_job_spec = Some(arg);
            } else {
                writeln!(
                    context.stderr(),
                    "{}: too many jobs or processes specified",
                    context.command_name
                )?;
                return Ok(ExecutionExitCode::InvalidUsage.into());
            }
        }

        let Some(pid_or_job_spec) = pid_or_job_spec else {
            writeln!(context.stderr(), "{}: invalid usage", context.command_name)?;
            return Ok(ExecutionExitCode::InvalidUsage.into());
        };

        if pid_or_job_spec.starts_with('%') {
            if let Some(job) = context.shell.jobs_mut().resolve_job_spec(pid_or_job_spec) {
                if signal_zero {
                    job.check_signalable()?;
                } else {
                    job.kill(trap_signal)?;
                }
            } else {
                writeln!(
                    context.stderr(),
                    "{}: {}: no such job",
                    context.command_name,
                    pid_or_job_spec
                )?;
                return Ok(ExecutionResult::general_error());
            }
        } else {
            let pid = brush_core::int_utils::parse(pid_or_job_spec.as_str(), 10)?;
            if signal_zero {
                sys::signal::check_signalable(pid)?;
            } else {
                sys::signal::kill_process(pid, trap_signal)?;
            }
        }
        Ok(ExecutionResult::success())
    }
}

/// `kill -l [sigspec ...]`, as brush's builtin: no operand lists every signal;
/// a number prints its name (a status above 128 loses 128 first), a name its
/// number.
fn print_signals<SE: ShellExtensions>(
    context: &ExecutionContext<'_, SE>,
    signals: &[String],
) -> Result<ExecutionResult, brush_core::Error> {
    if signals.is_empty() {
        return brush_core::traps::format_signals(
            context.stdout(),
            TrapSignal::iterator().filter(|s| !matches!(s, TrapSignal::Exit)),
        )
        .map(|()| ExecutionResult::success());
    }

    let mut exit_code = ExecutionResult::success();
    for s in signals {
        enum Printed {
            Name(&'static str),
            Num(i32),
        }
        let printed = if let Ok(mut n) = s.parse::<i32>() {
            if n > 128 {
                n -= 128;
            }
            TrapSignal::try_from(n)
                .map(|t| Printed::Name(t.as_str().strip_prefix("SIG").unwrap_or(t.as_str())))
                .map_err(|_| brush_core::Error::from(brush_core::ErrorKind::InvalidSignal(s.clone())))
        } else {
            TrapSignal::try_from(s.as_str())
                .map(|t| i32::try_from(t).map_or(Printed::Name(t.as_str()), Printed::Num))
        };
        match printed {
            Ok(Printed::Num(n)) => writeln!(context.stdout(), "{n}")?,
            Ok(Printed::Name(n)) => writeln!(context.stdout(), "{n}")?,
            Err(e) => {
                writeln!(context.stderr(), "{e}")?;
                exit_code = ExecutionResult::general_error();
            }
        }
    }
    Ok(exit_code)
}
