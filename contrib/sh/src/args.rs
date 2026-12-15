// SPDX-License-Identifier: GPL-3.0-or-later
//
//! `sh`'s command line (ITEM-027 #27.3): pure, host-tested.
//!
//! psshd runs `$SHELL -c '<cmd>'` for an exec request and `$SHELL -l` for
//! a shell session (`src/exec.rs`); `sh` with no arguments reads commands
//! from stdin. The accepted shape is the POSIX one:
//!
//! ```text
//! sh [-l] [-s] [-i] [--login] [--] [operand...]        read stdin (no operand, or -s)
//! sh [-l] [--] script [arg...]                          run a script file
//! sh [-l] -c command [name [arg...]]                    run one command string
//! ```
//!
//! Single-letter options may be bundled (`-lc`). `-i` is accepted and has
//! no effect beyond reading stdin. A login shell is `-l`, `--login`, or an
//! `argv[0]` starting with `-`. Job control (`-m`) is not offered: this
//! `sh`'s children have no process id for the shell to act on (see
//! `docs/shell.md` #27.1).

/// What the shell runs once it is set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Run {
    /// `-c command`.
    Command(String),
    /// Commands read from stdin until end of input.
    Stdin,
    /// A script file.
    Script(String),
}

/// A parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    pub login: bool,
    pub run: Run,
    /// `$0`.
    pub name: String,
    /// `$1`... .
    pub positional: Vec<String>,
}

/// A command line `sh` refuses (usage error, status 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsageError {
    /// `-c` with no command operand.
    MissingCommand,
    /// An option letter or long option `sh` does not know.
    UnknownOption(String),
}

impl std::fmt::Display for UsageError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UsageError::MissingCommand => write!(f, "-c: option requires an argument"),
            UsageError::UnknownOption(o) => write!(f, "{o}: invalid option"),
        }
    }
}

/// Exit status for a usage error (as bash and dash use).
pub const USAGE_STATUS: u8 = 2;

/// Parse `argv` (including `argv[0]`).
pub fn parse(argv: &[String]) -> Result<Invocation, UsageError> {
    let argv0 = argv.first().cloned().unwrap_or_else(|| "sh".to_string());
    let mut login = argv0.starts_with('-');
    let mut command_mode = false;
    let mut stdin_mode = false;

    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a == "-" {
            // POSIX: a lone "-" ends the options.
            i += 1;
            break;
        }
        if a == "--login" {
            login = true;
            i += 1;
            continue;
        }
        if a.starts_with("--") {
            return Err(UsageError::UnknownOption(a.to_string()));
        }
        let Some(letters) = a.strip_prefix('-') else {
            break; // first operand
        };
        for ch in letters.chars() {
            match ch {
                'c' => command_mode = true,
                'l' => login = true,
                's' => stdin_mode = true,
                'i' => {}
                other => return Err(UsageError::UnknownOption(format!("-{other}"))),
            }
        }
        i += 1;
    }
    let operands = &argv[i.min(argv.len())..];

    if command_mode {
        let Some(command) = operands.first() else {
            return Err(UsageError::MissingCommand);
        };
        let name = operands.get(1).cloned().unwrap_or(argv0);
        let positional = operands.iter().skip(2).cloned().collect();
        return Ok(Invocation { login, run: Run::Command(command.clone()), name, positional });
    }
    if stdin_mode || operands.is_empty() {
        return Ok(Invocation { login, run: Run::Stdin, name: argv0, positional: operands.to_vec() });
    }
    Ok(Invocation {
        login,
        run: Run::Script(operands[0].clone()),
        name: operands[0].clone(),
        positional: operands[1..].to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Invocation, UsageError> {
        let v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        parse(&v)
    }

    #[test]
    fn dash_c_runs_the_command() {
        // The shape psshd's exec request uses (src/exec.rs).
        let i = p(&["sh", "-c", "ls | wc -l"]).unwrap();
        assert_eq!(i.run, Run::Command("ls | wc -l".into()));
        assert!(!i.login);
        assert_eq!(i.name, "sh");
        assert!(i.positional.is_empty());
    }

    #[test]
    fn dash_c_name_and_args_set_dollar_zero_and_positionals() {
        let i = p(&["sh", "-c", "echo $0 $1", "me", "a", "b"]).unwrap();
        assert_eq!(i.run, Run::Command("echo $0 $1".into()));
        assert_eq!(i.name, "me");
        assert_eq!(i.positional, ["a", "b"]);
    }

    #[test]
    fn dash_c_without_command_is_a_usage_error() {
        assert_eq!(p(&["sh", "-c"]), Err(UsageError::MissingCommand));
        assert_eq!(UsageError::MissingCommand.to_string(), "-c: option requires an argument");
    }

    #[test]
    fn dash_l_is_a_login_shell_reading_stdin() {
        // The shape psshd's shell request uses (src/exec.rs shell_l_argv).
        let i = p(&["sh", "-l"]).unwrap();
        assert!(i.login);
        assert_eq!(i.run, Run::Stdin);
    }

    #[test]
    fn no_arguments_reads_stdin() {
        let i = p(&["sh"]).unwrap();
        assert!(!i.login);
        assert_eq!(i.run, Run::Stdin);
        assert_eq!(i.name, "sh");
        assert_eq!(p(&[]).unwrap().name, "sh");
    }

    #[test]
    fn dash_argv0_and_long_login_are_login() {
        assert!(p(&["-sh"]).unwrap().login);
        assert!(p(&["sh", "--login"]).unwrap().login);
    }

    #[test]
    fn bundled_letters() {
        let i = p(&["sh", "-lc", "true"]).unwrap();
        assert!(i.login);
        assert_eq!(i.run, Run::Command("true".into()));
        let i = p(&["sh", "-is"]).unwrap();
        assert_eq!(i.run, Run::Stdin);
    }

    #[test]
    fn dash_s_takes_operands_as_positionals() {
        let i = p(&["sh", "-s", "a", "b"]).unwrap();
        assert_eq!(i.run, Run::Stdin);
        assert_eq!(i.positional, ["a", "b"]);
    }

    #[test]
    fn operand_is_a_script() {
        let i = p(&["sh", "/data/x.sh", "1", "2"]).unwrap();
        assert_eq!(i.run, Run::Script("/data/x.sh".into()));
        assert_eq!(i.name, "/data/x.sh");
        assert_eq!(i.positional, ["1", "2"]);
    }

    #[test]
    fn double_dash_ends_options() {
        let i = p(&["sh", "--", "-x.sh"]).unwrap();
        assert_eq!(i.run, Run::Script("-x.sh".into()));
        let i = p(&["sh", "-c", "--", "echo"]).unwrap();
        assert_eq!(i.run, Run::Command("echo".into()));
    }

    #[test]
    fn unknown_options_are_usage_errors() {
        assert_eq!(p(&["sh", "-m"]), Err(UsageError::UnknownOption("-m".into())));
        assert_eq!(p(&["sh", "--posix"]), Err(UsageError::UnknownOption("--posix".into())));
        assert_eq!(UsageError::UnknownOption("-m".into()).to_string(), "-m: invalid option");
    }

    #[test]
    fn options_after_the_first_operand_are_operands() {
        let i = p(&["sh", "x.sh", "-c"]).unwrap();
        assert_eq!(i.run, Run::Script("x.sh".into()));
        assert_eq!(i.positional, ["-c"]);
    }
}
