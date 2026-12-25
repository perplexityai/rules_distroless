//! The commands of distroless-tool.

mod commands;
mod contents;
mod extract;
mod flags;
#[cfg(test)]
mod tests;

use std::io::Write;

use self::flags::{Args, Failure, Flag};
use crate::util::{Result, quote, read_file};

/// The version, which the release build sets.
const VERSION: &str = match option_env!("DISTROLESS_TOOL_VERSION") {
    Some(version) => version,
    None => "dev",
};

/// What a command can write to.
struct Env<'a> {
    stdout: &'a mut dyn Write,
    stderr: &'a mut (dyn Write + Send),
}

struct Command {
    name: &'static str,
    args: &'static str,
    summary: &'static str,
    flags: &'static [&'static [Flag]],
    run: fn(&mut Env, &Args) -> Result<()>,
}

const USAGE: &str = "\
Use `distroless-tool <command> --help` for the flags of a command.
An argument @<file> is replaced with the lines of the file.
";

fn usage() -> String {
    let mut text =
        String::from("Usage: distroless-tool <command> [flags] [arguments]\n\nCommands:\n");
    for c in commands::COMMANDS {
        text += &format!("  {:<14} {}\n", c.name, c.summary);
    }
    text + "  version        print the version\n\n" + USAGE
}

impl Command {
    fn usage(&self) -> String {
        let (first, rest) = self.summary.split_at(1);
        format!(
            "Usage: distroless-tool {} {}\n\n{}{rest}.\n\nFlags:\n{}",
            self.name,
            self.args,
            first.to_uppercase(),
            flags::describe(self.flags)
        )
    }
}

/// Runs a command and returns the exit code.
pub fn main(args: Vec<String>, stdout: &mut dyn Write, stderr: &mut (dyn Write + Send)) -> u8 {
    // There is nothing left to tell the user if these streams are closed.
    let args = match expand_args(args) {
        Ok(args) => args,
        Err(e) => {
            let _ = writeln!(stderr, "error: {e}");
            return 1;
        }
    };
    let Some(name) = args.first() else {
        let _ = write!(stderr, "{}", usage());
        return 2;
    };
    let text = match name.as_str() {
        "help" | "--help" | "-help" | "-h" => Some(usage()),
        "version" | "--version" => Some(format!("{VERSION}\n")),
        _ => None,
    };
    if let Some(text) = text {
        return u8::from(stdout.write_all(text.as_bytes()).is_err());
    }
    let Some(command) = commands::COMMANDS.iter().find(|c| c.name == name) else {
        let _ = write!(
            stderr,
            "error: unknown command {}\n\n{}",
            quote(name),
            usage()
        );
        return 2;
    };
    let args = match flags::parse(command.flags, &args[1..]) {
        Ok(args) => args,
        Err(Failure::Help) => {
            let _ = write!(stderr, "{}", command.usage());
            return 0;
        }
        Err(Failure::Invalid(message)) => {
            let _ = write!(stderr, "{message}\n{}", command.usage());
            return 2;
        }
    };
    match (command.run)(&mut Env { stdout, stderr }, &args) {
        Ok(()) => 0,
        Err(e) => {
            let _ = writeln!(stderr, "error: {name}: {e}");
            1
        }
    }
}

/// Replaces @file with the lines of the file, which avoids the limit for the length of
/// a command.
fn expand_args(args: Vec<String>) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for arg in args {
        let Some(name) = arg.strip_prefix('@') else {
            result.push(arg);
            continue;
        };
        let data = read_file(name)?;
        let text = String::from_utf8(data).map_err(|_| crate::err!("{name} is not valid UTF-8"))?;
        let lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
        result.extend(lines.filter(|line| !line.is_empty()).map(String::from));
    }
    Ok(result)
}
