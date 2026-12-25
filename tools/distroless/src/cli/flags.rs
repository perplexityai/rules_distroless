//! Parses flags like the package `flag` of Go, which this tool had before: with one or
//! two dashes, and with the value after `=` or in the next argument.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::util::quote;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Text,
    Bool,
    Duration,
    /// Can be repeated.
    List,
}

#[derive(Debug)]
pub struct Flag {
    pub name: &'static str,
    pub kind: Kind,
    pub default: &'static str,
    pub usage: &'static str,
}

impl Flag {
    pub const fn new(
        name: &'static str,
        kind: Kind,
        default: &'static str,
        usage: &'static str,
    ) -> Flag {
        Flag {
            name,
            kind,
            default,
            usage,
        }
    }

    pub const fn text(name: &'static str, usage: &'static str) -> Flag {
        Flag::new(name, Kind::Text, "", usage)
    }

    pub const fn bool(name: &'static str, usage: &'static str) -> Flag {
        Flag::new(name, Kind::Bool, "", usage)
    }

    pub const fn list(name: &'static str, usage: &'static str) -> Flag {
        Flag::new(name, Kind::List, "", usage)
    }
}

/// The arguments of a command.
#[derive(Debug, Default)]
pub struct Args {
    values: BTreeMap<&'static str, Vec<String>>,
    /// The arguments that are not flags.
    pub rest: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum Failure {
    Help,
    Invalid(String),
}

impl Args {
    /// Returns the last value of a flag, or its default.
    pub fn get(&self, name: &str) -> &str {
        self.values[name].last().map_or("", |value| value)
    }

    pub fn is_set(&self, name: &str) -> bool {
        parse_bool(self.get(name)) == Some(true)
    }

    pub fn list(&self, name: &str) -> &[String] {
        &self.values[name]
    }

    pub fn duration(&self, name: &str) -> Duration {
        parse_duration(self.get(name)).unwrap_or_default()
    }
}

/// Returns the help for the flags.
pub fn describe(flags: &[&[Flag]]) -> String {
    let mut flags: Vec<&Flag> = flags.iter().copied().flatten().collect();
    flags.sort_by_key(|flag| flag.name);
    let mut text = String::new();
    for flag in flags {
        let kind = match flag.kind {
            Kind::Text => " string",
            Kind::Bool => "",
            Kind::Duration => " duration",
            Kind::List => " value",
        };
        text += &format!("  -{}{kind}\n    \t{}", flag.name, flag.usage);
        match flag.kind {
            _ if flag.default.is_empty() => {}
            Kind::Text => text += &format!(" (default {})", quote(flag.default)),
            _ => text += &format!(" (default {})", flag.default),
        }
        text.push('\n');
    }
    text
}

/// Parses the arguments. Flags can be before and after other arguments.
pub fn parse(flags: &[&[Flag]], args: &[String]) -> Result<Args, Failure> {
    let flags = || flags.iter().copied().flatten();
    let mut result = Args::default();
    let mut set: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            result.rest.extend(args.cloned());
            break;
        }
        let Some(name) = arg.strip_prefix('-').filter(|name| !name.is_empty()) else {
            result.rest.push(arg.clone());
            continue;
        };
        let name = name.strip_prefix('-').unwrap_or(name);
        if name.starts_with(['-', '=']) {
            return Err(Failure::Invalid(format!("bad flag syntax: {arg}")));
        }
        let (name, value) = match name.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (name, None),
        };
        let Some(flag) = flags().find(|flag| flag.name == name) else {
            return Err(match name {
                "help" | "h" => Failure::Help,
                _ => Failure::Invalid(format!("flag provided but not defined: -{name}")),
            });
        };
        let value = match (flag.kind, value) {
            (Kind::Bool, None) => "true",
            (Kind::Bool, Some(value)) => {
                if parse_bool(value).is_none() {
                    let value = quote(value);
                    let message = format!("invalid boolean value {value} for -{name}: parse error");
                    return Err(Failure::Invalid(message));
                }
                value
            }
            (_, Some(value)) => value,
            (_, None) => match args.next() {
                Some(value) => value,
                None => return Err(Failure::Invalid(format!("flag needs an argument: -{name}"))),
            },
        };
        if flag.kind == Kind::Duration && parse_duration(value).is_none() {
            let value = quote(value);
            return Err(Failure::Invalid(format!(
                "invalid value {value} for flag -{name}: parse error"
            )));
        }
        set.entry(flag.name).or_default().push(value.into());
    }
    for flag in flags() {
        let default = || match flag.kind {
            Kind::List => Vec::new(),
            _ => vec![flag.default.into()],
        };
        result
            .values
            .insert(flag.name, set.remove(flag.name).unwrap_or_else(default));
    }
    Ok(result)
}

fn parse_bool(value: &str) -> Option<bool> {
    match value {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Parses a time like 1h30m or 1.5s. A negative one is over at once, like 0.
fn parse_duration(text: &str) -> Option<Duration> {
    let negative = text.starts_with('-');
    let mut rest = text.strip_prefix(['-', '+']).unwrap_or(text);
    if rest == "0" {
        return Some(Duration::ZERO);
    }
    let mut nanoseconds = 0.0;
    loop {
        let end = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let number: f64 = rest[..end].parse().ok()?;
        rest = &rest[end..];
        let end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let unit = match &rest[..end] {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            _ => return None,
        };
        nanoseconds += number * unit;
        rest = &rest[end..];
        if rest.is_empty() {
            break;
        }
    }
    if nanoseconds >= i64::MAX as f64 {
        return None;
    }
    Some(Duration::from_nanos(if negative {
        0
    } else {
        nanoseconds as u64
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: &[&[Flag]] = &[
        &[
            Flag::text("text", "some text"),
            Flag::new("other", Kind::Text, "x", "more text"),
        ],
        &[
            Flag::bool("bool", "a choice"),
            Flag::new("on", Kind::Bool, "true", "another"),
            Flag::list("list", "a list"),
            Flag::new("time", Kind::Duration, "10m0s", "a limit"),
        ],
    ];

    fn args(args: &[&str]) -> Result<Args, Failure> {
        parse(
            FLAGS,
            &args.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn values() {
        let a = args(&[
            "a",
            "-text=1",
            "-",
            "--text",
            "--list",
            "--list=a=b",
            "b",
            "--bool",
            "-list",
            "",
            "--on=F",
            "--",
            "--c",
            "--",
        ]);
        let a = a.unwrap();
        assert_eq!(a.rest, ["a", "-", "b", "--c", "--"]);
        assert_eq!((a.get("text"), a.get("other")), ("--list", "x"));
        assert_eq!(a.list("list"), ["a=b", ""]);
        assert!(a.is_set("bool") && !a.is_set("on"));
        assert_eq!(a.duration("time"), Duration::from_secs(600));

        let a = args(&[]).unwrap();
        assert!(!a.is_set("bool") && a.is_set("on") && a.list("list").is_empty());
    }

    #[test]
    fn failures() {
        for (given, want) in [
            (&["--x"][..], "flag provided but not defined: -x"),
            (&["a", "--text"], "flag needs an argument: -text"),
            (&["---text"], "bad flag syntax: ---text"),
            (&["-=x"], "bad flag syntax: -=x"),
            (
                &["--bool=maybe"],
                r#"invalid boolean value "maybe" for -bool: parse error"#,
            ),
            (
                &["--time", "5"],
                r#"invalid value "5" for flag -time: parse error"#,
            ),
        ] {
            assert_eq!(args(given).unwrap_err(), Failure::Invalid(want.into()));
        }
        assert_eq!(args(&["x", "-h"]).unwrap_err(), Failure::Help);
        assert_eq!(args(&["--help"]).unwrap_err(), Failure::Help);
    }

    #[test]
    fn durations() {
        for (text, want) in [
            ("0", 0),
            ("1h2m3s", 3_723_000),
            ("1.5s", 1500),
            (".5s", 500),
            ("+20ms", 20),
            ("-1h", 0),
        ] {
            assert_eq!(
                parse_duration(text),
                Some(Duration::from_millis(want)),
                "{text}"
            );
        }
        for text in [
            "", "5", "-", "s", ".s", "1.2.3s", "1x", "1s2", "9999999h", "é",
        ] {
            assert_eq!(parse_duration(text), None, "{text}");
        }
    }

    #[test]
    fn help() {
        let want = "  -bool\n    \ta choice\n  -list value\n    \ta list\n  -on\n    \tanother (default true)\n  -other string\n    \tmore text (default \"x\")\n  -text string\n    \tsome text\n  -time duration\n    \ta limit (default 10m0s)\n";
        assert_eq!(describe(FLAGS), want);
    }
}
