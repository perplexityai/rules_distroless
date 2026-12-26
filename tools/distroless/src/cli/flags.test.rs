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
