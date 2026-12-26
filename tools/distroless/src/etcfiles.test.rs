use super::*;
use crate::testutil::{read_tar, want_error};

fn check(f: fn(&[u8]) -> Result<Vec<u8>>, tests: &[(&str, Result<&str, &str>)]) {
    for (spec, want) in tests {
        let got = f(spec.as_bytes());
        match want {
            Ok(want) => assert_eq!(String::from_utf8(got.unwrap()).unwrap(), *want, "{spec}"),
            Err(want) => want_error(got, want),
        }
    }
}

#[test]
fn passwd_files() {
    check(
        passwd,
        &[
            ("[]", Ok("")),
            ("null", Ok("")),
            (
                r#"[{"username": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash", "gecos": ["root", "", "1"], "password": "x"}, {"username": "nobody", "uid": "65534", "gid": "65534", "home": "/home", "shell": "/sbin/nologin"}]"#,
                Ok(
                    "root:x:0:0:root,,1:/root:/bin/bash\nnobody:!:65534:65534::/home:/sbin/nologin\n",
                ),
            ),
            (
                r#"[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/", "password": ""}]"#,
                Ok("a::1:1::/:/\n"),
            ),
            (
                r#"[{"uid": 1, "gid": 1, "home": "/", "shell": "/"}]"#,
                Err("user 1: username is missing"),
            ),
            (
                r#"[{"username": "a", "gid": 1, "home": "/", "shell": "/"}]"#,
                Err(r#"invalid uid """#),
            ),
            (
                r#"[{"username": "a", "uid": -1, "gid": 1, "home": "/", "shell": "/"}]"#,
                Err(r#"invalid uid "-1""#),
            ),
            (
                r#"[{"username": "a", "uid": "+1", "gid": 1, "home": "/", "shell": "/"}]"#,
                Err(r#"invalid uid "+1""#),
            ),
            (
                r#"[{"username": "a:b", "uid": 1, "gid": 1, "home": "/", "shell": "/"}]"#,
                Err("colon"),
            ),
            (
                r#"[{"username": "a", "uid": 1, "gid": 1, "home": "/\n", "shell": "/"}]"#,
                Err("line break"),
            ),
            (
                r#"[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/"}, {"username": "a", "uid": 2, "gid": 1, "home": "/", "shell": "/"}]"#,
                Err("two users"),
            ),
            (r#"[{"name": "a"}]"#, Err(r#"unknown field "name""#)),
            (
                "[{}]",
                Err(
                    "username is missing\ninvalid uid \"\"\ninvalid gid \"\"\nhome is missing\nshell is missing",
                ),
            ),
            ("[] []", Err("text after")),
        ],
    );
}

#[test]
fn group_files() {
    check(
        group,
        &[
            (
                r#"[{"name": "root", "gid": 0}, {"name": "www", "gid": "33", "password": "x", "users": ["a", "b"]}]"#,
                Ok("root:!:0:\nwww:x:33:a,b\n"),
            ),
            (r#"[{"gid": 0}]"#, Err("group 1: name is missing")),
            (r#"[{"name": "a", "gid": "x"}]"#, Err(r#"invalid gid "x""#)),
            (
                r#"[{"name": "a", "gid": 1, "users": ["b:c"]}]"#,
                Err("colon"),
            ),
            (
                r#"[{"name": "a", "gid": 1}, {"name": "a", "gid": 2}]"#,
                Err("two groups"),
            ),
            ("{}", Err("cannot unmarshal")),
        ],
    );
}

#[test]
fn os_release_files() {
    check(
        os_release,
        &[
            (
                r#"{"NAME": "Debian GNU/Linux", "ID": "debian", "VERSION_ID": 12, "V": 1.10, "QUOTED": "\"a b\"", "SHELL": "$x \"y\" `z` \\", "EMPTY": "", "URL": "https://example.com/?a"}"#,
                Ok(
                    "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=12\nV=1.10\nQUOTED=\"a b\"\nSHELL=\"\\$x \\\"y\\\" \\`z\\` \\\\\"\nEMPTY=\nURL=\"https://example.com/?a\"\n",
                ),
            ),
            (r#"{"A B": "x"}"#, Err(r#"invalid key "A B""#)),
            (r#"{"1A": "x"}"#, Err("invalid key")),
            (r#"{"": "x"}"#, Err("invalid key")),
            (r#"{"A": "x", "A": "y"}"#, Err("there twice")),
            (r#"{"A": "x\ny"}"#, Err("line breaks")),
            (r#"{"A": []}"#, Err("expected a string or a number")),
            ("[]", Err("expected a JSON object")),
            (r#"{"A": "x"} 1"#, Err("text after")),
            (r#"{"A": "x""#, Err("unexpected end")),
        ],
    );
}

fn render(entries: &[Entry]) -> Vec<String> {
    read_tar(&layer::write(Vec::new(), entries, layer::Options::default()).unwrap())
}

#[test]
fn os_release_layers() {
    for (path, link, want) in [
        (
            "/usr/lib/os-release",
            true,
            &[
                "d 0755 0:0 ./etc/",
                "l 0777 0:0 ./etc/os-release -> ../usr/lib/os-release",
                "d 0755 0:0 ./usr/",
                "d 0755 0:0 ./usr/lib/",
                "f 0600 0:0 ./usr/lib/os-release A=x",
            ][..],
        ),
        (
            "/usr/os-release",
            false,
            &["d 0755 0:0 ./usr/", "f 0600 0:0 ./usr/os-release A=x"],
        ),
        (
            "/etc/os-release",
            true,
            &["d 0755 0:0 ./etc/", "f 0600 0:0 ./etc/os-release A=x"],
        ),
    ] {
        assert_eq!(
            render(&os_release_entries(path, 0o600, b"A=x", link).unwrap()),
            want
        );
    }
    want_error(os_release_entries("/", 0, b"", true), "invalid path");
}

#[test]
fn homes() {
    let spec = r#"[{"home": "/home/a", "uid": 1, "gid": 2}, {"home": "b", "uid": "3", "gid": "4", "mode": "0755", "time": "9.0"}]"#;
    let entries = home(spec.as_bytes(), Some(3)).unwrap();
    assert_eq!(
        render(&entries),
        ["d 0755 3:4 ./b/", "d 0700 1:2 ./home/a/"]
    );
    assert_eq!((entries[0].mtime, entries[1].mtime), ((3, 0), (9, 0)));
    for (spec, want) in [
        (r#"[{"uid": 1, "gid": 1}]"#, "home is missing"),
        (r#"[{"home": "/", "uid": 1, "gid": 1}]"#, "is the root"),
        (
            r#"[{"home": "/a", "uid": 1, "gid": 1, "mode": "9"}]"#,
            "invalid mode",
        ),
        (
            r#"[{"home": "/a", "uid": 1, "gid": 1, "time": "x"}]"#,
            "invalid time",
        ),
        (
            r#"[{"home": "/a", "uid": 1, "gid": 1}, {"home": "a/", "uid": 1, "gid": 1}]"#,
            "there twice",
        ),
    ] {
        want_error(home(spec.as_bytes(), None), want);
    }
}

#[test]
fn modes() {
    for (s, want) in [("0644", 0o644), ("755", 0o755), ("4755", 0o4755)] {
        assert_eq!(parse_mode(s), Ok(want));
    }
    for s in ["", "8", "-1", "10000", "rw"] {
        want_error(parse_mode(s), "invalid mode");
    }
}
