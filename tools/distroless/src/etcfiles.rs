//! Makes layers with system files that do not come from a package.

use std::collections::HashSet;

use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::Value;

use crate::json::{fields, list, message, parse, scalar, string, strings};
use crate::layer::{self, Entry, Inode};
use crate::util::{Context, Error, Result, quote};
use crate::{bail, tar};

/// The errors of a list item, so that the user can fix all of them at once.
#[derive(Default)]
struct Problems(Vec<String>);

impl Problems {
    fn check<T: Default>(&mut self, result: Result<T>) -> T {
        result.unwrap_or_else(|e| {
            self.0.push(e.to_string());
            T::default()
        })
    }

    fn required(&mut self, name: &str, value: &str) {
        if value.is_empty() {
            self.0.push(format!("{name} is missing"));
        }
    }

    fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::new(self.0.join("\n")))
        }
    }
}

fn id(name: &str, text: &str) -> Result<i64> {
    match text.parse::<u32>() {
        Ok(n) if !text.starts_with('+') => Ok(n.into()),
        _ => bail!("invalid {name} {}", quote(text)),
    }
}

/// Parses an octal mode, e.g. 0644.
pub fn parse_mode(s: &str) -> Result<i64> {
    match i64::from_str_radix(s, 8) {
        Ok(mode @ 0..=0o7777) => Ok(mode),
        _ => bail!(
            "invalid mode {}, expected an octal number such as 0644",
            quote(s)
        ),
    }
}

/// Joins the fields of a passwd or group entry.
fn line(fields: &[&str]) -> Result<String> {
    for f in fields {
        if f.contains([':', '\n', '\r', '\0']) {
            bail!("{} must not have a colon or a line break", quote(f));
        }
    }
    Ok(fields.join(":") + "\n")
}

/// Returns the field for the password. An exclamation mark locks the account.
fn password(v: &Value) -> Result<String> {
    if v.is_null() {
        Ok("!".into())
    } else {
        string(v)
    }
}

/// Returns the content of /etc/passwd for a JSON list of users.
pub fn passwd(spec: &[u8]) -> Result<Vec<u8>> {
    let spec = parse(spec)?;
    let mut out = String::new();
    let mut seen = HashSet::new();
    for (i, user) in list(&spec)?.iter().enumerate() {
        let names = [
            "username", "password", "uid", "gid", "gecos", "home", "shell",
        ];
        let [name, pass, uid, gid, gecos, home, shell] = fields(user, names)?;
        let (name, pass, uid, gid) = (string(name)?, password(pass)?, scalar(uid)?, scalar(gid)?);
        let (gecos, home, shell) = (strings(gecos)?.join(","), string(home)?, string(shell)?);
        let what = format!("user {}", i + 1);
        let mut problems = Problems::default();
        problems.required("username", &name);
        problems.check(id("uid", &uid));
        problems.check(id("gid", &gid));
        problems.required("home", &home);
        problems.required("shell", &shell);
        problems.finish().context(&what)?;
        out += &line(&[&name, &pass, &uid, &gid, &gecos, &home, &shell]).context(&what)?;
        if let Some(name) = seen.replace(name) {
            bail!("there are two users with the name {}", quote(name));
        }
    }
    Ok(out.into())
}

/// Returns the content of /etc/group for a JSON list of groups.
pub fn group(spec: &[u8]) -> Result<Vec<u8>> {
    let spec = parse(spec)?;
    let mut out = String::new();
    let mut seen = HashSet::new();
    for (i, group) in list(&spec)?.iter().enumerate() {
        let [name, pass, gid, users] = fields(group, ["name", "password", "gid", "users"])?;
        let (name, pass, gid) = (string(name)?, password(pass)?, scalar(gid)?);
        let users = strings(users)?.join(",");
        let what = format!("group {}", i + 1);
        let mut problems = Problems::default();
        problems.required("name", &name);
        problems.check(id("gid", &gid));
        problems.finish().context(&what)?;
        out += &line(&[&name, &pass, &gid, &users]).context(&what)?;
        if let Some(name) = seen.replace(name) {
            bail!("there are two groups with the name {}", quote(name));
        }
    }
    Ok(out.into())
}

/// The pairs of a JSON object, in order and with duplicates.
struct Pairs;

impl<'de> Visitor<'de> for Pairs {
    type Value = Vec<(String, Value)>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut pairs = Vec::new();
        while let Some(pair) = map.next_entry()? {
            pairs.push(pair);
        }
        Ok(pairs)
    }
}

/// Returns the content of os-release. The spec is a JSON object, whose order is kept.
pub fn os_release(spec: &[u8]) -> Result<Vec<u8>> {
    let mut r = serde_json::Deserializer::from_slice(spec);
    let pairs = r.deserialize_map(Pairs).map_err(|e| match e.classify() {
        serde_json::error::Category::Data => Error::new("expected a JSON object"),
        _ => message(&e),
    })?;
    if r.end().is_err() {
        bail!("there is text after the JSON object");
    }
    let mut out = String::new();
    let mut seen = HashSet::new();
    for (key, value) in pairs {
        let value = scalar(&value).context(&key)?;
        if !valid_key(&key) {
            bail!("invalid key {}", quote(&key));
        }
        out += &format!("{key}={}\n", shell_quote(&value).context(&key)?);
        if let Some(key) = seen.replace(key) {
            bail!("the key {key} is there twice");
        }
    }
    Ok(out.into())
}

fn valid_key(key: &str) -> bool {
    !key.starts_with(|c: char| c.is_ascii_digit())
        && !key.is_empty()
        && key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Quotes a value like in a shell, but only if it is necessary. Values that have
/// quotes already are kept.
fn shell_quote(value: &str) -> Result<String> {
    if value.contains(['\n', '\r', '\0']) {
        bail!("a value must not have line breaks");
    }
    let quoted = |q: char| value.len() >= 2 && value.starts_with(q) && value.ends_with(q);
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-.:/@%+=,".contains(c);
    if quoted('"') || quoted('\'') || value.chars().all(plain) {
        return Ok(value.into());
    }
    let mut out = String::from("\"");
    for c in value.chars() {
        if matches!(c, '\\' | '"' | '$' | '`') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    Ok(out)
}

/// Returns the entries for a JSON list of home directories. The time of a directory is
/// `mtime`, unless the list has one.
pub fn home(spec: &[u8], mtime: Option<i64>) -> Result<Vec<Entry>> {
    let spec = parse(spec)?;
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    for (i, item) in list(&spec)?.iter().enumerate() {
        let [home, uid, gid, mode, time] = fields(item, ["home", "uid", "gid", "mode", "time"])?;
        let (home, uid, gid) = (string(home)?, scalar(uid)?, scalar(gid)?);
        let (mode, time) = (scalar(mode)?, scalar(time)?);
        let what = format!("home {}", i + 1);
        let mut problems = Problems::default();
        problems.required("home", &home);
        let uid = problems.check(id("uid", &uid));
        let gid = problems.check(id("gid", &gid));
        let mode = problems.check(parse_mode(if mode.is_empty() { "700" } else { &mode }));
        let mtime = if time.is_empty() {
            mtime
        } else {
            problems.check(layer::parse_time(&time))
        };
        problems.finish().context(&what)?;
        let node = Inode {
            kind: tar::DIR,
            mode,
            uid,
            gid,
            mtime: (mtime.unwrap_or(0), 0),
            ..Inode::default()
        };
        let e = Entry::new(&home, node);
        if e.path.is_empty() || !seen.insert(e.path.clone()) {
            bail!(
                "{what}: the directory {} is the root, or is there twice",
                quote(&home)
            );
        }
        entries.push(e);
    }
    Ok(entries)
}

/// Returns the file, and optionally the link that most programs read.
pub fn os_release_entries(
    name: &str,
    mode: i64,
    content: &[u8],
    symlink: bool,
) -> Result<Vec<Entry>> {
    const LINK: &str = "etc/os-release";
    let file = Entry::file(name, mode, content);
    if file.path.is_empty() {
        bail!("invalid path {}", quote(name));
    }
    let mut entries = Vec::new();
    if symlink && file.path != LINK {
        entries.push(Entry::symlink(LINK, [b"../", &file.path[..]].concat()));
    }
    entries.push(file);
    layer::add_parents(&mut entries);
    Ok(entries)
}

#[cfg(test)]
mod tests {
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
}
