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
#[path = "etcfiles.test.rs"]
mod tests;
