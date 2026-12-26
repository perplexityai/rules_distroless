//! Matches slash-separated paths.

use bstr::ByteSlice;
use regex::Regex;

use crate::bail;
use crate::util::{Context, Error, Result, quote};

/// A list of patterns. In a pattern, `*` and `?` do not match a slash, `**` matches
/// any number of path components, and `[a-z]` is a character class.
#[derive(Default, Debug)]
pub struct Set(Vec<Regex>);

impl Set {
    /// Parses patterns. A leading `/` or `./` has no effect.
    pub fn compile<S: AsRef<str>>(patterns: &[S]) -> Result<Set> {
        patterns
            .iter()
            .map(|p| compile(p.as_ref()))
            .collect::<Result<_>>()
            .map(Set)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns whether a pattern matches the path itself.
    pub fn matches(&self, path: &[u8]) -> bool {
        !self.0.is_empty() && {
            let path = path.to_str_lossy();
            self.0.iter().any(|re| re.is_match(&path))
        }
    }

    /// Returns whether a pattern matches the path or one of its parents.
    pub fn matches_tree(&self, path: &[u8]) -> bool {
        !self.0.is_empty()
            && (path.find_iter(b"/").any(|i| self.matches(&path[..i])) || self.matches(path))
    }
}

fn compile(pattern: &str) -> Result<Regex> {
    let p = pattern
        .strip_prefix("./")
        .unwrap_or(pattern)
        .trim_matches('/');
    if p.is_empty() {
        bail!("the glob {} is empty", quote(pattern));
    }
    let mut re = String::from("^(?s:");
    let mut rest = p;
    let mut at_component = true;
    while let Some(c) = rest.chars().next() {
        let mut len = c.len_utf8();
        match c {
            '*' if rest.starts_with("**/") && at_component => {
                re.push_str("(?:.*/)?");
                len = 3;
            }
            '*' if rest.starts_with("**") => {
                re.push_str(".*");
                len = 2;
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            '[' => {
                let Some(end) = rest.find(']') else {
                    bail!("the glob {} has an open bracket", quote(pattern));
                };
                re.push_str(
                    &class(&rest[1..end])
                        .with_context(|| format!("the glob {} is invalid", quote(pattern)))?,
                );
                len = end + 1;
            }
            '\\' => {
                let escaped = rest[1..].chars().next();
                re.push_str(&regex::escape(&escaped.unwrap_or(c).to_string()));
                len += escaped.map_or(0, char::len_utf8);
            }
            _ => re.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
        }
        at_component = rest[..len].ends_with('/');
        rest = &rest[len..];
    }
    re.push_str(")$");
    Regex::new(&re)
        .map_err(|e| Error::new(e.to_string()))
        .with_context(|| format!("the glob {} is invalid", quote(pattern)))
}

/// Translates the inside of brackets. Only `!` or `^` at the start and ranges have a
/// meaning, so that every other character needs an escape.
fn class(inner: &str) -> Result<String> {
    let mut out = String::from("[");
    let mut chars = inner.chars().peekable();
    if chars.peek() == Some(&'!') {
        out.push_str("^/");
        chars.next();
    } else if chars.next_if_eq(&'^').is_some() {
        out.push('^');
        if chars.peek().is_none() {
            bail!("the brackets are empty");
        }
    } else if inner.is_empty() {
        bail!("the brackets are empty");
    }
    while let Some(from) = chars.next() {
        out.push_str(&format!("\\x{{{:x}}}", from as u32));
        let mut ahead = chars.clone();
        if ahead.next() == Some('-')
            && let Some(to) = ahead.next()
        {
            if to < from {
                bail!("the range {from}-{to} is empty");
            }
            out.push_str(&format!("-\\x{{{:x}}}", to as u32));
            chars = ahead;
        }
    }
    out.push(']');
    Ok(out)
}

#[cfg(test)]
#[path = "glob.test.rs"]
mod tests;
