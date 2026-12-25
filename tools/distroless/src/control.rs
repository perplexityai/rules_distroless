//! Parses Debian control files (deb822) and relationship fields.

use std::fmt;

use crate::util::{Context, Result, quote, quote_rune};
use crate::{bail, debver};

/// One field of a stanza. The value keeps the continuation lines as they are.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub name: String,
    pub value: String,
}

/// A paragraph of a control file, with its fields in their original order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stanza(pub Vec<Field>);

impl Stanza {
    /// Parses the text of a single stanza.
    pub fn parse(text: &str) -> Result<Stanza> {
        let mut s = Stanza::default();
        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with([' ', '\t']) {
                let Some(last) = s.0.last_mut() else {
                    bail!(
                        "control file starts with a continuation line: {}",
                        quote(line)
                    );
                };
                last.value.push('\n');
                last.value.push_str(line);
                continue;
            }
            match line.split_once(':') {
                Some((name, value)) if !name.is_empty() => s.0.push(Field {
                    name: name.into(),
                    value: value.trim().into(),
                }),
                _ => bail!(
                    "control file has a line without a field name: {}",
                    quote(line)
                ),
            }
        }
        Ok(s)
    }

    /// Returns the value of a field, or "". Names are case-insensitive.
    pub fn get(&self, name: &str) -> &str {
        self.0
            .iter()
            .find(|f| f.name.eq_ignore_ascii_case(name))
            .map_or("", |f| &f.value)
    }
}

/// Formats the stanza as a control file, with a newline at the end.
impl fmt::Display for Stanza {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for Field { name, value } in &self.0 {
            let space = if value.is_empty() || value.starts_with('\n') {
                ""
            } else {
                " "
            };
            writeln!(f, "{name}:{space}{value}")?;
        }
        Ok(())
    }
}

/// Splits the text of a control file into that of its stanzas, without blank lines.
pub fn stanzas(content: &str) -> impl Iterator<Item = &str> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        let mut start = None;
        while pos < content.len() {
            let line = pos;
            let end = content[pos..].find('\n').map_or(content.len(), |i| pos + i);
            pos = (end + 1).min(content.len());
            if !content[line..end].trim().is_empty() {
                start.get_or_insert(line);
            } else if let Some(start) = start {
                return Some(&content[start..line]);
            }
        }
        start.map(|start| &content[start..])
    })
}

/// A version constraint. One without an operator accepts every version.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Constraint {
    pub op: &'static str,
    pub version: String,
}

impl fmt::Display for Constraint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.op.is_empty() {
            return Ok(());
        }
        write!(f, "({} {})", self.op, self.version)
    }
}

impl Constraint {
    fn parse(s: &str) -> Result<Constraint> {
        // The single characters are obsolete, and include equality.
        for (prefix, op) in [
            ("<<", "<<"),
            (">>", ">>"),
            ("<=", "<="),
            (">=", ">="),
            ("=", "="),
            ("<", "<="),
            (">", ">="),
        ] {
            let Some(version) = s.strip_prefix(prefix) else {
                continue;
            };
            let version = version.trim();
            if version.is_empty() {
                bail!("the constraint has no version");
            }
            if version.contains(['<', '>', '=', ' ', '\t', '\n']) {
                bail!("invalid version {}", quote(version));
            }
            return Ok(Constraint {
                op,
                version: version.into(),
            });
        }
        bail!(
            "the constraint {} has none of the operators <<, <=, =, >= and >>",
            quote(s)
        )
    }

    /// Returns whether a version meets the constraint.
    pub fn allows(&self, version: &str) -> bool {
        self.op.is_empty() || debver::satisfies(version, self.op, &self.version)
    }
}

/// Names a package, e.g. `libc6:any (>= 2.36) [amd64]`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Relation {
    pub name: String,
    /// The part after the colon: any, native or an architecture.
    pub qualifier: String,
    pub constraint: Constraint,
    /// The list in brackets.
    pub archs: Vec<String>,
}

impl fmt::Display for Relation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)?;
        if !self.qualifier.is_empty() {
            write!(f, ":{}", self.qualifier)?;
        }
        if !self.constraint.op.is_empty() {
            write!(f, " {}", self.constraint)?;
        }
        Ok(())
    }
}

impl Relation {
    pub fn parse(raw: &str) -> Result<Relation> {
        let mut r = Relation::default();
        let raw = raw.trim();
        let mut rest = raw.to_string();
        let mut cut = |open: char, close: char| -> Result<Option<String>> {
            let Some(i) = rest.find(open) else {
                return Ok(None);
            };
            let Some(j) = rest[i..].find(close) else {
                bail!("relation {}: missing {}", quote(raw), quote_rune(close));
            };
            let inner = rest[i + 1..i + j].trim().to_string();
            rest.replace_range(i..=i + j, " ");
            Ok(Some(inner))
        };
        if let Some(version) = cut('(', ')')? {
            r.constraint =
                Constraint::parse(&version).with_context(|| format!("relation {}", quote(raw)))?;
        }
        if let Some(archs) = cut('[', ']')? {
            r.archs = archs.split_whitespace().map(String::from).collect();
        }
        // Build profiles have no meaning in binary packages.
        cut('<', '>')?;

        let (name, qualifier) = {
            let rest = rest.trim();
            rest.split_once(':').unwrap_or((rest, ""))
        };
        if name.is_empty() || [name, qualifier].iter().any(|s| s.contains(is_special)) {
            bail!("relation {}: invalid package name", quote(raw));
        }
        r.name = name.into();
        r.qualifier = qualifier.into();
        Ok(r)
    }

    /// Returns whether the list in brackets includes an architecture.
    pub fn applies_to(&self, arch: &str) -> bool {
        let mut negated = false;
        for a in &self.archs {
            if let Some(name) = a.strip_prefix('!') {
                negated = true;
                if name == arch {
                    return false;
                }
            } else if a == arch || a == "any" || a == "linux-any" {
                return true;
            }
        }
        negated || self.archs.is_empty()
    }
}

fn is_special(c: char) -> bool {
    " \t\n()[]<>=|,".contains(c)
}

/// A list of alternatives, of which one has to be met.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Clause(pub Vec<Relation>);

impl fmt::Display for Clause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, r) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(" | ")?;
            }
            write!(f, "{r}")?;
        }
        Ok(())
    }
}

/// Parses a field such as Depends or Conflicts.
pub fn parse_clauses(value: &str) -> Result<Vec<Clause>> {
    value
        .split(',')
        .filter(|part| !part.trim().is_empty()) // The field can be empty, or end with a comma.
        .map(|part| {
            part.split('|')
                .map(Relation::parse)
                .collect::<Result<_>>()
                .map(Clause)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stanza() {
        let text =
            "Package: bash\nDescription: shell\n Bourne\n .\n Again: yes\nEmpty:\nVersion:  5.2 \n";
        let s = Stanza::parse(text).unwrap();
        for (name, want) in [
            ("package", "bash"),
            ("VERSION", "5.2"),
            ("Empty", ""),
            ("Missing", ""),
            ("Description", "shell\n Bourne\n .\n Again: yes"),
        ] {
            assert_eq!(s.get(name), want, "{name}");
        }
        assert_eq!(
            s.to_string(),
            "Package: bash\nDescription: shell\n Bourne\n .\n Again: yes\nEmpty:\nVersion: 5.2\n"
        );
        assert_eq!(Stanza::parse(&s.to_string()).unwrap(), s);
        for bad in ["no colon", " continued\nA: b", ": value"] {
            assert!(Stanza::parse(bad).is_err(), "{bad:?} is valid");
        }
    }

    #[test]
    fn splits_stanzas() {
        for text in [
            "A: 1\n\nA: 2\nB: 3\n",
            "\n\n\nA: 1\n\n\n\nA: 2\nB: 3",
            "A: 1\r\n\r\nA: 2\r\nB: 3\r\n",
            "A: 1\n \t\nA: 2\nB: 3\n\n",
        ] {
            let got: Vec<String> = stanzas(text)
                .map(|s| {
                    let s = Stanza::parse(s).unwrap();
                    format!("{}{}", s.get("A"), s.get("B"))
                })
                .collect();
            assert_eq!(got, ["1", "23"], "{text:?}");
        }
        assert_eq!(stanzas("").count(), 0);
        assert_eq!(stanzas("\n\n").count(), 0);
    }

    #[test]
    fn relations() {
        let clauses = parse_clauses(
            "libc6 (>= 2.36), debconf(>=0.5) | debconf-2.0,\n python3:any [amd64 !arm64] <!nocheck>, a (= 1:2-3~x),",
        )
        .unwrap();
        assert_eq!(clauses[0].to_string(), "libc6 (>= 2.36)");
        assert_eq!(clauses[1].to_string(), "debconf (>= 0.5) | debconf-2.0");
        let r = &clauses[2].0[0];
        assert_eq!((r.name.as_str(), r.qualifier.as_str()), ("python3", "any"));
        assert_eq!(r.archs, ["amd64", "!arm64"]);
        let c = &clauses[3].0[0].constraint;
        assert_eq!((c.op, c.version.as_str()), ("=", "1:2-3~x"));
        assert!(c.allows("1:2-3~x") && !c.allows("1:2-3"));
        assert!(Constraint::default().allows("1"));
        // The old spellings mean "or equal".
        assert_eq!(Relation::parse("a (< 1)").unwrap().constraint.op, "<=");
        assert_eq!(Relation::parse("a (> 1)").unwrap().constraint.op, ">=");
        for bad in [
            "a (1)",
            "a (>= )",
            "a (>= 1",
            "a (== 1)",
            "a b",
            "(>= 1)",
            "a (>= 1) x",
            "a (>= x y)",
        ] {
            assert!(parse_clauses(bad).is_err(), "{bad:?} is valid");
        }
        assert!(parse_clauses(" ").unwrap().is_empty());
    }

    #[test]
    fn applies_to() {
        for (raw, want) in [
            ("a", true),
            ("a [amd64]", true),
            ("a [arm64 amd64]", true),
            ("a [arm64]", false),
            ("a [!amd64]", false),
            ("a [!arm64]", true),
            ("a [linux-any]", true),
            ("a [any]", true),
        ] {
            assert_eq!(
                Relation::parse(raw).unwrap().applies_to("amd64"),
                want,
                "{raw}"
            );
        }
    }
}
