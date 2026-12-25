//! Reads YAML and JSON into a tree that keeps the text of scalars, so that the version
//! `1.10` does not become the number 1.1.

use std::collections::HashMap;
use std::rc::Rc;

use serde_json::Value;
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

use crate::util::{Error, Result, quote};
use crate::{bail, err};

#[derive(Debug)]
enum Kind {
    Null,
    /// The text, and whether it can be something other than a string.
    Scalar(String, bool),
    /// A number or a bool of JSON, which is never a string.
    Literal(String),
    List(Vec<Rc<Node>>),
    Map(Vec<(Rc<Node>, Rc<Node>)>),
}

#[derive(Debug)]
pub struct Node {
    /// 0 for JSON.
    line: usize,
    kind: Kind,
}

/// The value of a field that does not exist.
const NULL: &Node = &Node {
    line: 0,
    kind: Kind::Null,
};

impl Node {
    /// Parses the first document.
    pub fn parse_yaml(text: &str) -> Result<Rc<Node>> {
        let mut builder = Builder::default();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        Parser::new_from_str(text)
            .load(&mut builder, false)
            .map_err(|e| err!("yaml: line {}: {}", e.marker().line(), e.info()))?;
        if let Some(e) = builder.error {
            return Err(e);
        }
        let null = || {
            Rc::new(Node {
                line: 1,
                kind: Kind::Null,
            })
        };
        Ok(builder.root.unwrap_or_else(null))
    }

    pub fn from_json(value: Value) -> Rc<Node> {
        let kind = match value {
            Value::Null => Kind::Null,
            Value::Bool(b) => Kind::Literal(b.to_string()),
            Value::Number(n) => Kind::Literal(n.to_string()),
            Value::String(s) => Kind::Scalar(s, false),
            Value::Array(items) => Kind::List(items.into_iter().map(Node::from_json).collect()),
            Value::Object(map) => Kind::Map(
                map.into_iter()
                    .map(|(key, value)| {
                        (Node::from_json(Value::String(key)), Node::from_json(value))
                    })
                    .collect(),
            ),
        };
        Rc::new(Node { line: 0, kind })
    }

    fn error(&self, msg: impl std::fmt::Display) -> Error {
        match self.line {
            0 => err!("{msg}"),
            line => err!("line {line}: {msg}"),
        }
    }

    fn mismatch(&self, want: &str) -> Error {
        let what = match &self.kind {
            Kind::Null => "null".into(),
            Kind::Scalar(text, _) | Kind::Literal(text) => quote(text),
            Kind::List(_) => "a list".into(),
            Kind::Map(_) => "a map".into(),
        };
        self.error(format!("cannot unmarshal {what} into {want}"))
    }

    fn is_null(&self) -> bool {
        matches!(self.kind, Kind::Null)
    }

    pub fn is_scalar(&self) -> bool {
        matches!(self.kind, Kind::Scalar(..))
    }

    /// Returns the values of a map in the order of the names. It is an error if the map
    /// has others.
    pub fn fields<const N: usize>(&self, what: &str, names: [&str; N]) -> Result<[&Node; N]> {
        let mut found = [None; N];
        self.collect(what, &names, &mut found)?;
        Ok(found.map(|node| node.unwrap_or(NULL)))
    }

    fn collect<'a>(
        &'a self,
        what: &str,
        names: &[&str],
        found: &mut [Option<&'a Node>],
    ) -> Result<()> {
        let pairs: &[(Rc<Node>, Rc<Node>)] = match &self.kind {
            Kind::Null => &[],
            Kind::Map(pairs) => pairs,
            _ => return Err(self.mismatch(&format!("a {what}"))),
        };
        let mut merged = Vec::new();
        let mut seen: Vec<Option<usize>> = vec![None; names.len()];
        for (key, value) in pairs {
            let name = match &key.kind {
                Kind::Scalar(name, plain) => {
                    if *plain && name == "<<" {
                        merged.push(value);
                        continue;
                    }
                    name
                }
                _ => return Err(key.mismatch("the name of a field")),
            };
            let json = self.line == 0;
            let matches = |n: &&str| *n == name || json && n.eq_ignore_ascii_case(name);
            let Some(i) = names.iter().position(matches) else {
                return Err(key.error(format!("field {name} not found in {what}")));
            };
            if let (Some(line), false) = (seen[i], json) {
                return Err(key.error(format!(
                    "mapping key {} already defined at line {line}",
                    quote(name)
                )));
            }
            seen[i] = Some(key.line);
            found[i] = Some(value);
        }
        // The fields of the map itself win over those that it merges.
        for value in merged {
            let maps = match &value.kind {
                Kind::List(items) => items.iter().map(Rc::as_ref).collect(),
                _ => vec![value.as_ref()],
            };
            for map in maps {
                if !matches!(map.kind, Kind::Map(_)) {
                    return Err(
                        map.error("map merge requires map or sequence of maps as the value")
                    );
                }
                let mut inner = vec![None; names.len()];
                map.collect(what, names, &mut inner)?;
                for (old, new) in found.iter_mut().zip(inner) {
                    *old = old.or(new);
                }
            }
        }
        Ok(())
    }

    /// Decodes the items of a list.
    pub fn list<T>(&self, decode: impl Fn(&Node) -> Result<T>) -> Result<Vec<T>> {
        match &self.kind {
            Kind::Null => Ok(Vec::new()),
            Kind::List(items) => items
                .iter()
                .filter(|n| !n.is_null())
                .map(|n| decode(n))
                .collect(),
            _ => Err(self.mismatch("a list")),
        }
    }

    pub fn string(&self) -> Result<String> {
        match &self.kind {
            Kind::Null => Ok(String::new()),
            Kind::Scalar(text, _) => Ok(text.clone()),
            _ => Err(self.mismatch("a string")),
        }
    }

    pub fn strings(&self) -> Result<Vec<String>> {
        self.list(Node::string)
    }

    pub fn bool(&self, default: bool) -> Result<bool> {
        match &self.kind {
            Kind::Null => Ok(default),
            Kind::Literal(text) if text == "true" => Ok(true),
            Kind::Literal(text) if text == "false" => Ok(false),
            // The other words are from YAML 1.1.
            Kind::Scalar(text, _) if self.line > 0 => match text.as_str() {
                "true" | "True" | "TRUE" | "y" | "Y" | "yes" | "Yes" | "YES" | "on" | "On"
                | "ON" => Ok(true),
                "false" | "False" | "FALSE" | "n" | "N" | "no" | "No" | "NO" | "off" | "Off"
                | "OFF" => Ok(false),
                _ => Err(self.mismatch("a bool")),
            },
            _ => Err(self.mismatch("a bool")),
        }
    }

    pub fn int(&self) -> Result<i64> {
        let value = match &self.kind {
            Kind::Null => Some(0),
            Kind::Literal(text) => text.parse().ok(),
            Kind::Scalar(text, true) => {
                let text = text.replace('_', "");
                let radix = |prefix, radix| {
                    text.strip_prefix(prefix)
                        .and_then(|digits| i64::from_str_radix(digits, radix).ok())
                };
                text.parse()
                    .ok()
                    .or_else(|| radix("0x", 16))
                    .or_else(|| radix("0o", 8))
                    .or_else(|| radix("0b", 2))
            }
            _ => None,
        };
        value.ok_or_else(|| self.mismatch("an integer"))
    }
}

/// Makes the tree from the events of the parser.
#[derive(Default)]
struct Builder {
    root: Option<Rc<Node>>,
    /// The lists and maps that are not complete, with their anchors. The items of a map
    /// are its keys and values.
    open: Vec<(usize, usize, bool, Vec<Rc<Node>>)>,
    anchors: HashMap<usize, Rc<Node>>,
    error: Option<Error>,
}

impl Builder {
    fn add(&mut self, node: Rc<Node>, anchor: usize) {
        if anchor > 0 {
            self.anchors.insert(anchor, node.clone());
        }
        match self.open.last_mut() {
            Some((.., items)) => items.push(node),
            None => self.root = Some(node),
        }
    }

    fn event(&mut self, event: Event, line: usize) -> Result<()> {
        match event {
            Event::Scalar(text, style, anchor, tag) => {
                let is_string =
                    |tag: &Tag| tag.handle == "tag:yaml.org,2002:" && tag.suffix == "str";
                let plain = style == TScalarStyle::Plain && !tag.as_ref().is_some_and(is_string);
                let kind = if plain && ["", "~", "null", "Null", "NULL"].contains(&text.as_str()) {
                    Kind::Null
                } else {
                    Kind::Scalar(text, plain)
                };
                self.add(Rc::new(Node { line, kind }), anchor);
            }
            Event::Alias(id) => {
                let Some(node) = self.anchors.get(&id) else {
                    bail!("line {line}: an anchor contains itself");
                };
                let node = node.clone();
                self.add(node, 0);
            }
            Event::SequenceStart(anchor, _) => self.open.push((line, anchor, false, Vec::new())),
            Event::MappingStart(anchor, _) => self.open.push((line, anchor, true, Vec::new())),
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some((line, anchor, is_map, items)) = self.open.pop() {
                    let kind = if is_map {
                        let mut items = items.into_iter();
                        Kind::Map(std::iter::from_fn(|| items.next().zip(items.next())).collect())
                    } else {
                        Kind::List(items)
                    };
                    self.add(Rc::new(Node { line, kind }), anchor);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, event: Event, mark: Marker) {
        if self.error.is_none() {
            self.error = self.event(event, mark.line()).err();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::want_error;

    #[test]
    fn scalars() {
        let text = "a: 1.10\nb: 0123\nc: ~\nd: 'null'\ne: yes\nf: 0x10\ng: !!str 5\nh: [x, null, 'y']\ni: |\n  text\n";
        let node = Node::parse_yaml(text).unwrap();
        let [a, b, c, d, e, f, g, h, i] = node
            .fields("test", ["a", "b", "c", "d", "e", "f", "g", "h", "i"])
            .unwrap();
        for (node, want) in [
            (a, "1.10"),
            (b, "0123"),
            (c, ""),
            (d, "null"),
            (e, "yes"),
            (g, "5"),
            (i, "text\n"),
        ] {
            assert_eq!(node.string().unwrap(), want);
        }
        assert!(e.bool(false).unwrap() && c.bool(true).unwrap());
        assert_eq!(f.int().unwrap(), 16);
        assert_eq!(h.strings().unwrap(), ["x", "y"]);
        want_error(g.int(), "line 7: cannot unmarshal \"5\" into an integer");
        want_error(a.bool(false), "into a bool");
        want_error(a.strings(), "into a list");
        want_error(h.string(), "cannot unmarshal a list into a string");
    }

    #[test]
    fn anchors_and_merges() {
        let text = "x: &x {a: 1, b: 2}\ny: {<<: *x, b: 3}\nz: {<<: [{a: 4}, *x]}\nw: *x\n";
        let node = Node::parse_yaml(text).unwrap();
        for (value, want) in node.fields("test", ["x", "y", "z", "w"]).unwrap()[1..]
            .iter()
            .zip([[1, 3], [4, 2], [1, 2]])
        {
            let [a, b] = value.fields("item", ["a", "b"]).unwrap();
            assert_eq!([a.int().unwrap(), b.int().unwrap()], want);
        }
        want_error(Node::parse_yaml("a: &a [*a]"), "anchor contains itself");
        want_error(Node::parse_yaml("a: *a"), "yaml: line 1");
        want_error(Node::parse_yaml("a: [1"), "yaml: line");
    }

    #[test]
    fn duplicate_fields() {
        let node = Node::parse_yaml("a: 1\nb: 1\na: 2\n").unwrap();
        want_error(
            node.fields("test", ["a", "b"]),
            "line 3: mapping key \"a\" already defined at line 1",
        );
    }

    #[test]
    fn json_types() {
        let node = Node::from_json(serde_json::json!({"A": 1, "b": "true"}));
        let [a, b] = node.fields("test", ["a", "b"]).unwrap();
        assert_eq!(a.int().unwrap(), 1);
        want_error(a.string(), "into a string");
        want_error(b.bool(false), "into a bool");
        want_error(b.int(), "into an integer");
    }
}
