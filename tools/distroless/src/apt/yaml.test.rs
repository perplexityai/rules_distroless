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
