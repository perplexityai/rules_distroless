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
