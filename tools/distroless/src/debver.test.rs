use super::*;

#[test]
fn compares() {
    // Every version sorts before the next one.
    let lists: &[&[&str]] = &[
        &["~~", "~~a", "~", "", "a"], // From deb-version(7).
        &[
            "1.0~~",
            "1.0~~a",
            "1.0~",
            "1.0~beta1~svn1245",
            "1.0~beta1",
            "1.0",
            "1.0a",
            "1.0+b",
            "1.0.1",
        ],
        &[
            "1.0~rc1-1",
            "1.0-1~bpo1",
            "1.0-1",
            "1.0-1+b1",
            "1.0-1+deb12u1",
            "1.0-1.1",
            "1.0-2",
            "1.0-10",
        ],
        &["999", "1:0.1", "1:1", "2:0", "10:0"],
        &["1.2", "1.10", "1.100"],
        &["1.a", "1.b", "1.+", "1.."], // Letters sort before others.
        &["1.0A", "1.0Z", "1.0a", "1.0z"],
        &[
            "9",
            "99999999999999999999998",
            "99999999999999999999999",
            "100000000000000000000000",
        ],
        &["2.36-9+deb12u3", "2.36-9+deb12u10", "2.37-1"],
        &["1-1", "1-1-1", "1-2-1"],
        &[
            "7.88.1-10+deb12u4",
            "7.88.1-10+deb12u5~a",
            "7.88.1-10+deb12u5",
        ],
    ];
    for sorted in lists {
        for (i, a) in sorted.iter().enumerate() {
            for (j, b) in sorted.iter().enumerate() {
                assert_eq!(compare(a, b), i.cmp(&j), "{a} and {b}");
            }
        }
    }
    for (a, b) in [
        ("0:1", "1"),
        ("1.0", "1.00"),
        ("01", "1"),
        ("1", "1-0"),
        ("1.0-", "1.0"),
        ("00:1", "1"),
        ("1.", "1.0"),
    ] {
        assert_eq!(compare(a, b), Ordering::Equal, "{a} and {b}");
    }
}

#[test]
fn compares_like_dpkg() {
    // `dpkg --compare-versions` 1.22.22 says that the versions of a line are equal, and
    // lower than those of the next line.
    let sorted: &[&[&str]] = &[
        &["1~~"],
        &["1~"],
        &["1", "0:1", "01", "1-0"],
        &["1-1~a"],
        &["1-1"],
        &["1a1", "1a01"],
        &["1+b"],
        &["1.0-0~"],
        &["1.0", "1.00"],
        &["1.-1"],
        &["1.a"],
        &["1.+"],
        &["1:0"],
    ];
    for (i, same) in sorted.iter().enumerate() {
        for (j, others) in sorted.iter().enumerate() {
            for a in *same {
                for b in *others {
                    assert_eq!(satisfies(a, "<<", b), i < j, "{a} << {b}");
                    assert_eq!(satisfies(a, "=", b), i == j, "{a} = {b}");
                }
            }
        }
    }
}

#[test]
fn satisfies_operators() {
    for (op, less, same, greater) in [
        ("<<", true, false, false),
        ("<=", true, true, false),
        ("=", false, true, false),
        (">=", false, true, true),
        (">>", false, false, true),
        ("?", false, false, false),
    ] {
        assert_eq!(satisfies("1~", op, "1"), less, "1~ {op} 1");
        assert_eq!(satisfies("1", op, "1"), same, "1 {op} 1");
        assert_eq!(satisfies("1+", op, "1"), greater, "1+ {op} 1");
    }
}

#[test]
fn validates() {
    for v in ["1", "1:1.0-1", "1.0~rc1+dfsg-1-2", "1:2:3", "a"] {
        validate(v).unwrap();
    }
    for v in [
        "", ":1", "a:1", "-1:1", "1:", "1-", "1 2", "1/2", "1_2", "é",
    ] {
        assert!(validate(v).is_err(), "{v:?} is valid");
    }
}

#[test]
fn order_is_consistent() {
    // Every version of up to 4 characters from an alphabet with all of the classes.
    let mut versions = vec![String::new()];
    for _ in 0..4 {
        let longer: Vec<String> = versions
            .iter()
            .flat_map(|v| "0a~:-".chars().map(move |c| format!("{v}{c}")))
            .collect();
        versions.extend(longer);
        versions.sort();
        versions.dedup();
    }
    for a in &versions {
        assert_eq!(compare(a, a), Ordering::Equal);
        for b in &versions {
            assert_eq!(compare(a, b), compare(b, a).reverse(), "{a} and {b}");
        }
    }
}
