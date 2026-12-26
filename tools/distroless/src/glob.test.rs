use super::*;

#[test]
fn matches() {
    for (pattern, path, matches, tree) in [
        ("usr/bin/bash", "usr/bin/bash", true, true),
        ("/usr/bin/bash", "usr/bin/bash", true, true),
        ("./usr/bin/bash", "usr/bin/bash", true, true),
        ("usr/bin", "usr/bin/bash", false, true),
        ("usr/bin/", "usr/bin/bash", false, true),
        ("usr/bi", "usr/bin/bash", false, false),
        ("usr/*", "usr/bin", true, true),
        ("usr/*", "usr/bin/bash", false, true),
        ("usr/*/bash", "usr/bin/bash", true, true),
        ("usr/**", "usr/bin/bash", true, true),
        ("**/bash", "usr/bin/bash", true, true),
        ("**/bash", "bash", true, true),
        ("usr/**/bash", "usr/bash", true, true),
        ("usr/**/bash", "usr/a/b/bash", true, true),
        ("usr/ba?h", "usr/bash", true, true),
        ("usr/ba?h", "usr/ba/h", false, false),
        ("usr/ba[rs]h", "usr/bash", true, true),
        ("usr/ba[a-s]h", "usr/bash", true, true),
        ("usr/ba[a-r]h", "usr/bash", false, false),
        ("usr/ba[!rs]h", "usr/bash", false, false),
        ("usr/ba[!r]h", "usr/ba/h", false, false),
        ("*.so", "libc.so", true, true),
        ("*.so", "libcxso", false, false),
        ("lib+(x)", "lib+(x)", true, true),
        // Operators of the regular expressions have no meaning in a class.
        ("[a&&b]", "&", true, true),
        ("[a[b]", "[", true, true),
        (r"\*", "*", true, true),
        (r"\*", "a", false, false),
    ] {
        let set = Set::compile(&["does/not/match", pattern]).unwrap();
        assert_eq!(set.matches(path.as_bytes()), matches, "{pattern} {path}");
        assert_eq!(
            set.matches_tree(path.as_bytes()),
            tree,
            "tree {pattern} {path}"
        );
    }
    assert!(!Set::default().matches(b"a"));
    assert!(!Set::default().matches_tree(b"a"));
    assert!(Set::compile(&["a?"]).unwrap().matches(b"a\xff"));
}

#[test]
fn invalid() {
    for p in ["", "/", "a[b", "a[]", "[^]", "[z-a]"] {
        assert!(Set::compile(&[p]).is_err(), "{p:?} is valid");
    }
}
