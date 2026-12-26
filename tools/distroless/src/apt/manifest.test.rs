use super::*;
use crate::testutil::want_error;

const YAML: &str = "sources:\n- urls: ['mirror+https://example.com/debian/']\n  suites: [stable]\n  components: [main]\n  architectures: [amd64]\n  gpg_keys: [key.asc]\npackages:\n- bash\n- {name: 'dash (>= 1)', suites: [stable]}\n";
const JSON: &str = r#"{"sources": [{"urls": ["https://example.com/debian"], "suites": ["stable"], "components": ["main"], "architectures": ["amd64"], "gpg_keys": ["key.asc"]}], "packages": ["bash", {"name": "dash (>= 1)", "suites": ["stable"]}]}"#;

#[test]
fn parses() {
    // JSON with a comment is YAML.
    for text in [YAML, JSON, &format!("{JSON} # comment")] {
        let m = Manifest::parse(text.as_bytes()).unwrap();
        assert_eq!(m.sources[0].urls, ["https://example.com/debian"]);
        assert_eq!(m.packages[0].name, "bash");
        assert_eq!(m.packages[1].relation.to_string(), "dash (>= 1)");
        assert_eq!(m.packages[1].suites, ["stable"]);
        assert!(m.strict_dependencies && m.packages.iter().all(|p| p.include_transitive));
    }
}

#[test]
fn errors() {
    let sources = YAML.split("packages:").next().unwrap();
    for (old, new, want) in [
        (
            "gpg_keys: [key.asc]",
            "",
            "signature verification is required by default",
        ),
        ("gpg_keys:", "gpg_key:", "field gpg_key not found"),
        (
            "name: 'dash",
            "typo: 'dash",
            "line 9: field typo not found in package",
        ),
        ("https://", "ftp://", "does not start with"),
        ("example.com", "u:secret@example.com:x", "invalid port"),
        (
            "suites: [stable]",
            "suites: ['./']",
            "flat repositories are not supported",
        ),
        ("suites: [stable]", "suites: [../x]", "invalid suite"),
        ("suites: [stable]", "suites: stable", "into a list"),
        (
            "components: [main]",
            "components: []",
            "flat repositories are not supported",
        ),
        (
            "components: [main]",
            "components: [../x]",
            "invalid component",
        ),
        (
            "architectures: [amd64]",
            "architectures: [all]",
            "invalid architecture",
        ),
        (
            "architectures: [amd64]",
            "architectures: []",
            "it needs urls, suites and architectures",
        ),
        ("- bash", "- bash (", "bash"),
        (
            "- bash",
            "- {name: 'bash:amd64', architectures: [arm64]}",
            "architecture twice",
        ),
        (
            "packages:",
            "layers: [{name: a b}]\npackages:",
            "invalid layer name",
        ),
        (
            "packages:",
            "layers: [{name: a}, {name: a}]\npackages:",
            "two layers",
        ),
        (
            "packages:",
            "layers: [{name: a, packages: [x]}, {name: b, packages: [x]}]\npackages:",
            r#"in the layers "a" and "b""#,
        ),
        (
            "packages:",
            "overrides: [{package: a}]\npackages:",
            "needs a package and a version",
        ),
        (
            "packages:",
            "overrides: [{package: a, version: '1', urls: [x]}]\npackages:",
            "needs the SHA256",
        ),
        (
            "packages:",
            "overrides: [{package: a, version: '1', sha256: x}]\npackages:",
            "no URLs",
        ),
        (YAML, "packages: [a]", "no sources"),
        (YAML, "", "no sources"),
        (YAML, "text", "into a manifest"),
        (YAML, sources, "no packages"),
        (
            YAML,
            &JSON.replace("\"gpg_keys\"", "\"keys\""),
            "field keys not found",
        ),
    ] {
        assert!(YAML.contains(old), "{old}");
        let result = Manifest::parse(YAML.replacen(old, new, 1).as_bytes());
        if let Err(e) = &result {
            assert!(!e.to_string().contains("secret"), "{e}");
        }
        want_error(result, want);
    }
    want_error(Manifest::parse(b"a: \xff"), "not valid UTF-8");
}

#[test]
fn immutable() {
    for (urls, reproducible, want) in [
        (
            &["https://snapshot.debian.org/archive/debian/20240210T223313Z"][..],
            false,
            true,
        ),
        (
            &[
                "https://snapshot.ubuntu.com/ubuntu/20240301T030400Z",
                "https://archive.ubuntu.com/ubuntu",
            ],
            false,
            false,
        ),
        (&["https://deb.debian.org/debian"], false, false),
        (&["https://deb.debian.org/debian"], true, true),
    ] {
        let source = Source {
            urls: urls.iter().map(|&u| u.into()).collect(),
            reproducible,
            ..Source::default()
        };
        assert_eq!(source.immutable(), want, "{urls:?}");
    }
}
