use super::*;
use crate::testutil::{TempDir, want_error};

fn package(name: &str, arch: &str, sha256: &str, control: &str) -> Package {
    Package {
        name: name.into(),
        version: "1".into(),
        architecture: arch.into(),
        sha256: sha256.into(),
        control: control.into(),
        ..Package::default()
    }
}

#[test]
fn round_trip() {
    let l = Lockfile {
        version: VERSION,
        kind: KIND.into(),
        packages: BTreeMap::from([
            (
                "s/b:amd64=1".into(),
                package("b", "amd64", "", "Depends: a (<< 2)\n"),
            ),
            ("s/a:amd64=1".into(), package("a", "amd64", "", "")),
        ]),
        ..Lockfile::default()
    };
    let data = l.marshal();
    assert!(data.contains("(<< 2)"));
    assert!(data.find("s/a:").unwrap() < data.find("s/b:").unwrap());
    let dir = TempDir::new();
    let again = Lockfile::load(&dir.write("lock.json", &data)).unwrap();
    assert_eq!(again, l);
    assert_eq!(again.marshal(), data);
}

#[test]
fn load_errors() {
    let dir = TempDir::new();
    for (data, want) in [
        // The Starlark extension also writes version 2.
        (r#"{"version": 2, "packages": {}}"#, "create it again"),
        (
            r#"{"version": 1, "kind": "distroless-lock"}"#,
            "create it again",
        ),
        ("[1]", "lock.json"),
    ] {
        want_error(Lockfile::load(&dir.write("lock.json", data)), want);
    }
    assert!(Lockfile::load("does-not-exist").unwrap_err().not_found);
}

#[test]
fn lookup() {
    let l = Lockfile {
        packages: BTreeMap::from([
            ("one/a:amd64=1".into(), package("a", "amd64", "1", "c")),
            ("two/a:amd64=1".into(), package("a", "amd64", "2", "")),
            ("one/b:amd64=1".into(), package("b", "amd64", "3", "")),
            ("one/b:arm64=1".into(), package("b", "arm64", "3", "")),
        ]),
        ..Lockfile::default()
    };
    for (id, name, version, arch, want) in [
        ("one/a:amd64=1", "a", "1", "amd64", Ok("1")),
        ("two/a:amd64=1", "", "", "", Ok("2")),
        ("", "b", "1", "all", Ok("3")),
        ("", "b", "1", "arm64", Ok("3")),
        ("", "a", "1", "amd64", Err("different files")),
        ("", "b", "2", "amd64", Err("no package b 2 for amd64")),
        ("", "b", "1", "s390x", Err("no package")),
        ("", "", "", "", Err("no name")),
        ("x", "", "", "", Err(r#"no package "x""#)),
        ("one/a:amd64=1", "b", "1", "amd64", Err("it should be")),
    ] {
        match (l.lookup(id, name, version, arch), want) {
            (Ok((_, sum)), Ok(want)) => assert_eq!(sum, want),
            (got, Err(want)) => want_error(got, want),
            (got, want) => panic!("{id} {name}: got {got:?}, want {want:?}"),
        }
    }
}
