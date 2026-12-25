//! Reads and writes the lockfile.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::bail;
use crate::util::{Error, Result, quote, read_file};

/// The version of the schema.
pub const VERSION: i64 = 2;
/// Tells the schema apart from that of the lockfiles that the Starlark extension
/// writes, which have version 2 too.
pub const KIND: &str = "distroless-lock";
/// The layer that has all packages that no layer of the manifest has.
pub const DEFAULT_LAYER: &str = "default";

/// The result of `apt-lock`.
#[derive(Serialize, Deserialize, Default, Debug, PartialEq)]
#[serde(default)]
pub struct Lockfile {
    #[serde(deserialize_with = "or_default")]
    pub version: i64,
    #[serde(deserialize_with = "or_default")]
    pub kind: String,
    /// The hash of the manifest that the lockfile is for.
    #[serde(deserialize_with = "or_default")]
    pub manifest_sha256: String,
    #[serde(deserialize_with = "or_default")]
    pub mergedusr: bool,
    #[serde(deserialize_with = "or_default")]
    pub sources: Vec<Source>,
    /// The IDs of the packages in the manifest, by architecture.
    #[serde(deserialize_with = "or_default")]
    pub requested: BTreeMap<String, Vec<String>>,
    #[serde(deserialize_with = "or_default")]
    pub packages: BTreeMap<String, Package>,
    /// Every package exactly once for its architecture.
    #[serde(deserialize_with = "or_default")]
    pub layers: Vec<Layer>,
}

/// A suite of a repository.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Source {
    #[serde(deserialize_with = "or_default")]
    pub urls: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub suite: String,
    #[serde(deserialize_with = "or_default")]
    pub components: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub architectures: Vec<String>,
    /// The verified files, if the content of the source never changes.
    #[serde(deserialize_with = "or_default", skip_serializing_if = "Vec::is_empty")]
    pub indices: Vec<File>,
}

/// A file of a source.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct File {
    #[serde(deserialize_with = "or_default")]
    pub path: String,
    #[serde(deserialize_with = "or_default")]
    pub sha256: String,
    #[serde(deserialize_with = "or_default")]
    pub size: i64,
}

/// A package for one architecture. Its ID is suite/name:arch=version.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Package {
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    #[serde(deserialize_with = "or_default")]
    pub version: String,
    #[serde(deserialize_with = "or_default")]
    pub suite: String,
    /// The architecture that the package is installed for. The control data can have
    /// `all` instead.
    #[serde(deserialize_with = "or_default")]
    pub architecture: String,
    #[serde(deserialize_with = "or_default")]
    pub urls: Vec<String>,
    #[serde(deserialize_with = "or_default")]
    pub sha256: String,
    #[serde(deserialize_with = "or_default", skip_serializing_if = "is_default")]
    pub size: i64,
    /// Whether the manifest overrides the package.
    #[serde(rename = "override")]
    #[serde(deserialize_with = "or_default", skip_serializing_if = "is_default")]
    pub overridden: bool,
    /// The control file, for dpkg/status.
    #[serde(deserialize_with = "or_default")]
    pub control: String,
    /// The IDs of the direct dependencies.
    #[serde(deserialize_with = "or_default")]
    pub depends_on: Vec<String>,
}

/// A part of the packages.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Layer {
    #[serde(deserialize_with = "or_default")]
    pub name: String,
    /// The IDs, by architecture.
    #[serde(deserialize_with = "or_default")]
    pub packages: BTreeMap<String, Vec<String>>,
}

fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Reads null as an absent value.
fn or_default<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(
    d: D,
) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

impl Lockfile {
    /// Returns the canonical form of the lockfile.
    pub fn marshal(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("a lockfile is always valid JSON");
        text.push('\n');
        // JavaScript does not allow these characters in strings.
        text.replace('\u{2028}', "\\u2028")
            .replace('\u{2029}', "\\u2029")
    }

    pub fn load(name: &str) -> Result<Lockfile> {
        let data = read_file(name)?;
        let l: Lockfile =
            serde_json::from_slice(&data).map_err(|e| Error::new(format!("{name}: {e}")))?;
        if l.version != VERSION || l.kind != KIND {
            bail!("{name} is not a lockfile of `distroless-tool apt-lock`; create it again");
        }
        Ok(l)
    }

    /// Finds a package by its ID, or by the fields of its control file. Returns the
    /// control file and the SHA256 of the package.
    pub fn lookup(&self, id: &str, name: &str, version: &str, arch: &str) -> Result<(&str, &str)> {
        if !id.is_empty() {
            let Some(p) = self.packages.get(id) else {
                bail!("the lockfile has no package {}", quote(id));
            };
            if !name.is_empty() && (p.name != name || p.version != version) {
                bail!("the file is {name} {version}, but it should be {id}");
            }
            return Ok((&p.control, &p.sha256));
        }
        if name.is_empty() {
            bail!("the package has no name");
        }
        let mut found: Option<&Package> = None;
        for p in self.packages.values() {
            if p.name != name || p.version != version || arch != "all" && p.architecture != arch {
                continue;
            }
            if found.is_some_and(|f| f.sha256 != p.sha256) {
                bail!(
                    "the lockfile has different files for {name} {version}, so the input needs the ID of its package"
                );
            }
            found = Some(p);
        }
        match found {
            Some(p) => Ok((&p.control, &p.sha256)),
            None => bail!("the lockfile has no package {name} {version} for {arch}"),
        }
    }
}

#[cfg(test)]
mod tests {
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
}
