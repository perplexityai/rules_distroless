//! The manifest that describes the packages to lock.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::fetch::{Url, redact};
use super::yaml::Node;
use crate::control::Relation;
use crate::util::{Context, Result, quote, read_file};
use crate::{bail, err};

#[derive(Debug, Default)]
pub struct Manifest {
    pub sources: Vec<Source>,
    pub packages: Vec<Request>,
    pub layers: Vec<Layer>,
    /// Replace the files of packages.
    pub overrides: Vec<Override>,
    /// Not used by the solver. The lockfile has it for the build.
    pub mergedusr: bool,
    /// Makes unmet dependencies an error, which is the default.
    pub strict_dependencies: bool,
    /// Makes Conflicts and Breaks between packages a warning.
    pub allow_conflicts: bool,
}

/// A Debian repository.
#[derive(Clone, Debug, Default)]
pub struct Source {
    /// The main server is first, and then its mirrors.
    pub urls: Vec<String>,
    pub suites: Vec<String>,
    pub components: Vec<String>,
    pub architectures: Vec<String>,
    /// Paths of keyrings, relative to the manifest.
    pub gpg_keys: Vec<String>,
    pub allow_unsigned: bool,
    /// Whether the content of the URLs never changes.
    pub reproducible: bool,
}

/// A package to install.
#[derive(Debug, Default)]
pub struct Request {
    /// Can have an architecture and a version, e.g. `bash:amd64 (>= 5)`.
    pub name: String,
    /// The only suites to use for the package and its dependencies.
    pub suites: Vec<String>,
    /// All that have the package, if it is empty.
    pub architectures: Vec<String>,
    /// Whether to add the dependencies, which is the default.
    pub include_transitive: bool,
    /// The parsed name.
    pub relation: Relation,
}

/// A named part of the packages.
#[derive(Debug, Default)]
pub struct Layer {
    pub name: String,
    pub packages: Vec<String>,
}

/// Replaces the file of one version of a package.
#[derive(Debug, Default)]
pub struct Override {
    pub package: String,
    pub version: String,
    /// All, if it is empty.
    pub architectures: Vec<String>,
    /// The new file. Without it, the lockfile only marks the package, so that the build
    /// can replace it.
    pub urls: Vec<String>,
    pub sha256: String,
    pub size: i64,
    /// Whether it is fine if the package is not installed.
    pub optional: bool,
}

// Names become parts of URLs and IDs. A suite can have slashes, e.g. stable/updates.
pub static NAME: LazyLock<Regex> = LazyLock::new(|| pattern(r"^[A-Za-z0-9][A-Za-z0-9.+~_-]*\z"));
static SUITE: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"^[A-Za-z0-9][A-Za-z0-9.+~_-]*(/[A-Za-z0-9][A-Za-z0-9.+~_-]*)*\z"));

fn pattern(text: &str) -> Regex {
    Regex::new(text).expect("the pattern is valid")
}

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Manifest {
    /// Reads a JSON or YAML file. Returns its content too.
    pub fn load(name: &str) -> Result<(Manifest, Vec<u8>)> {
        let data = read_file(name)?;
        let m = Manifest::parse(&data).context(name)?;
        Ok((m, data))
    }

    pub fn parse(data: &[u8]) -> Result<Manifest> {
        let json = match data.trim_ascii_start().first() {
            Some(b'{') => serde_json::from_slice(data).ok(),
            _ => None,
        };
        let node = match json {
            Some(value) => Node::from_json(value),
            None => Node::parse_yaml(
                std::str::from_utf8(data).map_err(|_| err!("yaml: the text is not valid UTF-8"))?,
            )?,
        };
        let mut m = Manifest::decode(&node)?;
        m.validate()?;
        Ok(m)
    }

    fn decode(node: &Node) -> Result<Manifest> {
        let [
            sources,
            packages,
            layers,
            overrides,
            mergedusr,
            strict,
            conflicts,
        ] = node.fields(
            "manifest",
            [
                "sources",
                "packages",
                "layers",
                "overrides",
                "mergedusr",
                "strict_dependencies",
                "allow_conflicts",
            ],
        )?;
        Ok(Manifest {
            sources: sources.list(Source::decode)?,
            packages: packages.list(Request::decode)?,
            layers: layers.list(Layer::decode)?,
            overrides: overrides.list(Override::decode)?,
            mergedusr: mergedusr.bool(false)?,
            strict_dependencies: strict.bool(true)?,
            allow_conflicts: conflicts.bool(false)?,
        })
    }

    fn validate(&mut self) -> Result<()> {
        if self.sources.is_empty() {
            bail!("the manifest has no sources");
        }
        if self.packages.is_empty() {
            bail!("the manifest has no packages");
        }
        for (i, source) in self.sources.iter_mut().enumerate() {
            source
                .validate()
                .with_context(|| format!("source {}", i + 1))?;
        }
        for r in &mut self.packages {
            r.relation =
                Relation::parse(&r.name).with_context(|| format!("package {}", quote(&r.name)))?;
            let q = &r.relation.qualifier;
            if !["", "any", "native"].contains(&q.as_str()) {
                if !r.architectures.is_empty() {
                    bail!("package {} has an architecture twice", quote(&r.name));
                }
                r.architectures = vec![q.clone()];
            }
        }
        let mut layers = HashSet::new();
        let mut assigned = HashMap::new();
        for l in &self.layers {
            if !NAME.is_match(&l.name) {
                bail!("invalid layer name {}", quote(&l.name));
            }
            if !layers.insert(&l.name) {
                bail!("there are two layers with the name {}", quote(&l.name));
            }
            for p in &l.packages {
                if let Some(other) = assigned.insert(p, &l.name) {
                    bail!(
                        "package {} is in the layers {} and {}",
                        quote(p),
                        quote(other),
                        quote(&l.name)
                    );
                }
            }
        }
        for o in &self.overrides {
            if o.package.is_empty() || o.version.is_empty() {
                bail!("an override needs a package and a version");
            }
            if !o.urls.is_empty() && !is_sha256(&o.sha256) {
                bail!("the override of {} needs the SHA256 of its file", o.package);
            }
            if o.urls.is_empty() && !o.sha256.is_empty() {
                bail!("the override of {} has a SHA256, but no URLs", o.package);
            }
        }
        Ok(())
    }
}

impl Source {
    fn decode(node: &Node) -> Result<Source> {
        let [
            urls,
            suites,
            components,
            architectures,
            gpg_keys,
            unsigned,
            reproducible,
        ] = node.fields(
            "source",
            [
                "urls",
                "suites",
                "components",
                "architectures",
                "gpg_keys",
                "allow_unsigned",
                "reproducible",
            ],
        )?;
        Ok(Source {
            urls: urls.strings()?,
            suites: suites.strings()?,
            components: components.strings()?,
            architectures: architectures.strings()?,
            gpg_keys: gpg_keys.strings()?,
            allow_unsigned: unsigned.bool(false)?,
            reproducible: reproducible.bool(false)?,
        })
    }

    fn validate(&mut self) -> Result<()> {
        if self.urls.is_empty() || self.suites.is_empty() || self.architectures.is_empty() {
            bail!("it needs urls, suites and architectures");
        }
        for raw in &mut self.urls {
            let url = raw.trim();
            let url = url
                .strip_prefix("mirror+")
                .unwrap_or(url)
                .trim_end_matches('/')
                .to_string();
            if !["https", "http", "file"].contains(&Url::parse(&url)?.scheme.as_str()) {
                bail!(
                    "the URL {} does not start with https://, http:// or file://",
                    quote(redact(&url))
                );
            }
            *raw = url;
        }
        for suite in &self.suites {
            if !SUITE.is_match(suite) {
                bail!(
                    "invalid suite {}; flat repositories are not supported",
                    quote(suite)
                );
            }
        }
        if self.components.is_empty() {
            bail!("it needs components; flat repositories are not supported");
        }
        for component in &self.components {
            if !SUITE.is_match(component) {
                bail!("invalid component {}", quote(component));
            }
        }
        for arch in &self.architectures {
            if !NAME.is_match(arch) || arch == "all" || arch == "any" {
                bail!("invalid architecture {}", quote(arch));
            }
        }
        if self.gpg_keys.is_empty() && !self.allow_unsigned {
            bail!(
                "{} has no gpg_keys, but signature verification is required by default. Add the keys of the repository, or set allow_unsigned to true",
                redact(&self.urls[0])
            );
        }
        Ok(())
    }

    /// Returns whether the content of the source never changes.
    pub fn immutable(&self) -> bool {
        const SNAPSHOTS: [&str; 3] = [
            "snapshot.debian.org",
            "snapshot-cloudflare.debian.org",
            "snapshot.ubuntu.com",
        ];
        self.reproducible
            || self
                .urls
                .iter()
                .all(|raw| Url::parse(raw).is_ok_and(|url| SNAPSHOTS.contains(&url.host.as_str())))
    }
}

impl Request {
    fn decode(node: &Node) -> Result<Request> {
        if node.is_scalar() {
            return Ok(Request {
                name: node.string()?,
                include_transitive: true,
                ..Request::default()
            });
        }
        let [name, suites, architectures, transitive] = node.fields(
            "package",
            ["name", "suites", "architectures", "include_transitive"],
        )?;
        Ok(Request {
            name: name.string()?,
            suites: suites.strings()?,
            architectures: architectures.strings()?,
            include_transitive: transitive.bool(true)?,
            relation: Relation::default(),
        })
    }
}

impl Layer {
    fn decode(node: &Node) -> Result<Layer> {
        let [name, packages] = node.fields("layer", ["name", "packages"])?;
        Ok(Layer {
            name: name.string()?,
            packages: packages.strings()?,
        })
    }
}

impl Override {
    fn decode(node: &Node) -> Result<Override> {
        let [
            package,
            version,
            architectures,
            urls,
            sha256,
            size,
            optional,
        ] = node.fields(
            "override",
            [
                "package",
                "version",
                "architectures",
                "urls",
                "sha256",
                "size",
                "optional",
            ],
        )?;
        Ok(Override {
            package: package.string()?,
            version: version.string()?,
            architectures: architectures.strings()?,
            urls: urls.strings()?,
            sha256: sha256.string()?,
            size: size.int()?,
            optional: optional.bool(false)?,
        })
    }
}

#[cfg(test)]
mod tests {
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
}
