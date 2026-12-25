//! The packages of all suites.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::ops::Range;
use std::sync::Arc;

use super::manifest::{NAME, is_sha256};
use crate::control::{Relation, Stanza, parse_clauses, stanzas};
use crate::util::{Context, Result, quote};
use crate::{bail, debver};

/// One version of a package, for one architecture, in one suite.
pub struct Package {
    pub name: String,
    pub version: String,
    pub suite: String,
    /// The architecture that the package is installed for. Packages with
    /// `Architecture: all` are in the index once for each.
    pub arch: String,
    /// The position of its source in the manifest.
    pub source: usize,
    /// The position of its suite in the index.
    order: usize,
    priority: String,
    /// The stanza, as a part of the content of a file.
    text: (usize, Range<usize>),
}

impl Package {
    /// Identifies the package in the lockfile.
    pub fn id(&self) -> String {
        format!(
            "{}/{}:{}={}",
            self.suite, self.name, self.arch, self.version
        )
    }
}

impl fmt::Display for Package {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} ({})", self.name, self.version, self.suite)
    }
}

/// A package that provides another name.
struct Provider {
    package: usize,
    /// Empty if the Provides field has none.
    version: String,
}

/// The names of an architecture.
#[derive(Default)]
struct Names {
    arch: String,
    /// The newest is first.
    packages: HashMap<String, Vec<usize>>,
    /// The most suitable is first.
    providers: HashMap<String, Vec<Provider>>,
}

/// Packages are numbers, which are their positions in the list of all.
#[derive(Default)]
pub struct Index {
    packages: Vec<Package>,
    names: Vec<Names>,
    pub suites: Vec<String>,
    contents: Vec<Arc<str>>,
    sorted: bool,
}

/// Where the file of a package is.
pub struct Download {
    pub filename: String,
    pub sha256: String,
    pub size: i64,
}

impl std::ops::Index<usize> for Index {
    type Output = Package;

    fn index(&self, package: usize) -> &Package {
        &self.packages[package]
    }
}

impl Index {
    /// Parses the content of a Packages file for an architecture.
    pub fn add(&mut self, source: usize, suite: &str, arch: &str, content: Arc<str>) -> Result<()> {
        self.sorted = false;
        let order = self
            .suites
            .iter()
            .position(|s| s == suite)
            .unwrap_or_else(|| {
                self.suites.push(suite.into());
                self.suites.len() - 1
            });
        let i = self
            .names
            .iter()
            .position(|n| n.arch == arch)
            .unwrap_or_else(|| {
                self.names.push(Names {
                    arch: arch.into(),
                    ..Names::default()
                });
                self.names.len() - 1
            });
        let names = &mut self.names[i];
        let file = self.contents.len();
        for text in stanzas(&content) {
            let [mut name, mut version, mut deb_arch, mut priority] = [""; 4];
            let mut provides = String::new();
            // Parsing the other fields of packages that are not installed is a waste.
            for line in text.split('\n') {
                let Some((field, value)) = line.split_once(':') else {
                    continue;
                };
                let slot = match field.len() {
                    7 if field.eq_ignore_ascii_case("Package") => &mut name,
                    7 if field.eq_ignore_ascii_case("Version") => &mut version,
                    12 if field.eq_ignore_ascii_case("Architecture") => &mut deb_arch,
                    8 if field.eq_ignore_ascii_case("Priority") => &mut priority,
                    8 if field.eq_ignore_ascii_case("Provides") => {
                        provides = Stanza::parse(text)?.get("Provides").into();
                        continue;
                    }
                    _ => continue,
                };
                *slot = value.trim();
            }
            if name.is_empty() || version.is_empty() || deb_arch.is_empty() {
                let start: String = text.chars().take(100).collect();
                bail!(
                    "a stanza has no Package, Version or Architecture: {}",
                    quote(start)
                );
            }
            if deb_arch != arch && deb_arch != "all" {
                continue;
            }
            if !NAME.is_match(name) {
                bail!("invalid package name {}", quote(name));
            }
            debver::validate(version).with_context(|| format!("package {name}"))?;
            let known = names.packages.entry(name.into()).or_default();
            if known
                .iter()
                .any(|&p| self.packages[p].version == version && self.packages[p].order == order)
            {
                continue; // The first source that has it wins.
            }
            let id = self.packages.len();
            known.push(id);
            let start = text.as_ptr() as usize - content.as_ptr() as usize;
            self.packages.push(Package {
                name: name.into(),
                version: version.into(),
                suite: suite.into(),
                arch: arch.into(),
                source,
                order,
                priority: priority.into(),
                text: (file, start..start + text.len()),
            });
            let clauses =
                parse_clauses(&provides).with_context(|| format!("package {name}: Provides"))?;
            for r in clauses.into_iter().flat_map(|clause| clause.0) {
                names.providers.entry(r.name).or_default().push(Provider {
                    package: id,
                    version: r.constraint.version,
                });
            }
        }
        self.contents.push(content);
        Ok(())
    }

    pub fn archs(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(|n| n.arch.as_str())
    }

    /// Puts the preferred packages first. The methods below need this.
    pub fn sort(&mut self) {
        if self.sorted {
            return;
        }
        let all = &self.packages;
        for names in &mut self.names {
            for packages in names.packages.values_mut() {
                packages.sort_by(|&a, &b| {
                    let (a, b) = (&all[a], &all[b]);
                    debver::compare(&b.version, &a.version).then(a.order.cmp(&b.order))
                });
            }
            for providers in names.providers.values_mut() {
                providers.sort_by(|a, b| {
                    let (a, b) = (&all[a.package], &all[b.package]);
                    (priority_rank(&a.priority).cmp(&priority_rank(&b.priority)))
                        .then_with(|| debver::compare(&b.version, &a.version))
                        .then_with(|| a.name.cmp(&b.name))
                        .then(a.order.cmp(&b.order))
                });
            }
        }
        self.sorted = true;
    }

    fn names(&self, arch: &str) -> Option<&Names> {
        debug_assert!(self.sorted);
        self.names.iter().find(|n| n.arch == arch)
    }

    /// Returns all versions of a package.
    pub fn versions(&self, arch: &str, name: &str) -> &[usize] {
        self.names(arch)
            .and_then(|n| n.packages.get(name))
            .map_or(&[], Vec::as_slice)
    }

    /// Returns the packages that meet a relation, with the preferred first.
    pub fn candidates(&self, arch: &str, r: &Relation) -> Vec<usize> {
        if !["", "any", "native", arch].contains(&r.qualifier.as_str()) {
            return Vec::new();
        }
        let versions = self.versions(arch, &r.name).iter().copied();
        let mut result: Vec<usize> = versions
            .filter(|&p| r.constraint.allows(&self[p].version))
            .collect();
        let mut seen: HashSet<usize> = result.iter().copied().collect();
        let providers = self.names(arch).and_then(|n| n.providers.get(&r.name));
        for v in providers.into_iter().flatten() {
            // A constraint is never met by a Provides without a version.
            // https://www.debian.org/doc/debian-policy/ch-relationships.html#virtual-packages-provides
            let versioned = !r.constraint.op.is_empty();
            if versioned && (v.version.is_empty() || !r.constraint.allows(&v.version)) {
                continue;
            }
            if seen.insert(v.package) {
                result.push(v.package);
            }
        }
        result
    }

    /// Parses all fields of a package.
    pub fn stanza(&self, package: usize) -> Result<Stanza> {
        let p = &self[package];
        let (file, range) = &p.text;
        Stanza::parse(&self.contents[*file][range.clone()]).with_context(|| format!("package {p}"))
    }

    pub fn download(&self, package: usize, s: &Stanza) -> Result<Download> {
        let p = &self[package];
        let filename = s.get("Filename");
        let d = Download {
            filename: filename.strip_prefix("./").unwrap_or(filename).into(),
            sha256: s.get("SHA256").to_lowercase(),
            size: s.get("Size").parse().unwrap_or(-1),
        };
        if d.size < 0 {
            bail!("package {p}: invalid Size {}", quote(s.get("Size")));
        }
        if !is_sha256(&d.sha256) {
            bail!("package {p} has no valid SHA256 in the index");
        }
        let invalid = |part| ["", ".", ".."].contains(&part);
        if d.filename.contains(['\\', '\n', '\r']) || d.filename.split('/').any(invalid) {
            bail!("package {p}: invalid Filename {}", quote(&d.filename));
        }
        Ok(d)
    }

    /// Returns an error for suites that no source has.
    pub fn check_suites(&self, suites: &[String]) -> Result<()> {
        for suite in suites {
            if !self.suites.contains(suite) {
                bail!(
                    "unknown suite {}, the sources have {}",
                    quote(suite),
                    self.suites.join(", ")
                );
            }
        }
        Ok(())
    }
}

fn priority_rank(priority: &str) -> u8 {
    match priority {
        "required" => 0,
        "important" => 1,
        "standard" => 2,
        "extra" => 4,
        _ => 3,
    }
}
