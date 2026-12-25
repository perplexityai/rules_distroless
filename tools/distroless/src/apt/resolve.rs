//! Makes a lockfile from the solution of the solver.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::fetch::file_url;
use super::index::Index;
use super::manifest::{Manifest, Override, Request};
use super::solve::{Requested, Scope, Selection, solve};
use crate::control::{Relation, Stanza};
use crate::util::{Context, Error, Result};
use crate::{bail, err, lock};

/// Fields that describe the repository and not the package. The control file of an
/// installed package does not have them.
const REPOSITORY_FIELDS: [&str; 9] = [
    "Filename",
    "Size",
    "MD5sum",
    "SHA1",
    "SHA256",
    "SHA512",
    "Description-md5",
    "Phased-Update-Percentage",
    "Tag",
];

/// Solves the dependencies of a manifest.
pub fn resolve(ix: &mut Index, m: &Manifest, warn: &dyn Fn(&str)) -> Result<lock::Lockfile> {
    ix.sort();
    let ix = &*ix;
    let (scopes, requests) = expand_requests(ix, m)?;
    let mut l = lock::Lockfile {
        version: lock::VERSION,
        kind: lock::KIND.into(),
        mergedusr: m.mergedusr,
        layers: m
            .layers
            .iter()
            .map(|layer| new_layer(&layer.name))
            .collect(),
        ..lock::Lockfile::default()
    };
    let mut used = vec![false; m.overrides.len()];
    let mut used_layers = HashSet::new();
    for arch in ix.archs() {
        let Some(requests) = requests.get(arch) else {
            continue;
        };
        let s = solve(
            ix,
            arch,
            &scopes,
            requests,
            m.strict_dependencies,
            m.allow_conflicts,
        )
        .context(arch)?;
        for w in &s.warnings {
            warn(&format!("{arch}: {w}"));
        }
        for &p in &s.packages {
            let mut locked = lock_package(ix, m, p, s.depends.get(&p).map_or(&[], Vec::as_slice))?;
            apply_overrides(&m.overrides, &mut used, &mut locked)?;
            l.packages.insert(ix[p].id(), locked);
        }
        l.requested.insert(arch.into(), ids(ix, &s.roots));
        assign_layers(ix, &mut l, m, arch, &s, &mut used_layers);
    }
    for (o, used) in m.overrides.iter().zip(used) {
        if !used && !o.optional {
            bail!(
                "the override of {} {} is not used, because {}",
                o.package,
                o.version,
                why_unused(&l, o)
            );
        }
    }
    for layer in &m.layers {
        for name in &layer.packages {
            if !used_layers.contains(name.as_str()) {
                bail!(
                    "the layer {} has the package {name}, which is not installed",
                    layer.name
                );
            }
        }
    }
    Ok(l)
}

fn new_layer(name: &str) -> lock::Layer {
    lock::Layer {
        name: name.into(),
        packages: BTreeMap::new(),
    }
}

fn ids(ix: &Index, packages: &[usize]) -> Vec<String> {
    packages.iter().map(|&p| ix[p].id()).collect()
}

/// Requests by architecture.
type Requests = HashMap<String, Vec<Requested>>;

/// Returns the requests for each architecture, and their scopes.
fn expand_requests(ix: &Index, m: &Manifest) -> Result<(Vec<Scope>, Requests)> {
    let mut result: Requests = HashMap::new();
    let mut scopes: Vec<Scope> = Vec::new();
    for r in &m.packages {
        ix.check_suites(&r.suites)
            .with_context(|| format!("package {}", r.name))?;
        let mut suites = r.suites.clone();
        suites.sort();
        suites.dedup();
        let new = Scope {
            suites,
            transitive: r.include_transitive,
        };
        let scope = scopes.iter().position(|s| *s == new).unwrap_or_else(|| {
            scopes.push(new);
            scopes.len() - 1
        });

        let relation = Relation {
            qualifier: String::new(),
            ..r.relation.clone()
        };
        let mut archs: Vec<&str> = r.architectures.iter().map(String::as_str).collect();
        for arch in &archs {
            if !ix.archs().any(|a| a == *arch) {
                bail!("package {}: no source has the architecture {arch}", r.name);
            }
        }
        if archs.is_empty() {
            let has = |arch: &&str| {
                ix.candidates(arch, &relation)
                    .iter()
                    .any(|&p| scopes[scope].allows(&ix[p]))
            };
            archs = ix.archs().filter(has).collect();
        }
        if archs.is_empty() {
            return Err(missing_package(ix, &relation, r));
        }
        for arch in archs {
            if relation.applies_to(arch) {
                let relation = relation.clone();
                result
                    .entry(arch.into())
                    .or_default()
                    .push(Requested { relation, scope });
            }
        }
    }
    Ok((scopes, result))
}

fn missing_package(ix: &Index, relation: &Relation, r: &Request) -> Error {
    let place = if r.suites.is_empty() {
        "any suite".into()
    } else {
        format!("the suites {}", r.suites.join(", "))
    };
    let mut have = Vec::new();
    for arch in ix.archs() {
        for &p in ix.versions(arch, &relation.name) {
            let text = ix[p].to_string();
            if !have.contains(&text) {
                have.push(text);
            }
        }
    }
    if have.is_empty() {
        err!("unable to locate package {relation} in {place}")
    } else {
        err!(
            "unable to locate package {relation} in {place}; available: {}",
            have.join(", ")
        )
    }
}

fn lock_package(ix: &Index, m: &Manifest, p: usize, depends: &[usize]) -> Result<lock::Package> {
    let mut s: Stanza = ix.stanza(p)?;
    let d = ix.download(p, &s)?;
    s.0.retain(|f| {
        !REPOSITORY_FIELDS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&f.name))
    });
    let p = &ix[p];
    Ok(lock::Package {
        name: p.name.clone(),
        version: p.version.clone(),
        suite: p.suite.clone(),
        architecture: p.arch.clone(),
        urls: m.sources[p.source]
            .urls
            .iter()
            .map(|base| file_url(base, &d.filename))
            .collect(),
        sha256: d.sha256,
        size: d.size,
        overridden: false,
        control: s.to_string(),
        depends_on: ids(ix, depends),
    })
}

fn apply_overrides(overrides: &[Override], used: &mut [bool], p: &mut lock::Package) -> Result<()> {
    for (o, used) in overrides.iter().zip(used) {
        let same_arch = o.architectures.is_empty() || o.architectures.contains(&p.architecture);
        if o.package != p.name || o.version != p.version || !same_arch {
            continue;
        }
        if p.overridden {
            bail!(
                "there are two overrides of {} {} for {}",
                p.name,
                p.version,
                p.architecture
            );
        }
        *used = true;
        p.overridden = true;
        if !o.urls.is_empty() {
            p.urls = o.urls.clone();
            p.sha256 = o.sha256.clone();
            p.size = o.size;
        }
    }
    Ok(())
}

fn why_unused(l: &lock::Lockfile, o: &Override) -> String {
    let same_name = l.packages.values().filter(|p| p.name == o.package);
    let mut versions: Vec<String> = same_name
        .map(|p| format!("{} ({})", p.version, p.architecture))
        .collect();
    if versions.is_empty() {
        return "the package is not installed".into();
    }
    versions.sort();
    format!("the installed version is {}", versions.join(", "))
}

/// Gives every package to one layer. A package that a layer lists is in that layer. A
/// dependency is in the first layer that needs it.
fn assign_layers<'a>(
    ix: &Index,
    l: &mut lock::Lockfile,
    m: &'a Manifest,
    arch: &str,
    s: &Selection,
    used: &mut HashSet<&'a str>,
) {
    let by_name: HashMap<&str, usize> = s
        .packages
        .iter()
        .map(|&p| (ix[p].name.as_str(), p))
        .collect();
    let mut owner: HashMap<usize, usize> = HashMap::new();
    for (i, layer) in m.layers.iter().enumerate() {
        for name in &layer.packages {
            if let Some(&p) = by_name.get(name.as_str()) {
                used.insert(name);
                owner.insert(p, i);
            }
        }
    }
    for (i, layer) in m.layers.iter().enumerate() {
        let mut visited = HashSet::new();
        let mut open: Vec<usize> = layer
            .packages
            .iter()
            .filter_map(|name| by_name.get(name.as_str()).copied())
            .collect();
        while let Some(p) = open.pop() {
            // Another layer that has the package has its dependencies too.
            if visited.insert(p) && *owner.entry(p).or_insert(i) == i {
                open.extend(s.depends.get(&p).into_iter().flatten());
            }
        }
    }
    let mut rest = Vec::new();
    for &p in &s.packages {
        match owner.get(&p) {
            Some(&i) => l.layers[i]
                .packages
                .entry(arch.into())
                .or_default()
                .push(ix[p].id()),
            None => rest.push(ix[p].id()),
        }
    }
    if rest.is_empty() {
        return;
    }
    let i = l
        .layers
        .iter()
        .position(|layer| layer.name == lock::DEFAULT_LAYER)
        .unwrap_or_else(|| {
            l.layers.push(new_layer(lock::DEFAULT_LAYER));
            l.layers.len() - 1
        });
    let list = l.layers[i].packages.entry(arch.into()).or_default();
    list.extend(rest);
    list.sort();
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rand::{RngExt, SeedableRng};

    use super::*;
    use crate::apt::tests::{SUM, pkg};
    use crate::control::parse_clauses;
    use crate::testutil::want_error;

    type Suites<'a> = [(&'a str, String)];

    /// Parses a manifest with one source for each suite.
    fn manifest(suites: &[&str], text: &str) -> Manifest {
        let sources: Vec<String> = suites
            .iter()
            .map(|suite| {
                format!("{{urls: ['https://{suite}.example.com/debian', 'https://mirror.example.com'], suites: [{suite}], components: [main], architectures: [amd64], allow_unsigned: true}}")
            })
            .collect();
        Manifest::parse(format!("sources: [{}]\n{text}", sources.join(", ")).as_bytes()).unwrap()
    }

    fn lock(suites: &Suites, text: &str) -> (Result<lock::Lockfile>, Vec<String>) {
        let mut ix = Index::default();
        for (i, (suite, packages)) in suites.iter().enumerate() {
            ix.add(i, suite, "amd64", packages.as_str().into()).unwrap();
        }
        let names: Vec<&str> = suites.iter().map(|(name, _)| *name).collect();
        let warnings = std::cell::RefCell::new(Vec::new());
        let l = resolve(&mut ix, &manifest(&names, text), &|w| {
            warnings.borrow_mut().push(w.to_string())
        });
        (l, warnings.into_inner())
    }

    fn main(packages: &str) -> [(&'static str, String); 1] {
        [("main", packages.into())]
    }

    fn installed(l: &lock::Lockfile) -> String {
        let ids: Vec<String> = l
            .packages
            .keys()
            .map(|id| id.replacen(":amd64", "", 1))
            .collect();
        ids.join(" ")
    }

    /// Makes packages from lines like `a 1; Depends: b; Pre-Depends: c`.
    fn packages(lines: &[&str]) -> String {
        let make = |line: &&str| {
            let parts: Vec<&str> = line.split("; ").collect();
            let (name, version) = parts[0].split_once(' ').unwrap();
            pkg(name, version, &parts[1..])
        };
        lines.iter().map(make).collect()
    }

    #[test]
    fn solves() {
        for (name, manifest, want, lines, warnings) in [
            (
                "dependencies",
                "packages: [a]",
                "main/a=1 main/b=1 main/c=1 main/d=1",
                &[
                    "a 1; Depends: b; Pre-Depends: d",
                    "b 1; Depends: c",
                    "c 1; Depends: a",
                    "d 1",
                    "other 1",
                ][..],
                "",
            ),
            (
                "newest version",
                "packages: [a]",
                "main/a=1:0.1",
                &["a 9", "a 1:0.1", "a 10"],
                "",
            ),
            (
                "requested version",
                "packages: ['a (<< 2)', 'b (= 1)']",
                "main/a=2~rc1 main/b=1",
                &["a 1", "a 2~rc1", "a 2", "b 1", "b 2"],
                "",
            ),
            (
                "versioned dependencies",
                "packages: [a, b, c, d, e]",
                "main/a=1 main/b=1 main/c=1 main/d=1 main/e=1 main/x=2",
                &[
                    "a 1; Depends: x (>= 1), x (<= 3)",
                    "b 1; Depends: x (<< 3)",
                    "c 1; Depends: x (>> 1)",
                    "d 1; Depends: x (= 2)",
                    "e 1; Depends: x",
                    "x 1",
                    "x 2",
                    "x 3",
                    "x 4",
                ],
                "",
            ),
            (
                "older version of the dependent",
                "packages: [a]",
                "main/a=1 main/b=1",
                &["a 1; Depends: b (= 1)", "a 2; Depends: b (= 2)", "b 1"],
                "a uses a 1 (main), because the dependencies of a 2 (main) cannot be met",
            ),
            (
                "first alternative",
                "packages: [a]",
                "main/a=1 main/b=1",
                &["a 1; Depends: b | c", "b 1", "c 1"],
                "",
            ),
            (
                "second alternative",
                "packages: [a]",
                "main/a=1 main/c=1",
                &["a 1; Depends: missing | b (>= 2) | c", "b 1", "c 1"],
                "",
            ),
            (
                "alternative that is there already",
                "packages: [a, c]",
                "main/a=1 main/c=1",
                &["a 1; Depends: b | c", "b 1", "c 1"],
                "",
            ),
            (
                "alternative that has its own dependencies",
                "packages: [a]",
                "main/a=1 main/c=1",
                &["a 1; Depends: b | c", "b 1; Depends: missing", "c 1"],
                "",
            ),
            (
                "virtual package",
                "packages: [a]",
                "main/a=1 main/new=2",
                &[
                    "a 1; Depends: virtual",
                    "old 1; Provides: virtual",
                    "new 2; Provides: virtual, other",
                ],
                "",
            ),
            (
                "real package before a provider",
                "packages: [a]",
                "main/a=1 main/x=1",
                &["a 1; Depends: x", "p 9; Provides: x", "x 1"],
                "",
            ),
            (
                "required provider",
                "packages: [a]",
                "main/a=1 main/mawk=1",
                &[
                    "a 1; Depends: awk",
                    "gawk 5; Priority: optional; Provides: awk",
                    "mawk 1; Priority: required; Provides: awk",
                ],
                "",
            ),
            (
                "versioned provider",
                "packages: [a]",
                "main/a=1 main/right=1",
                &[
                    "a 1; Depends: v (>= 2)",
                    "none 9; Provides: v",
                    "old 9; Provides: v (= 1)",
                    "right 1; Provides: v (= 2)",
                ],
                "",
            ),
            (
                "requested virtual package",
                "packages: [v]",
                "main/a=1",
                &["a 1; Provides: v"],
                "",
            ),
            (
                "conflict with a virtual package that it provides",
                "packages: [a]",
                "main/a=1",
                &["a 1; Provides: v; Conflicts: v"],
                "",
            ),
            (
                "conflict between alternatives",
                "packages: [a, z]",
                "main/a=1 main/c=1 main/z=1",
                &["a 1; Depends: b | c", "b 1", "c 1", "z 1; Conflicts: b"],
                "",
            ),
            (
                "conflict with an old version",
                "packages: [a, b]",
                "main/a=1 main/b=2",
                &["a 1; Breaks: b (<< 2)", "b 1", "b 2"],
                "",
            ),
            (
                "allowed conflict",
                "packages: [a, b]\nallow_conflicts: true",
                "main/a=1 main/b=1",
                &["a 1; Conflicts: b", "b 1"],
                "a 1 (main) conflicts with b, which b 1 (main) is",
            ),
            (
                "allowed unmet dependency",
                "packages: [a]\nstrict_dependencies: false",
                "main/a=1 main/b=1",
                &["a 1; Depends: missing (>= 2), b", "b 1"],
                "a 1 (main) depends on missing (>= 2), but no suite has it",
            ),
            (
                "no dependencies",
                "packages: [{name: a, include_transitive: false}]",
                "main/a=1",
                &["a 1; Depends: missing", "b 1"],
                "",
            ),
            (
                "architecture qualifiers",
                "packages: ['a:amd64']",
                "main/a=1 main/b=1 main/c=1",
                &["a 1; Depends: b:any, c:amd64, d [arm64]", "b 1", "c 1"],
                "",
            ),
        ] {
            let (l, got) = lock(&main(&packages(lines)), manifest);
            assert_eq!(installed(&l.unwrap()), want, "{name}");
            let want: Vec<String> = warnings.lines().map(|w| format!("amd64: {w}")).collect();
            assert_eq!(got, want, "{name}");
        }
    }

    #[test]
    fn suites() {
        let both = |version: &str| pkg("a", version, &["Depends: b"]) + &pkg("b", version, &[]);
        let new_and_old = [("new", both("2")), ("old", both("1"))];
        let plain = packages(&["a 1", "b 1"]);
        for (suites, manifest, want) in [
            (
                &new_and_old,
                "packages: [{name: a, suites: [old]}]",
                "old/a=1 old/b=1",
            ),
            (
                &new_and_old,
                "packages: [{name: b, suites: [old]}, a]",
                "new/a=2 old/b=1",
            ),
            // The dependency is in the suite of another request.
            (
                &[
                    ("one", packages(&["a 1; Depends: b (>= 2)", "b 1"])),
                    ("two", packages(&["b 2"])),
                ],
                "packages: [{name: a, suites: [one]}, {name: b, suites: [two]}]",
                "one/a=1 two/b=2",
            ),
            (
                &[("one", plain.clone()), ("two", plain.clone())],
                "packages: [a, {name: b, suites: [two]}]",
                "one/a=1 two/b=1",
            ),
        ] {
            assert_eq!(installed(&lock(suites, manifest).0.unwrap()), want);
        }
    }

    #[test]
    fn errors() {
        for (packages, manifest, want) in [
            (
                String::new(),
                "packages: [a]",
                &["unable to locate package a in any suite"][..],
            ),
            (
                packages(&["a 1"]),
                "packages: ['a (>= 2)']",
                &["a (>= 2)", "available: a 1 (main)"],
            ),
            (
                packages(&["a 1"]),
                "packages: [{name: a, suites: [typo]}]",
                &[r#"unknown suite "typo""#, "main"],
            ),
            (
                packages(&["a 1"]),
                "packages: [{name: a, architectures: [riscv64]}]",
                &["no source has the architecture riscv64"],
            ),
            (
                packages(&["a 1; Depends: b", "b 1; Depends: gone"]),
                "packages: [a]",
                &[
                    "b 1 (main) depends on gone, but no suite has it",
                    "a 1 (main) depends on b",
                ],
            ),
            (
                packages(&["a 1; Depends: b (>= 2)", "b 1"]),
                "packages: [a]",
                &["b (>= 2), but no suite has it; available: b 1 (main)"],
            ),
            (
                packages(&["a 1; Depends: b | c"]),
                "packages: [a]",
                &["a 1 (main) depends on b | c"],
            ),
            (
                packages(&["a 1; Depends: v (>= 1)", "b 1; Provides: v"]),
                "packages: [a]",
                &["depends on v (>= 1)"],
            ),
            (
                packages(&["a 1; Conflicts: b", "b 1"]),
                "packages: [a, b]",
                &["a 1 (main) conflicts with b, which b 1 (main) is"],
            ),
            (
                packages(&["a 1; Breaks: b (<< 2)", "b 1"]),
                "packages: [a, b]",
                &["a 1 (main) breaks b (<< 2)"],
            ),
            (
                packages(&["a 1; Conflicts: v", "b 1; Provides: v"]),
                "packages: [a, b]",
                &["conflicts with v, which b 1 (main) provides"],
            ),
            (
                packages(&["a 1; Depends: c", "b 1; Conflicts: c", "c 1"]),
                "packages: [a, b]",
                &["b 1 (main) conflicts with c", "a 1 (main) depends on c"],
            ),
            // Allowing one kind of problem does not allow the other.
            (
                packages(&["a 1; Conflicts: b", "b 1"]),
                "packages: [a, b]\nstrict_dependencies: false",
                &["conflicts with b"],
            ),
            (
                packages(&["a 1; Depends: b"]),
                "packages: [a]\nallow_conflicts: true",
                &["depends on b"],
            ),
            (
                packages(&[
                    "a 1; Depends: c (= 1)",
                    "b 1; Depends: c (= 2)",
                    "c 1",
                    "c 2",
                ]),
                "packages: [a, b]",
                &["only one version of c can be installed"],
            ),
            (
                packages(&["a 1; Depends: b (1)"]),
                "packages: [a]",
                &["package a 1 (main): Depends"],
            ),
            (
                pkg("a", "1", &[]).replace(SUM, "0123"),
                "packages: [a]",
                &["no valid SHA256"],
            ),
            (
                pkg("a", "1", &[]).replace("pool/", "../../"),
                "packages: [a]",
                &["invalid Filename"],
            ),
            (
                pkg("a", "1", &[]).replace("Size: 5", "Size: x"),
                "packages: [a]",
                &["invalid Size"],
            ),
        ] {
            let e = lock(&main(&packages), manifest).0.unwrap_err().to_string();
            for part in want {
                assert!(e.contains(part), "{e:?} does not have {part:?}");
            }
        }
    }

    #[test]
    fn invalid_index() {
        for (packages, want) in [
            (
                "Package: a\nArchitecture: all\n",
                "no Package, Version or Architecture",
            ),
            (
                "Package: a/../b\nVersion: 1\nArchitecture: all\n",
                "invalid package name",
            ),
            (
                "Package: a\nVersion: 1 2\nArchitecture: all\n",
                "invalid character",
            ),
            (
                "Package: a\nVersion: 1\nArchitecture: all\nProvides: b (\n",
                "Provides",
            ),
        ] {
            want_error(
                Index::default().add(0, "main", "amd64", packages.into()),
                want,
            );
        }
    }

    #[test]
    fn same_version_in_two_suites() {
        let mut ix = Index::default();
        ix.add(0, "one", "amd64", packages(&["a 1; Depends: b"]).into())
            .unwrap();
        ix.add(1, "two", "amd64", packages(&["a 1; Depends: c"]).into())
            .unwrap();
        // The first source with a suite wins.
        ix.add(2, "two", "amd64", packages(&["a 1; Depends: d"]).into())
            .unwrap();
        ix.sort();
        let got = ix.candidates("amd64", &Relation::parse("a").unwrap());
        assert_eq!(ids(&ix, &got), ["one/a:amd64=1", "two/a:amd64=1"]);
        assert_eq!(ix.stanza(got[1]).unwrap().get("Depends"), "c");
    }

    #[test]
    fn lockfile() {
        let a = format!(
            "Package: a\nVersion: 1:1.0+b1\nArchitecture: all\nMulti-Arch: foreign\nDepends: b\nDescription: text\n more\nFilename: pool/a_1%3a1.0+b1_all.deb\nSize: 5\nSHA256: {SUM}\nDescription-md5: 1\n\n"
        );
        let mut ix = Index::default();
        for arch in ["amd64", "arm64"] {
            let packages = a.clone()
                + &pkg("b", "1", &[]).replace("amd64", arch)
                + &pkg("other", "1", &[]).replace("amd64", "i386");
            ix.add(0, "stable/updates", arch, Arc::from(packages))
                .unwrap();
        }
        let m = manifest(
            &["x"],
            "packages: [a, {name: b, architectures: [arm64]}]\nmergedusr: true",
        );
        let l = resolve(&mut ix, &m, &|w| panic!("{w}")).unwrap();
        assert!(l.mergedusr && l.kind == lock::KIND && l.version == lock::VERSION);
        assert_eq!(l.packages.len(), 4);
        let p = &l.packages["stable/updates/a:arm64=1:1.0+b1"];
        let want = ["https://x.example.com/debian", "https://mirror.example.com"];
        assert_eq!(
            p.urls,
            want.map(|base| format!("{base}/pool/a_1%253a1.0+b1_all.deb"))
        );
        assert_eq!(p.depends_on, ["stable/updates/b:arm64=1"]);
        assert_eq!(
            p.control,
            "Package: a\nVersion: 1:1.0+b1\nArchitecture: all\nMulti-Arch: foreign\nDepends: b\nDescription: text\n more\n"
        );
        assert_eq!(
            (p.sha256.as_str(), p.size, p.architecture.as_str()),
            (SUM, 5, "arm64")
        );
        assert_eq!(l.requested["amd64"], ["stable/updates/a:amd64=1:1.0+b1"]);
        assert_eq!(
            l.requested["arm64"],
            [
                "stable/updates/a:arm64=1:1.0+b1",
                "stable/updates/b:arm64=1"
            ]
        );
        // A package for the other architecture must not get into an index.
        assert!(ix.versions("amd64", "other").is_empty());
    }

    #[test]
    fn layers() {
        let s = main(&packages(&[
            "a 1; Depends: shared, x",
            "b 1; Depends: shared, y",
            "shared 1",
            "x 1",
            "y 1",
            "rest 1",
        ]));
        let l = lock(
            &s,
            "packages: [a, b, rest]\nlayers: [{name: first, packages: [a]}, {name: second, packages: [b, x]}]",
        );
        let l = l.0.unwrap();
        let got: Vec<String> = l
            .layers
            .iter()
            .map(|l| format!("{}: {}", l.name, l.packages["amd64"].join(" ")))
            .collect();
        assert_eq!(
            got,
            [
                "first: main/a:amd64=1 main/shared:amd64=1",
                "second: main/b:amd64=1 main/x:amd64=1 main/y:amd64=1",
                "default: main/rest:amd64=1",
            ]
        );
        want_error(
            lock(&s, "packages: [a]\nlayers: [{name: first, packages: [b]}]").0,
            "the layer first has the package b, which is not installed",
        );
        let l = lock(
            &s,
            "packages: [a, rest]\nlayers: [{name: default, packages: [rest]}]",
        )
        .0
        .unwrap();
        assert_eq!(l.layers.len(), 1);
        assert_eq!(l.layers[0].packages["amd64"].len(), 4);
    }

    #[test]
    fn overrides() {
        let s = main(&packages(&["a 1; Depends: b", "b 1"]));
        let other = "f".repeat(64);
        let l = lock(&s, &format!("packages: [a]\noverrides: [{{package: b, version: 1, urls: ['https://example.com/b.deb'], sha256: {other}, size: 9}}, {{package: a, version: '1', architectures: [amd64]}}, {{package: z, version: '1', optional: true}}]")).0.unwrap();
        let (a, b) = (&l.packages["main/a:amd64=1"], &l.packages["main/b:amd64=1"]);
        assert_eq!((b.overridden, &b.sha256, b.size), (true, &other, 9));
        assert_eq!(b.urls, ["https://example.com/b.deb"]);
        assert_eq!(
            (a.overridden, a.sha256.as_str(), a.urls.len()),
            (true, SUM, 2)
        );
        for (text, want) in [
            (
                "{package: b, version: '2'}",
                "the installed version is 1 (amd64)",
            ),
            ("{package: z, version: '1'}", "the package is not installed"),
            (
                "{package: b, version: '1'}, {package: b, version: '1'}",
                "two overrides of b 1",
            ),
            (
                "{package: b, version: '1', architectures: [arm64]}",
                "is not used",
            ),
        ] {
            want_error(
                lock(&s, &format!("packages: [a]\noverrides: [{text}]")).0,
                want,
            );
        }
    }

    struct Version {
        name: &'static str,
        version: String,
        depends: Vec<crate::control::Clause>,
        conflicts: Vec<crate::control::Clause>,
        /// The version of the virtual package v.
        provides: Option<String>,
    }

    impl Version {
        fn meets(&self, r: &Relation) -> bool {
            if self.name == r.name {
                return r.constraint.allows(&self.version);
            }
            r.name == "v"
                && self
                    .provides
                    .as_ref()
                    .is_some_and(|v| r.constraint.allows(v))
        }
    }

    /// Returns whether a and b are there, and all dependencies are met.
    fn is_solution(set: &[&Version]) -> bool {
        let names: HashSet<&str> = set.iter().map(|p| p.name).collect();
        names.len() == set.len()
            && names.contains("a")
            && names.contains("b")
            && set.iter().all(|p| {
                let met = |r: &Relation| set.iter().any(|o| o.meets(r));
                let excluded = |r: &Relation| set.iter().any(|o| o.name != p.name && o.meets(r));
                p.depends.iter().all(|clause| clause.0.iter().any(met))
                    && !p
                        .conflicts
                        .iter()
                        .any(|clause| clause.0.iter().any(excluded))
            })
    }

    /// Compares the solver with a search through all possibilities.
    #[test]
    fn solver_is_complete() {
        const NAMES: [&str; 5] = ["a", "b", "c", "d", "e"];
        let mut random = rand::rngs::StdRng::seed_from_u64(1);
        let mut solved = 0;
        for round in 0..1500 {
            let mut all = Vec::new();
            let mut text = String::new();
            for name in NAMES {
                for v in 1..=random.random_range(1..=3) {
                    let mut relation = || {
                        let name = ["a", "b", "c", "d", "e", "v"][random.random_range(0..6)];
                        if random.random_bool(0.5) {
                            return name.to_string();
                        }
                        let op = ["<<", "<=", "=", ">=", ">>"][random.random_range(0..5)];
                        format!("{name} ({op} {})", random.random_range(1..=3))
                    };
                    let relations: Vec<String> = (0..5).map(|_| relation()).collect();
                    let depends = match random.random_range(0..6) {
                        0 | 1 => String::new(),
                        2 => relations[0].clone(),
                        3 => relations[..2].join(", "),
                        4 => relations[..2].join(" | "),
                        _ => format!(
                            "{} | {}, {} | {}",
                            relations[0], relations[1], relations[2], relations[3]
                        ),
                    };
                    let conflicts = if random.random_ratio(1, 3) {
                        relations[4].as_str()
                    } else {
                        ""
                    };
                    let provides = random
                        .random_ratio(1, 4)
                        .then(|| random.random_range(1..=3).to_string());
                    let field = provides
                        .as_ref()
                        .map(|v| format!("v (= {v})"))
                        .unwrap_or_default();
                    text += &pkg(
                        name,
                        &v.to_string(),
                        &[
                            &format!("Depends: {depends}"),
                            &format!("Conflicts: {conflicts}"),
                            &format!("Provides: {field}"),
                        ],
                    );
                    all.push(Version {
                        name,
                        version: v.to_string(),
                        depends: parse_clauses(&depends).unwrap(),
                        conflicts: parse_clauses(conflicts).unwrap(),
                        provides,
                    });
                }
            }
            let possible = (0..1u32 << all.len()).any(|mask| {
                let set: Vec<&Version> = all
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask >> i & 1 != 0)
                    .map(|(_, p)| p)
                    .collect();
                is_solution(&set)
            });
            let solve = || lock(&main(&text), "packages: [a, b]").0;
            let l = match solve() {
                Ok(l) => l,
                Err(e) => {
                    assert!(
                        !possible,
                        "round {round}: there is a solution, but the solver has {e}\n{text}"
                    );
                    continue;
                }
            };
            solved += 1;
            let has = |p: &&Version| {
                l.packages
                    .contains_key(&format!("main/{}:amd64={}", p.name, p.version))
            };
            let set: Vec<&Version> = all.iter().filter(has).collect();
            assert!(
                is_solution(&set),
                "round {round}: {}\n{text}",
                installed(&l)
            );
            assert_eq!(set.len(), l.packages.len());
            assert_eq!(
                solve().unwrap(),
                l,
                "round {round}: the result is not deterministic"
            );
        }
        assert!(
            (300..1400).contains(&solved),
            "{solved} of 1500 have a solution, so this test is not useful"
        );
    }
}
