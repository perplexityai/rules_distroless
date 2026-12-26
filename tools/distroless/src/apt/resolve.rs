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
#[path = "resolve.test.rs"]
mod tests;
