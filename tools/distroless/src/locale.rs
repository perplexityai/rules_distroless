//! Makes a layer with locales.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use bstr::{BStr, BString};

use crate::layer::{self, Entry, Inode, Store};
use crate::util::{Result, quote, quote_rune};
use crate::{archive, bail, tar};

const DIR: &[u8] = b"usr/lib/locale/";

/// Returns the name of the directory of a locale. For example, C.UTF-8 is in C.utf8.
fn normalize(name: &str) -> String {
    let (base, modifier) = name.split_at(name.find('@').unwrap_or(name.len()));
    match base.split_once('.') {
        Some((lang, charset)) => {
            let charset = charset.to_lowercase().replace(['-', '_'], "");
            format!("{lang}.{charset}{modifier}")
        }
        None => name.into(),
    }
}

/// Returns the entries of locales in a package, such as libc-bin or locales-all, or in
/// its data archive.
pub fn extract(store: &Store, name: &str, locales: &[String]) -> Result<Vec<Entry>> {
    if locales.is_empty() {
        bail!("no locales");
    }
    for l in locales {
        if l.is_empty() || l.contains(['/', '\\']) || l.starts_with('.') {
            bail!("invalid locale {}", quote(l));
        }
    }
    let keys: HashSet<String> = locales.iter().map(|l| normalize(l)).collect();
    let input = archive::Input::open(name)?;

    // Locales share files with hard links, and the first path may not be in the output.
    // That is why this has the files of all locales.
    let mut nodes: BTreeMap<BString, Arc<Inode>> = BTreeMap::new();
    let mut dirs: BTreeMap<BString, Entry> = BTreeMap::new();
    let mut wanted: HashSet<BString> = HashSet::new();
    let mut matched: BTreeMap<String, BString> = BTreeMap::new(); // From the normalized to the real name.
    let mut available: BTreeSet<String> = BTreeSet::new();
    input.each(|h, r| {
        let path = layer::clean(&h.name);
        let mut node = Inode {
            kind: h.kind,
            mode: h.mode & 0o7777,
            uid: h.uid,
            gid: h.gid,
            mtime: h.mtime,
            ..Inode::default()
        };
        if h.kind == tar::DIR {
            dirs.insert(path.clone(), Entry::new(&path, node.clone()));
        }
        if let Some(rest) = path.strip_prefix(DIR) {
            let locale = BStr::new(rest.split(|&c| c == b'/').next().unwrap_or(rest));
            available.insert(locale.to_string());
            // Old versions of Debian have C.UTF-8, and new ones have C.utf8.
            let key = normalize(&locale.to_string());
            if keys.contains(&key) {
                wanted.insert(path.clone());
                matched.insert(key, locale.into());
            }
        } else if path.starts_with(b"usr/share/doc/") && path.ends_with(b"/copyright") {
            wanted.insert(path.clone());
        } else {
            return Ok(());
        }
        let node = match h.kind {
            tar::DIR => return Ok(()),
            tar::REG => {
                node.body = Some(Arc::new(store.put(r, h.size)?));
                Arc::new(node)
            }
            tar::SYMLINK => {
                node.mode = 0o777;
                node.link = h.link.clone();
                Arc::new(node)
            }
            tar::LINK => match nodes.get(&layer::clean(&h.link)) {
                Some(node) => node.clone(),
                None => bail!(
                    "{path} is a hard link to {}, which is not in the archive before it",
                    h.link
                ),
            },
            _ => bail!(
                "{path} has the unsupported type {}",
                quote_rune(h.kind.into())
            ),
        };
        nodes.insert(path, node);
        Ok(())
    })?;
    if let Some(l) = locales
        .iter()
        .find(|l| !matched.contains_key(&normalize(l)))
    {
        let have = if available.is_empty() {
            "it has none".into()
        } else {
            format!("it has {}", Vec::from_iter(available).join(", "))
        };
        bail!("{name} does not have the locale {}; {have}", quote(l));
    }

    nodes.retain(|path, _| wanted.contains(path));
    let mut entries: Vec<Entry> = nodes
        .into_iter()
        .map(|(path, node)| Entry { path, node })
        .collect();
    layer::add_parents(&mut entries);
    // Keep the metadata of the directories, including empty ones.
    for e in &mut entries {
        if let Some(d) = dirs.remove(&e.path) {
            *e = d;
        }
    }
    entries.extend(dirs.into_values().filter(|d| {
        let below = |l: &BString| {
            let rest = d
                .path
                .strip_prefix(DIR)
                .and_then(|p| p.strip_prefix(&l[..]));
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
        };
        matched.values().any(below)
    }));
    Ok(entries)
}

#[cfg(test)]
#[path = "locale.test.rs"]
mod tests;
