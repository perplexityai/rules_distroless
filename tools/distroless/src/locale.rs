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
mod tests {
    use super::*;
    use crate::testutil::*;

    fn try_extract(name: &str, data: &[u8], locales: &[&str]) -> Result<Vec<String>> {
        let dir = TempDir::new();
        let locales: Vec<String> = locales.iter().map(ToString::to_string).collect();
        let entries = extract(&Store::default(), &dir.write(name, data), &locales)?;
        Ok(read_tar(&layer::write(
            Vec::new(),
            &entries,
            layer::Options::default(),
        )?))
    }

    fn files() -> Vec<File> {
        vec![
            file("./usr/", ""),
            with(file("./usr/lib/locale/", ""), |h| h.mode = 0o711),
            file("./usr/lib/locale/C.utf8/", ""),
            file("./usr/lib/locale/C.utf8/empty/", ""),
            file("./usr/lib/locale/C.utf8/LC_CTYPE", "c"),
            hard_link(
                "./usr/lib/locale/de_DE.utf8/LC_CTYPE",
                "./usr/lib/locale/C.utf8/LC_CTYPE",
            ),
            symlink("./usr/lib/locale/de_DE.utf8/LC_TIME", "../C.utf8/x"),
            file("./usr/lib/locale/de_DE@euro/LC_TIME", "euro"),
            file("./usr/share/doc/libc-bin/copyright", "copyright"),
            file("./usr/share/doc/libc-bin/changelog", ""),
            file("./bin/x", ""),
        ]
    }

    fn want(lines: &[&'static str]) -> Vec<&'static str> {
        let head = [
            "d 0755 0:0 ./usr/",
            "d 0755 0:0 ./usr/lib/",
            "d 0711 0:0 ./usr/lib/locale/",
        ];
        let doc = [
            "d 0755 0:0 ./usr/share/",
            "d 0755 0:0 ./usr/share/doc/",
            "d 0755 0:0 ./usr/share/doc/libc-bin/",
            "f 0644 0:0 ./usr/share/doc/libc-bin/copyright copyright",
        ];
        [&head, lines, &doc].concat()
    }

    #[test]
    fn layers() {
        let package = deb(&control("libc-bin", "1", "amd64", ""), ".zst", &files());
        let mut inputs = vec![("a.deb".to_string(), package.clone())];
        for ext in [".gz", ".xz", ".zst"] {
            inputs.push((format!("a.tar{ext}"), compress(&make_tar(&files()), ext)));
        }
        for (name, data) in inputs {
            for l in ["C.UTF-8", "C.utf8"] {
                assert_eq!(
                    try_extract(&name, &data, &[l]).unwrap(),
                    want(&[
                        "d 0755 0:0 ./usr/lib/locale/C.utf8/",
                        "f 0644 0:0 ./usr/lib/locale/C.utf8/LC_CTYPE c",
                        "d 0755 0:0 ./usr/lib/locale/C.utf8/empty/",
                    ])
                );
            }
        }
        // The file is a hard link to one of another locale.
        assert_eq!(
            try_extract("a.deb", &package, &["de_DE.UTF-8", "de_DE@euro"]).unwrap(),
            want(&[
                "d 0755 0:0 ./usr/lib/locale/de_DE.utf8/",
                "f 0644 0:0 ./usr/lib/locale/de_DE.utf8/LC_CTYPE c",
                "l 0777 0:0 ./usr/lib/locale/de_DE.utf8/LC_TIME -> ../C.utf8/x",
                "d 0755 0:0 ./usr/lib/locale/de_DE@euro/",
                "f 0644 0:0 ./usr/lib/locale/de_DE@euro/LC_TIME euro",
            ])
        );
    }

    #[test]
    fn errors() {
        let data = make_tar(&files());
        for (l, want) in [
            ("fr_FR.UTF-8", "it has C.utf8, de_DE.utf8, de_DE@euro"),
            ("", "invalid locale"),
            ("../x", "invalid locale"),
            ("..", "invalid locale"),
        ] {
            want_error(try_extract("a.tar", &data, &[l]), want);
        }
        want_error(try_extract("a.tar", &data, &[]), "no locales");
        want_error(try_extract("a.tar", &make_tar(&[]), &["C"]), "it has none");
        let link = make_tar(&[hard_link("usr/lib/locale/C/a", "b")]);
        want_error(try_extract("a.tar", &link, &["C"]), "hard link to b");
    }
}
