//! Merges Debian packages and tar archives into one file tree.

mod load;
mod status;
#[cfg(test)]
mod tests;
mod usrmerge;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bstr::{BStr, BString, ByteSlice};

use self::load::Owner;
pub use self::status::StatusFormat;
use self::usrmerge::link_target;
use crate::glob::Set;
use crate::layer::{self, Entry, Inode, Store, clean, join, parent};
use crate::util::{Context, Error, Result, parallel, quote};
use crate::{bail, tar};

/// A Debian package, or a tar archive with any compression.
#[derive(Clone, Debug, Default)]
pub struct Input {
    pub path: String,
    /// Identifies the input in messages and in the layer order. It defaults to the name
    /// of the package, or of the file.
    pub name: String,
    /// The ID of the package in the lockfile that a data archive belongs to.
    pub package: String,
    /// Selects a directory of the input as its root. It overrides that of the options.
    pub strip_prefix: String,
}

/// Finds a package in a lockfile, by its ID or by the name, version and architecture in
/// its control file. Returns the control file, and the SHA256 of the package or "".
pub type LockLookup<'a> = dyn Fn(&str, &str, &str, &str) -> Result<(String, String)> + Sync + 'a;

/// Controls how the inputs are merged.
#[derive(Default)]
pub struct Options<'a> {
    pub merged_usr: bool,
    pub strip_prefix: String,
    /// If it is not empty, only these paths and their parents are kept.
    pub include: Set,
    pub exclude: Set,
    /// Lets later inputs replace the files of earlier ones.
    pub last_wins: bool,
    /// The paths that later inputs can replace.
    pub allow_overwrite: Set,
    /// Names of inputs. Each one can replace files of those before it.
    pub layer_order: Vec<String>,
    /// Whether to add missing parent directories.
    pub parents: bool,
    pub lock: Option<&'a LockLookup<'a>>,
}

/// The result of a merge.
#[derive(Debug)]
pub struct Tree {
    pub entries: Vec<Entry>,
    owners: Vec<Owner>,
    parents: bool,
}

/// An entry of an input. Its place in the list of all items is the order of the inputs.
pub struct Item {
    entry: Entry,
    /// The path in the archive.
    raw: BString,
    /// The index of the owner.
    owner: usize,
}

/// Reads the inputs and merges them in order.
pub fn merge(store: &Store, inputs: &[Input], opts: &Options) -> Result<Tree> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let loaded = parallel(threads, inputs, |input| {
        let (owner, mut items) = load::load(store, input, opts.lock)?;
        let prefix = [&input.strip_prefix, &opts.strip_prefix]
            .into_iter()
            .find(|p| !p.is_empty());
        let prefix = clean(prefix.map_or(b"", |p| p.as_bytes()));
        if !prefix.is_empty() {
            strip_prefix(&mut items, &prefix);
            if items.is_empty() {
                bail!(
                    "{} has nothing below the prefix {}",
                    input.path,
                    quote(&prefix)
                );
            }
        }
        Ok((owner, items))
    })?;

    let mut aliases = BTreeSet::new();
    let mut owners = Vec::new();
    let mut items = Vec::new();
    for (i, (owner, mut new)) in loaded.into_iter().enumerate() {
        if opts.merged_usr {
            usrmerge::merge_usr(&mut new, &owner.name, &mut aliases)?;
        }
        new.iter_mut().for_each(|item| item.owner = i);
        items.append(&mut new);
        owners.push(owner);
    }
    follow_symlinks(&mut items, &owners)?;

    let mut order = HashMap::new();
    for (i, name) in opts.layer_order.iter().enumerate() {
        if order.insert(&name[..], i).is_some() {
            bail!("the layer order names {} twice", quote(name));
        }
        if !owners.iter().any(|o| o.name == *name) {
            bail!(
                "the layer order names {}, which is not an input",
                quote(name)
            );
        }
    }
    let system = owners.len();
    owners.push(Owner {
        name: "the merged /usr".into(),
        ..Owner::default()
    });
    let mut m = Merger {
        opts,
        order,
        owners: &owners,
        items,
        tree: BTreeMap::new(),
        conflicts: Vec::new(),
    };
    for i in 0..m.items.len() {
        if m.keep(&m.items[i].entry.path) {
            m.add(i);
        }
    }
    if opts.merged_usr {
        m.add_aliases(&aliases, system);
    }
    m.check_parents();
    if !m.conflicts.is_empty() {
        return Err(m.conflict_error());
    }

    let mut paths = m.tree;
    if !opts.include.is_empty() {
        let mut needed: HashSet<BString> = HashSet::new();
        for path in paths.keys().filter(|p| opts.include.matches_tree(p)) {
            let mut dir = &path[..];
            while !dir.is_empty() && needed.insert(dir.into()) {
                dir = parent(dir);
            }
        }
        paths.retain(|path, _| needed.contains(path));
    }
    let mut entries: Vec<Entry> = paths
        .into_values()
        .map(|i| m.items[i].entry.clone())
        .collect();
    if opts.parents {
        layer::add_parents(&mut entries);
    }
    owners.truncate(system);
    Ok(Tree {
        entries,
        owners,
        parents: opts.parents,
    })
}

fn strip_prefix(items: &mut Vec<Item>, prefix: &[u8]) {
    items.retain_mut(|item| {
        let rest = item
            .entry
            .path
            .strip_prefix(prefix)
            .and_then(|p| p.strip_prefix(b"/"));
        let Some(rest) = rest.map(BString::from) else {
            return false;
        };
        item.entry.path = rest;
        true
    });
}

/// Returns the last component of a clean path.
fn base(path: &[u8]) -> &[u8] {
    &path[path.rfind_byte(b'/').map_or(0, |i| i + 1)..]
}

/// The directories and the symlinks of all inputs together.
struct Resolver {
    links: HashMap<BString, BString>,
    dirs: HashSet<BString>,
    resolved: HashMap<BString, BString>,
}

impl Resolver {
    /// Returns the real path of a directory.
    fn resolve(&mut self, path: &[u8], depth: usize) -> Result<BString> {
        if let Some(real) = self.resolved.get(BStr::new(path)) {
            return Ok(real.clone());
        }
        if depth > 40 {
            bail!("too many levels of symlinks at {}", BStr::new(path));
        }
        let mut real = join(&self.resolve(parent(path), depth)?, base(path));
        if let Some(link) = self.links.get(&real) {
            let target = link_target(&real, link);
            let target = self.resolve(&target, depth + 1)?;
            // A symlink without a directory behind it is a conflict instead.
            if self.dirs.contains(&target) && !self.links.contains_key(&target) {
                real = target;
            }
        }
        self.resolved.insert(path.into(), real.clone());
        Ok(real)
    }
}

/// Moves entries that are below a symlink to the directory that the symlink points to,
/// like dpkg does when it unpacks the packages one by one.
fn follow_symlinks(items: &mut [Item], owners: &[Owner]) -> Result<()> {
    let mut links = HashMap::new();
    for Item { entry, .. } in &*items {
        if entry.kind == tar::SYMLINK {
            links.insert(entry.path.clone(), entry.link.clone());
        } else if !entry.is_dir() {
            links.remove(&entry.path);
        }
    }
    if links.is_empty() {
        return Ok(());
    }
    let mut dirs = HashSet::from([BString::default()]);
    for Item { entry, .. } in &*items {
        let mut dir = if entry.is_dir() {
            &entry.path
        } else {
            parent(&entry.path)
        };
        while dirs.insert(dir.into()) {
            dir = parent(dir);
        }
    }
    let resolved = HashMap::from([(BString::default(), BString::default())]);
    let mut resolver = Resolver {
        links,
        dirs,
        resolved,
    };
    for item in items {
        let path = &item.entry.path;
        let real = if item.entry.is_dir() {
            resolver.resolve(path, 0)
        } else {
            resolver
                .resolve(parent(path), 0)
                .map(|dir| join(&dir, base(path)))
        };
        item.entry.path =
            real.with_context(|| format!("{}: {}", owners[item.owner].name, item.raw))?;
    }
    Ok(())
}

struct Conflict {
    path: BString,
    owners: [usize; 2],
    reason: String,
}

struct Merger<'a> {
    opts: &'a Options<'a>,
    order: HashMap<&'a str, usize>,
    owners: &'a [Owner],
    items: Vec<Item>,
    /// The index of the item at each path.
    tree: BTreeMap<BString, usize>,
    conflicts: Vec<Conflict>,
}

impl Merger<'_> {
    /// Applies the filters. Parents of included paths are not known yet, so the
    /// directories that are not needed get removed at the end.
    fn keep(&self, path: &[u8]) -> bool {
        !self.opts.exclude.matches_tree(path)
    }

    fn add(&mut self, new: usize) {
        let b = &self.items[new];
        let path = &b.entry.path;
        let Some(&old) = self.tree.get(path) else {
            self.tree.insert(path.clone(), new);
            return;
        };
        let a = &self.items[old];
        // The last occurrence sets the metadata of a directory. In the same archive, it
        // replaces the file.
        let again = a.entry.is_dir() && b.entry.is_dir() || a.owner == b.owner && a.raw == b.raw;
        let reason = if again {
            None
        } else {
            difference(&a.entry, &b.entry)
        };
        if !again && reason.is_none() {
            return;
        }
        let winner = if again {
            Some(new)
        } else {
            self.winner(old, new)
        };
        if winner == Some(new) {
            self.tree.insert(path.clone(), new);
        } else if let (None, Some(reason)) = (winner, reason) {
            // Files that no filter keeps cannot conflict.
            if self.opts.include.is_empty() || self.opts.include.matches_tree(path) {
                self.conflicts.push(Conflict {
                    path: path.clone(),
                    owners: [a.owner, b.owner],
                    reason,
                });
            }
        }
    }

    /// Decides which of two items is kept. Returns nothing if one cannot replace the
    /// other.
    fn winner(&self, old: usize, new: usize) -> Option<usize> {
        let [a, b] = [old, new].map(|i| &self.owners[self.items[i].owner]);
        let place = |o: &Owner| self.order.get(&o.name[..]);
        if let (Some(a), Some(b)) = (place(a), place(b))
            && a != b
        {
            return Some(if a > b { old } else { new });
        }
        if self.opts.last_wins
            || self
                .opts
                .allow_overwrite
                .matches(&self.items[new].entry.path)
        {
            return Some(new);
        }
        // https://www.debian.org/doc/debian-policy/ch-relationships.html#overwriting-files-and-replacing-packages-replaces
        match (a.replaces_package(b), b.replaces_package(a)) {
            (false, true) => Some(new),
            (true, false) => Some(old),
            _ => None,
        }
    }

    fn add_aliases(&mut self, seen: &BTreeSet<&str>, owner: usize) {
        for name in usrmerge::ALIASES {
            let target = format!("usr/{name}");
            let has = |m: &Self, path: &str| m.tree.contains_key(BStr::new(path));
            if !seen.contains(name) && !has(self, &target) {
                continue;
            }
            if !self.keep(name.as_bytes()) || !self.keep(target.as_bytes()) {
                continue;
            }
            let mut new = vec![Entry::symlink(name, &target[..])];
            for dir in [&target[..], "usr"] {
                if !has(self, dir) {
                    new.push(Entry::dir(dir, 0o755));
                }
            }
            for entry in new.into_iter().rev() {
                self.items.push(Item {
                    raw: entry.path.clone(),
                    entry,
                    owner,
                });
                self.add(self.items.len() - 1);
            }
        }
    }

    /// Finds files that have other entries below them. If a later input may replace an
    /// earlier one, only what a container runtime would show is kept.
    fn check_parents(&mut self) {
        let mut below: BTreeMap<BString, Vec<BString>> = BTreeMap::new();
        for path in self.tree.keys() {
            let mut dir = parent(path);
            while !dir.is_empty() {
                if self
                    .tree
                    .get(BStr::new(dir))
                    .is_some_and(|&i| !self.items[i].entry.is_dir())
                {
                    below.entry(dir.into()).or_default().push(path.clone());
                }
                dir = parent(dir);
            }
        }
        for (path, children) in below {
            let Some(&file) = self.tree.get(&path) else {
                continue; // It was below a file that replaced its directory.
            };
            let mut replaced = false;
            for child_path in children {
                let Some(&child) = self.tree.get(&child_path) else {
                    continue;
                };
                match self.winner(file.min(child), file.max(child)) {
                    None => {
                        let kind = type_name(self.items[file].entry.kind);
                        self.conflicts.push(Conflict {
                            path: path.clone(),
                            owners: [file, child].map(|i| self.items[i].owner),
                            reason: format!("{kind}, but another input has {child_path}"),
                        });
                        break;
                    }
                    Some(winner) if winner == file => {
                        self.tree.remove(&child_path);
                    }
                    Some(_) => replaced = true,
                }
            }
            if replaced {
                self.tree.remove(&path);
            }
        }
    }

    fn conflict_error(&self) -> Error {
        const LIMIT: usize = 20;
        let count = self.conflicts.len();
        let mut text = format!("{count} file conflict(s) between the inputs:\n");
        for c in self.conflicts.iter().take(LIMIT) {
            let [a, b] = c.owners.map(|i| &self.owners[i].name);
            text += &format!("  /{}: {a} and {b} ({})\n", c.path, c.reason);
        }
        if count > LIMIT {
            text += &format!("  ... and {} more\n", count - LIMIT);
        }
        Error::new(
            text + "To resolve them, exclude the path from an input, or choose which input wins with --allow-overwrite=<path>, --layer-order=<name>,<name> or --conflict-policy=last-wins.",
        )
    }
}

impl Owner {
    fn replaces_package(&self, other: &Owner) -> bool {
        !self.package.is_empty()
            && !other.package.is_empty()
            && self
                .replaces
                .iter()
                .flat_map(|clause| &clause.0)
                .any(|r| r.name == other.package && r.constraint.allows(&other.version))
    }
}

/// Describes why two entries are not the same.
fn difference(a: &Inode, b: &Inode) -> Option<String> {
    let sum = |n: &Inode| n.body.as_ref().map(|b| b.sha256);
    if a.kind != b.kind {
        Some(format!("{} and {}", type_name(a.kind), type_name(b.kind)))
    } else if a.kind == tar::SYMLINK {
        (a.link != b.link).then(|| format!("symlinks to {} and {}", a.link, b.link))
    } else if sum(a) != sum(b) {
        Some("different content".into())
    } else if a.mode != b.mode {
        Some(format!("modes {:04o} and {:04o}", a.mode, b.mode))
    } else if (a.uid, a.gid) != (b.uid, b.gid) {
        Some(format!(
            "owners {}:{} and {}:{}",
            a.uid, a.gid, b.uid, b.gid
        ))
    } else if (a.major, a.minor) != (b.major, b.minor) {
        Some("different devices".into())
    } else if a.pax != b.pax {
        Some("different extended attributes".into())
    } else {
        None
    }
}

fn type_name(kind: u8) -> &'static str {
    match kind {
        tar::REG => "file",
        tar::DIR => "directory",
        tar::SYMLINK => "symlink",
        _ => "special file",
    }
}
