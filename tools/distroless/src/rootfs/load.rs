//! Reads the inputs of a merge.

use std::collections::HashMap;
use std::sync::Arc;

use bstr::BString;

use super::{Input, Item, LockLookup};
use crate::control::{Clause, Stanza, parse_clauses};
use crate::layer::{self, Entry, Inode, Store};
use crate::util::{Context, Result, quote, quote_rune};
use crate::{archive, bail, tar};

/// The input that an entry comes from.
#[derive(Debug, Default)]
pub struct Owner {
    /// Shown in messages, and used by the layer order.
    pub name: String,
    /// The name of the package, or "".
    pub package: String,
    pub version: String,
    pub arch: String,
    pub control: Stanza,
    pub md5sums: Option<Vec<u8>>,
    pub replaces: Vec<Clause>,
}

impl Owner {
    pub fn set_control(&mut self, text: &[u8]) -> Result<()> {
        self.control = Stanza::parse(&String::from_utf8_lossy(text))?;
        let get = |name| self.control.get(name).to_string();
        (self.package, self.version, self.arch) =
            (get("Package"), get("Version"), get("Architecture"));
        if self.package.is_empty() || self.version.is_empty() || self.arch.is_empty() {
            bail!("the control file has no Package, Version or Architecture");
        }
        if self.package.contains(['/', ' ']) || self.package.starts_with('.') {
            bail!("invalid package name {}", quote(&self.package));
        }
        self.replaces = parse_clauses(self.control.get("Replaces"))?;
        Ok(())
    }
}

/// Reads all entries of an input.
pub fn load(store: &Store, input: &Input, lock: Option<&LockLookup>) -> Result<(Owner, Vec<Item>)> {
    let mut file = archive::Input::open(&input.path)?;
    let mut owner = Owner {
        name: input.name.clone(),
        ..Owner::default()
    };
    let control = file.control.take();
    let is_deb = control.is_some();
    if let Some(c) = control {
        owner.set_control(&c.control).context(&input.path)?;
        owner.md5sums = c.md5sums;
    }
    if let Some(lookup) = lock
        && (is_deb || !input.package.is_empty())
    {
        let (text, want) = lookup(&input.package, &owner.package, &owner.version, &owner.arch)
            .context(&input.path)?;
        if !is_deb {
            owner
                .set_control(text.as_bytes())
                .with_context(|| format!("lockfile entry {}", input.package))?;
        } else if !want.is_empty() {
            let got = file.sha256()?;
            if got != want {
                bail!(
                    "{}: SHA256 is {got}, but the lockfile has {want}",
                    input.path
                );
            }
        }
    }
    if owner.name.is_empty() {
        owner.name.clone_from(&owner.package);
    }
    if owner.name.is_empty() {
        owner.name = input
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .into();
    }

    let mut items = Vec::new();
    let mut by_path: HashMap<BString, Arc<Inode>> = HashMap::new();
    file.each(|h, body| {
        let path = layer::clean(&h.name);
        if path.is_empty() {
            return Ok(());
        }
        let mut node = Inode {
            kind: h.kind,
            mode: h.mode & 0o7777,
            uid: h.uid,
            gid: h.gid,
            mtime: (h.mtime.0, 0),
            ..Inode::default()
        };
        let xattrs = h
            .pax
            .iter()
            .filter(|(key, _)| key.starts_with(b"SCHILY.xattr."));
        node.pax = xattrs.map(|(k, v)| (k.clone(), v.clone())).collect();
        let node = match h.kind {
            tar::REG | tar::GNU_SPARSE => {
                node.kind = tar::REG;
                node.body = Some(Arc::new(store.put(body, h.size).context(&path)?));
                Arc::new(node)
            }
            tar::LINK => match by_path.get(&layer::clean(&h.link)) {
                Some(node) => node.clone(),
                None => bail!(
                    "{path} is a hard link to {}, which is not in the archive before it",
                    h.link
                ),
            },
            tar::SYMLINK => {
                node.link = h.link.clone();
                node.mode = 0o777;
                Arc::new(node)
            }
            tar::CHAR | tar::BLOCK => {
                (node.major, node.minor) = (h.major, h.minor);
                Arc::new(node)
            }
            tar::DIR | tar::FIFO => Arc::new(node),
            _ => bail!(
                "{path} has the unsupported type {}",
                quote_rune(h.kind.into())
            ),
        };
        by_path.insert(path.clone(), node.clone());
        items.push(Item {
            raw: path.clone(),
            entry: Entry { path, node },
            owner: 0,
        });
        Ok(())
    })?;
    Ok((owner, items))
}
