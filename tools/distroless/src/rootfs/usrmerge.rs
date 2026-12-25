//! Moves the files of old packages to where a system with a merged /usr has them.

use std::collections::BTreeSet;
use std::sync::Arc;

use bstr::{BString, ByteSlice};

use super::Item;
use crate::layer::{self, clean, parent};
use crate::util::Result;
use crate::{bail, tar};

/// On a system with a merged /usr, these are symlinks to directories in /usr.
/// https://wiki.debian.org/UsrMerge
pub const ALIASES: [&str; 6] = ["bin", "lib", "lib32", "lib64", "libx32", "sbin"];

/// Returns the alias that a path is, or that it is below.
fn alias(path: &[u8]) -> Option<&'static str> {
    let first = path.split(|&c| c == b'/').next()?;
    ALIASES.into_iter().find(|a| a.as_bytes() == first)
}

/// Returns where a path is after the merge.
fn merged(path: &[u8]) -> BString {
    if alias(path).is_some() {
        layer::join(b"usr", path)
    } else {
        path.into()
    }
}

/// Returns the path that a symlink points to, without following others.
pub fn link_target(path: &[u8], target: &[u8]) -> BString {
    if target.starts_with(b"/") {
        clean(target)
    } else {
        clean(&[parent(path), b"/", target].concat())
    }
}

/// Returns a relative path from a directory to another path.
fn relative(from: &[u8], to: &[u8]) -> BString {
    let split = |p: &[u8]| -> Vec<BString> {
        p.split_str("/")
            .filter(|c| !c.is_empty())
            .map(BString::from)
            .collect()
    };
    let (from, to) = (split(from), split(to));
    let same = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let mut parts = vec![BString::from(".."); from.len() - same];
    parts.extend_from_slice(&to[same..]);
    if parts.is_empty() {
        ".".into()
    } else {
        bstr::join("/", parts).into()
    }
}

/// Moves the entries of one input to /usr. It adds the aliases that the input has to
/// `seen`.
pub fn merge_usr(
    items: &mut Vec<Item>,
    owner: &str,
    seen: &mut BTreeSet<&'static str>,
) -> Result<()> {
    let mut failed = None;
    items.retain_mut(|item| {
        failed.is_none()
            && move_item(item, owner, seen).unwrap_or_else(|e| {
                failed = Some(e);
                false
            })
    });
    failed.map_or(Ok(()), Err)
}

/// Returns whether the item is still needed.
fn move_item(item: &mut Item, owner: &str, seen: &mut BTreeSet<&'static str>) -> Result<bool> {
    let e = &mut item.entry;
    let alias = alias(&e.path);
    seen.extend(alias);
    if alias.is_some_and(|a| e.path == a) {
        if e.kind == tar::SYMLINK {
            if link_target(&e.path, &e.link) != merged(&e.path) {
                bail!(
                    "{owner}: cannot merge /usr, because /{} is a symlink to {}",
                    e.path,
                    e.link
                );
            }
            return Ok(false); // The merge adds this symlink itself.
        }
        if !e.is_dir() {
            bail!(
                "{owner}: cannot merge /usr, because /{} is not a directory",
                e.path
            );
        }
    }
    let moved = merged(&e.path);
    if e.kind == tar::SYMLINK {
        let target = merged(&link_target(&e.path, &e.link));
        // For example, /usr/bin/tool can be a symlink to /bin/tool. These are the same
        // file now, so only the file is left.
        if target == moved {
            return Ok(false);
        }
        // The directory of the symlink is one level deeper now.
        if moved != e.path && !e.link.starts_with(b"/") && link_target(&moved, &e.link) != target {
            Arc::make_mut(&mut e.node).link = relative(parent(&moved), &target);
        }
    }
    e.path = moved;
    Ok(true)
}
