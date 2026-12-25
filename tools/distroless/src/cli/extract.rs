//! Extracts the files of an archive.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use bstr::{BStr, BString, ByteSlice};
use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};

use crate::archive::Input;
use crate::layer::{self, Blob, Store};
use crate::util::{Context, Result, quote};
use crate::{bail, err, tar};

/// Extracts the paths of an archive, or everything without any. Symlinks in the archive
/// cannot lead out of the directory.
pub fn extract(dir: &str, input: &str, paths: &[String]) -> Result<()> {
    let mut wanted: HashMap<BString, bool> = paths
        .iter()
        .map(|p| (layer::clean(p.as_bytes()), false))
        .collect();
    std::fs::create_dir_all(dir).with_context(|| format!("mkdir {dir}"))?;
    let root =
        Dir::open_ambient_dir(dir, ambient_authority()).with_context(|| format!("open {dir}"))?;
    let store = Store::default();
    let mut files: HashMap<BString, (Arc<Blob>, i64)> = HashMap::new();
    Input::open(input)?
        .each(|h, r| {
            let path = layer::clean(&h.name);
            if path.is_empty() {
                return Ok(());
            }
            let file = match h.kind {
                tar::REG | tar::GNU_SPARSE => {
                    let blob = store.put(r, h.size).context(&path)?;
                    Some((Arc::new(blob), h.mode & 0o777))
                }
                // It can be the only wanted path of a file.
                tar::LINK => {
                    let Some(file) = files.get(&layer::clean(&h.link)) else {
                        bail!(
                            "{path} is a hard link to {}, which is not in the archive before it",
                            h.link
                        );
                    };
                    Some(file.clone())
                }
                _ => None,
            };
            if let Some(file) = &file {
                files.insert(path.clone(), file.clone());
            }
            if !wanted.is_empty() {
                let Some(found) = wanted.get_mut(&path) else {
                    return Ok(());
                };
                *found = true;
            }
            write(&root, &path, h, file).map_err(|e| {
                if e.to_string().contains(&path.to_string()) {
                    e
                } else {
                    e.context(&path)
                }
            })
        })
        .context(input)?;
    if let Some(path) = paths.iter().find(|p| !wanted[&layer::clean(p.as_bytes())]) {
        bail!("{input} does not have {path}");
    }
    Ok(())
}

fn native(path: &BStr) -> Result<&Path> {
    path.to_path()
        .map_err(|_| err!("this system does not support the path {}", quote(path)))
}

fn write(
    root: &Dir,
    path: &BString,
    h: &tar::Header,
    file: Option<(Arc<Blob>, i64)>,
) -> Result<()> {
    let name = native(path.as_ref())?;
    if h.kind == tar::DIR {
        return Ok(root.create_dir_all(name)?);
    }
    let parent = layer::parent(path);
    if !parent.is_empty() {
        root.create_dir_all(native(parent.into())?)?;
    }
    match root.symlink_metadata(name) {
        Ok(old) if old.is_dir() => root.remove_dir(name)?,
        Ok(_) => root.remove_file(name)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    if h.kind == tar::SYMLINK {
        return Ok(symlink(root, native(h.link.as_ref())?, name)?);
    }
    let Some((blob, mode)) = file else {
        bail!("{path} is a special file, which cannot be extracted");
    };
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    cap_std::fs::OpenOptionsExt::mode(&mut options, mode as u32 | 0o600);
    #[cfg(not(unix))]
    let _ = mode;
    blob.copy_to(&mut root.open_with(name, &options)?)
}

#[cfg(not(windows))]
fn symlink(root: &Dir, target: &Path, name: &Path) -> std::io::Result<()> {
    root.symlink_contents(target, name)
}

/// Windows has another kind of link for directories, and does not follow a link with `/`.
#[cfg(windows)]
fn symlink(root: &Dir, target: &Path, name: &Path) -> std::io::Result<()> {
    let target: &Path = &target.components().collect::<std::path::PathBuf>();
    let resolved = name.parent().unwrap_or(Path::new("")).join(target);
    if root.is_dir(resolved) {
        root.symlink_dir(target, name)
    } else {
        root.symlink_file(target, name)
    }
}
