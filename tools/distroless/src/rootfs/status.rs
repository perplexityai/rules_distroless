//! Lists the installed packages for dpkg and for scanners.

use std::collections::{HashMap, HashSet};

use super::{Owner, Tree};
use crate::archive::Control;
use crate::bail;
use crate::control::{Field, Stanza};
use crate::layer::{self, Entry};
use crate::util::{Context, Result};

/// The format of the list of installed packages.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StatusFormat {
    /// A single file, /var/lib/dpkg/status.
    File,
    /// A file for every package, in /var/lib/dpkg/status.d.
    Dir,
}

impl Tree {
    /// Adds a control archive whose data is not part of the tree.
    pub fn add_control(&mut self, name: &str) -> Result<()> {
        let c = Control::open(name)?;
        let mut owner = Owner {
            name: name.into(),
            md5sums: c.md5sums,
            ..Owner::default()
        };
        owner.set_control(&c.control).context(name)?;
        self.owners.push(owner);
        Ok(())
    }

    /// Returns the entries that list the installed packages.
    pub fn status(&self, format: StatusFormat) -> Result<Vec<Entry>> {
        let mut packages: Vec<&Owner> = Vec::new();
        let mut seen: HashMap<(&str, &str), &Owner> = HashMap::new();
        for o in self.owners.iter().filter(|o| !o.package.is_empty()) {
            let arch = if format == StatusFormat::Dir {
                ""
            } else {
                &o.arch
            };
            if let Some(old) = seen.get(&(&o.package[..], arch)) {
                if (&old.version, &old.arch) != (&o.version, &o.arch) {
                    bail!(
                        "package {} is installed twice, as {} ({}) and {} ({})",
                        o.package,
                        old.version,
                        old.arch,
                        o.version,
                        o.arch
                    );
                }
                continue;
            }
            seen.insert((&o.package, arch), o);
            packages.push(o);
        }
        packages.sort_by_key(|o| (&o.package, &o.arch));

        if format == StatusFormat::File {
            let text: String = packages
                .iter()
                .map(|o| format!("{}\n", installed(&o.control)))
                .collect();
            return Ok(vec![Entry::file("var/lib/dpkg/status", 0o644, text)]);
        }
        let mut entries = Vec::new();
        for o in packages {
            let name = format!("var/lib/dpkg/status.d/{}", o.package);
            entries.push(Entry::file(&name, 0o644, o.control.to_string()));
            if let Some(md5sums) = &o.md5sums {
                entries.push(Entry::file(name + ".md5sums", 0o644, md5sums.clone()));
            }
        }
        Ok(entries)
    }

    /// Adds the list of installed packages to the tree itself.
    pub fn add_status(&mut self, format: StatusFormat) -> Result<()> {
        let entries = self.status(format)?;
        let paths: HashSet<_> = self.entries.iter().map(|e| &e.path).collect();
        if let Some(e) = entries.iter().find(|e| paths.contains(&e.path)) {
            bail!("an input already has /{}", e.path);
        }
        self.entries.extend(entries);
        if self.parents {
            layer::add_parents(&mut self.entries);
        }
        Ok(())
    }
}

/// Adds the Status field after the name of the package.
fn installed(control: &Stanza) -> Stanza {
    let mut result = Vec::new();
    for f in control
        .0
        .iter()
        .filter(|f| !f.name.eq_ignore_ascii_case("Status"))
    {
        result.push(f.clone());
        if f.name.eq_ignore_ascii_case("Package") {
            result.push(Field {
                name: "Status".into(),
                value: "install ok installed".into(),
            });
        }
    }
    Stanza(result)
}
