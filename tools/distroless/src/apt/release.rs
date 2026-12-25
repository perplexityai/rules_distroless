//! Downloads the indices of a manifest and verifies them.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use super::fetch::{Fetcher, MAX_FILE_SIZE, redact};
use super::index::Index;
use super::manifest::{Manifest, Source, is_sha256};
use super::resolve::resolve;
use crate::control::Stanza;
use crate::pgp::{Keyring, Options};
use crate::util::{Context, Error, Result, parallel, quote, sha256_hex};
use crate::{archive, bail, err, lock, time};

/// Downloads the indices of a manifest and solves its dependencies.
pub struct Resolver<'a> {
    pub fetcher: Fetcher,
    /// The current time.
    pub now: i64,
    /// The directory that relative paths of keys start from.
    pub dir: PathBuf,
    /// Called with problems that are not an error, from any thread.
    pub warn: &'a (dyn Fn(&str) + Sync),
}

/// The size and hash of an index file.
#[derive(Clone)]
struct File {
    size: u64,
    sha256: String,
}

impl File {
    fn check(&self, data: &[u8]) -> Result<()> {
        if data.len() as u64 != self.size {
            bail!("size is {}, but Release has {}", data.len(), self.size);
        }
        let got = sha256_hex(data);
        if got != self.sha256 {
            bail!("SHA256 is {got}, but Release has {}", self.sha256);
        }
        Ok(())
    }
}

/// The parsed Release file of a suite.
struct Release {
    /// By path, relative to the Release file.
    files: HashMap<String, File>,
    by_hash: bool,
    /// Whether packages for all architectures have an index of their own.
    arch_all: bool,
}

/// A downloaded Packages file.
#[derive(Clone)]
struct Packages {
    /// Relative to the URL of the source.
    path: String,
    /// Not there if the suite has no Release file.
    file: Option<File>,
    text: Arc<str>,
}

// Zstd is much faster to decompress than xz. Bzip2 is only for old repositories.
const EXTENSIONS: [&str; 5] = [".zst", ".xz", ".gz", "", ".bz2"];

/// Joins the messages of several errors.
fn join(problems: &[Error]) -> Error {
    let lines: Vec<String> = problems.iter().map(Error::to_string).collect();
    Error::new(lines.join("\n"))
}

impl Resolver<'_> {
    /// Downloads the indices of a manifest and returns its lockfile. The data is the
    /// content of the manifest.
    pub fn lock(&self, m: &Manifest, data: &[u8]) -> Result<lock::Lockfile> {
        let (mut index, sources) = self.load(m)?;
        let mut l = resolve(&mut index, m, self.warn)?;
        l.sources = sources;
        l.manifest_sha256 = sha256_hex(data);
        Ok(l)
    }

    /// Returns the Release file of a suite. If it has to be signed, it returns only text
    /// that a trusted key signed.
    fn release(&self, src: &Source, suite: &str, keys: Option<&Keyring>) -> Result<Release> {
        let opts = Options {
            now: self.now,
            at_signing: src.immutable(),
        };
        let mut problems = Vec::new();
        for base in &src.urls {
            let dist = format!("{base}/dists/{suite}/");
            let release = self
                .fetch_release(&dist, keys, opts)
                .and_then(|text| self.parse_release(src, suite, &String::from_utf8_lossy(&text)));
            match release {
                Ok(release) => return Ok(release),
                Err(e) => problems.push(e.context(redact(base))),
            }
            self.fetcher.check_deadline()?;
        }
        if keys.is_none() && problems.iter().all(|e| e.not_found) {
            return Err(Error::not_found(format!(
                "suite {suite} has no Release file: not found"
            )));
        }
        Err(join(&problems).context(format!("suite {suite}")))
    }

    fn fetch_release(&self, dist: &str, keys: Option<&Keyring>, opts: Options) -> Result<Vec<u8>> {
        let get = |name: &str| self.fetcher.get(&format!("{dist}{name}"), None);
        let Some(keys) = keys else {
            return get("Release");
        };
        match get("InRelease") {
            Ok(inline) => return keys.verify_inline(&inline, opts),
            Err(e) if !e.not_found => return Err(e),
            Err(_) => {}
        }
        let text = get("Release")?;
        let signature =
            get("Release.gpg").context("GPG verification failed: there is no signature")?;
        keys.verify_detached(&text, &signature, opts)?;
        Ok(text)
    }

    fn parse_release(&self, src: &Source, suite: &str, text: &str) -> Result<Release> {
        let s = Stanza::parse(text).context("invalid Release file")?;
        let mut files = HashMap::new();
        for line in s
            .get("SHA256")
            .split('\n')
            .filter(|line| !line.trim().is_empty())
        {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let size = fields.get(1).and_then(|size| size.parse().ok());
            let (&[sha256, _, name], Some(size)) = (fields.as_slice(), size) else {
                bail!("invalid line in the Release file: {}", quote(line));
            };
            if !is_sha256(sha256) {
                bail!("invalid line in the Release file: {}", quote(line));
            }
            let sha256 = sha256.into();
            files.insert(name.into(), File { size, sha256 });
        }
        if files.is_empty() {
            bail!("the Release file has no SHA256 hashes");
        }

        // A mirror could serve another suite that has the same key.
        let names = [s.get("Suite"), s.get("Codename")];
        let base = suite.split('/').next().unwrap_or_default();
        let url = redact(&src.urls[0]);
        if names != ["", ""] && !names.contains(&suite) && !names.contains(&base) {
            let [name, codename] = names;
            (self.warn)(&format!(
                "the suite {suite} of {url} says that it is {name} ({codename})"
            ));
        }
        let until = s.get("Valid-Until");
        if !src.immutable() && time::parse_release(until).is_some_and(|t| self.now > t) {
            (self.warn)(&format!(
                "the suite {suite} of {url} is outdated, it was valid until {until}"
            ));
        }
        Ok(Release {
            files,
            by_hash: s.get("Acquire-By-Hash").eq_ignore_ascii_case("yes"),
            arch_all: s
                .get("Architectures")
                .split_whitespace()
                .any(|arch| arch == "all")
                && s.get("No-Support-for-Architecture-all") != "Packages",
        })
    }

    /// Downloads the Packages file of a component. A Release file can list files that a
    /// server does not have, so it tries all compressions.
    fn packages(
        &self,
        src: &Source,
        suite: &str,
        component: &str,
        arch: &str,
        release: Option<&Release>,
    ) -> Result<Packages> {
        let dir = format!("{component}/binary-{arch}/");
        let mut problems = Vec::new();
        for ext in EXTENSIONS {
            let name = format!("{dir}Packages{ext}");
            let file = release.map(|release| release.files.get(&name));
            if let Some(None) = file {
                continue;
            }
            let file = file.flatten();
            for base in &src.urls {
                let dist = format!("{base}/dists/{suite}/");
                let mut urls = vec![format!("{dist}{name}")];
                if let (Some(file), true) = (file, release.is_some_and(|r| r.by_hash)) {
                    urls.insert(0, format!("{dist}{dir}by-hash/SHA256/{}", file.sha256));
                }
                for url in urls {
                    match self.fetch_index(&url, file) {
                        Ok(text) => {
                            return Ok(Packages {
                                path: format!("dists/{suite}/{name}"),
                                file: file.cloned(),
                                text,
                            });
                        }
                        Err(e) => problems.push(e),
                    }
                    self.fetcher.check_deadline()?;
                }
            }
        }
        if problems.is_empty() {
            bail!(
                "the suite {suite} of {} has no index for the component {component} and the architecture {arch}",
                redact(&src.urls[0])
            );
        }
        Err(join(&problems).context(format!(
            "cannot download the packages of {suite}/{component} for {arch}"
        )))
    }

    fn fetch_index(&self, url: &str, file: Option<&File>) -> Result<Arc<str>> {
        let data = self.fetcher.get(url, file.map(|file| file.size))?;
        file.map_or(Ok(()), |file| file.check(&data))
            .and_then(|()| decompress(&data))
            .with_context(|| redact(url))
    }

    /// Downloads all indices of the manifest.
    fn load(&self, m: &Manifest) -> Result<(Index, Vec<lock::Source>)> {
        let mut jobs = Vec::new();
        for (i, src) in m.sources.iter().enumerate() {
            let keys = self.keyring(src)?.map(Arc::new);
            jobs.extend(src.suites.iter().map(|suite| (i, src, suite, keys.clone())));
        }
        let loaded = parallel(16, &jobs, |(_, src, suite, keys)| {
            let release = match self.release(src, suite, keys.as_deref()) {
                Err(e) if e.not_found && keys.is_none() => {
                    (self.warn)(&format!("{e}; its packages cannot be checked"));
                    None
                }
                release => Some(release?),
            };
            self.load_suite(src, suite, release.as_ref())
        })?;

        let mut index = Index::default();
        let mut sources = Vec::new();
        for ((i, src, suite, _), files) in jobs.iter().zip(loaded) {
            let mut indices = Vec::new();
            let mut seen = HashSet::new();
            for (arch, packages) in files {
                index
                    .add(*i, suite, arch, packages.text)
                    .with_context(|| format!("{}/{}", redact(&src.urls[0]), packages.path))?;
                // The indices of other sources change with every update.
                if let (true, Some(file)) = (src.immutable(), packages.file)
                    && seen.insert(packages.path.clone())
                {
                    indices.push(lock::File {
                        path: packages.path,
                        sha256: file.sha256,
                        size: file.size as i64,
                    });
                }
            }
            sources.push(lock::Source {
                urls: src.urls.clone(),
                suite: suite.to_string(),
                components: src.components.clone(),
                architectures: src.architectures.clone(),
                indices,
            });
        }
        Ok((index, sources))
    }

    /// Returns the files of a suite with their architectures.
    fn load_suite<'a>(
        &self,
        src: &'a Source,
        suite: &str,
        release: Option<&Release>,
    ) -> Result<Vec<(&'a str, Packages)>> {
        let mut jobs = Vec::new();
        for component in &src.components {
            let listed = |release: &&Release| {
                let name = format!("{component}/binary-all/Packages");
                release.arch_all
                    && EXTENSIONS
                        .iter()
                        .any(|ext| release.files.contains_key(&format!("{name}{ext}")))
            };
            if release.filter(listed).is_some() {
                jobs.push(("all", component));
            }
        }
        for arch in &src.architectures {
            jobs.extend(
                src.components
                    .iter()
                    .map(|component| (arch.as_str(), component)),
            );
        }
        let files = parallel(8, &jobs, |&(arch, component)| {
            self.packages(src, suite, component, arch, release)
        })?;
        let files: HashMap<_, _> = jobs.into_iter().zip(files).collect();
        let mut result = Vec::new();
        for arch in &src.architectures {
            for component in &src.components {
                // A second file is for all architectures.
                for key in [arch.as_str(), "all"] {
                    result.extend(
                        files
                            .get(&(key, component))
                            .map(|file| (arch.as_str(), file.clone())),
                    );
                }
            }
        }
        Ok(result)
    }

    fn keyring(&self, src: &Source) -> Result<Option<Keyring>> {
        if src.gpg_keys.is_empty() {
            return Ok(None); // The manifest allows that, or it would be invalid.
        }
        let mut keys = Keyring::default();
        for name in &src.gpg_keys {
            keys.add_file(&self.dir.join(name).to_string_lossy())
                .context("GPG verification failed")?;
        }
        Ok(Some(keys))
    }
}

fn decompress(data: &[u8]) -> Result<Arc<str>> {
    let mut text = Vec::with_capacity(data.len() * 4);
    archive::decompress(data)?
        .take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut text)?;
    if text.len() as u64 > MAX_FILE_SIZE {
        return Err(err!("the index is too large"));
    }
    Ok(match String::from_utf8(text) {
        Ok(text) => text.into(),
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into(),
    })
}
