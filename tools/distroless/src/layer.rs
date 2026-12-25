//! Builds deterministic tar archives.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use bstr::{BString, ByteSlice};
use sha2::{Digest, Sha256};

use crate::archive::{Compression, Compressor};
use crate::util::{Context, Result, quote};
use crate::{bail, tar};

/// The content of a file.
#[derive(Debug)]
pub struct Blob {
    pub size: i64,
    pub sha256: [u8; 32],
    data: Data,
}

#[derive(Debug)]
enum Data {
    Memory(Vec<u8>),
    File(Arc<Mutex<fs::File>>, u64),
}

impl Blob {
    pub fn new(data: Vec<u8>) -> Blob {
        Blob {
            size: data.len() as i64,
            sha256: Sha256::digest(&data).into(),
            data: Data::Memory(data),
        }
    }

    pub fn copy_to(&self, w: &mut impl Write) -> Result<()> {
        match &self.data {
            Data::Memory(data) => w.write_all(data)?,
            Data::File(file, offset) => {
                let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
                file.seek(SeekFrom::Start(*offset))?;
                io::copy(&mut (&mut *file).take(self.size as u64), w)?;
            }
        }
        Ok(())
    }
}

/// Large enough for the packages of most images.
const MEMORY_LIMIT: u64 = 1 << 30;

/// Holds blobs in memory. After a limit, it writes them to a temporary file, which the
/// system removes after the last use of it.
#[derive(Debug)]
pub struct Store {
    limit: u64,
    state: Mutex<StoreState>,
}

#[derive(Debug, Default)]
struct StoreState {
    used: u64,
    file: Option<Arc<Mutex<fs::File>>>,
    end: u64,
}

impl Default for Store {
    fn default() -> Self {
        Store {
            limit: MEMORY_LIMIT,
            state: Mutex::default(),
        }
    }
}

impl Store {
    /// Reads a blob of the given size.
    pub fn put(&self, r: &mut dyn Read, size: i64) -> Result<Blob> {
        let size = size as u64;
        let mut r = r.take(size);
        let place = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state.used + size <= self.limit {
                state.used += size;
                None
            } else {
                let file = match &state.file {
                    Some(file) => file.clone(),
                    None => {
                        let file = tempfile::tempfile().context("create a temporary file")?;
                        state.file.insert(Arc::new(Mutex::new(file))).clone()
                    }
                };
                let offset = state.end;
                state.end += size;
                Some((file, offset))
            }
        };
        let Some((file, offset)) = place else {
            let mut data = Vec::with_capacity(size.min(1 << 26) as usize);
            r.read_to_end(&mut data)?;
            if data.len() as u64 != size {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            return Ok(Blob::new(data));
        };
        let mut hash = Sha256::new();
        let mut end = offset;
        let mut chunk = Vec::new();
        while end < offset + size {
            chunk.clear();
            if (&mut r).take(1 << 20).read_to_end(&mut chunk)? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
            hash.update(&chunk);
            let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
            file.seek(SeekFrom::Start(end))?;
            file.write_all(&chunk)?;
            end += chunk.len() as u64;
        }
        Ok(Blob {
            size: size as i64,
            sha256: hash.finalize().into(),
            data: Data::File(file, offset),
        })
    }
}

/// The content and metadata of a file. Hard links share one.
#[derive(Clone, Debug, Default)]
pub struct Inode {
    /// A type of the tar module, but never `LINK`.
    pub kind: u8,
    pub mode: i64,
    pub uid: i64,
    pub gid: i64,
    pub mtime: (i64, u32),
    /// The target of a symlink.
    pub link: BString,
    /// Only for regular files.
    pub body: Option<Arc<Blob>>,
    pub major: i64,
    pub minor: i64,
    /// The extended attributes.
    pub pax: tar::Records,
}

/// A file in the tree.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Has no slash at the start or the end.
    pub path: BString,
    pub node: Arc<Inode>,
}

impl std::ops::Deref for Entry {
    type Target = Inode;

    fn deref(&self) -> &Inode {
        &self.node
    }
}

/// Normalizes the path of an archive member. The root directory is "".
pub fn clean(name: &[u8]) -> BString {
    let mut parts: Vec<&[u8]> = Vec::new();
    for part in name.split_str("/") {
        match part {
            b"" | b"." => {}
            b".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join(&b'/').into()
}

/// Returns the directory of a clean path.
pub fn parent(path: &[u8]) -> &[u8] {
    &path[..path.rfind_byte(b'/').unwrap_or(0)]
}

/// Returns the path of a file in a directory, which can be the root.
pub fn join(dir: &[u8], name: &[u8]) -> BString {
    if dir.is_empty() {
        name.into()
    } else {
        [dir, b"/", name].concat().into()
    }
}

/// These entries are owned by root.
impl Entry {
    pub fn new(path: impl AsRef<[u8]>, node: Inode) -> Entry {
        Entry {
            path: clean(path.as_ref()),
            node: Arc::new(node),
        }
    }

    pub fn dir(path: impl AsRef<[u8]>, mode: i64) -> Entry {
        let kind = tar::DIR;
        Entry::new(
            path,
            Inode {
                kind,
                mode,
                ..Inode::default()
            },
        )
    }

    pub fn file(path: impl AsRef<[u8]>, mode: i64, data: impl Into<Vec<u8>>) -> Entry {
        let node = Inode {
            kind: tar::REG,
            mode,
            body: Some(Arc::new(Blob::new(data.into()))),
            ..Inode::default()
        };
        Entry::new(path, node)
    }

    pub fn symlink(path: impl AsRef<[u8]>, target: impl Into<BString>) -> Entry {
        let node = Inode {
            kind: tar::SYMLINK,
            mode: 0o777,
            link: target.into(),
            ..Inode::default()
        };
        Entry::new(path, node)
    }

    pub fn is_dir(&self) -> bool {
        self.kind == tar::DIR
    }
}

/// Adds the directories above the entries that are missing.
pub fn add_parents(entries: &mut Vec<Entry>) {
    let mut seen: HashSet<BString> = entries.iter().map(|e| e.path.clone()).collect();
    for i in 0..entries.len() {
        let path = entries[i].path.clone();
        let mut dir = parent(&path);
        while !dir.is_empty() && seen.insert(dir.into()) {
            entries.push(Entry::dir(dir, 0o755));
            dir = parent(dir);
        }
    }
}

/// Controls how a layer is written.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub compression: Compression,
    /// Replaces the time of every entry, in seconds since 1970.
    pub mtime: Option<i64>,
}

/// Parses the value of --mtime: seconds since 1970, or `preserve`.
pub fn parse_time(s: &str) -> Result<Option<i64>> {
    if s == "preserve" {
        return Ok(None);
    }
    // The rules have always accepted a fraction, e.g. 0.0, but tar has none.
    let (whole, fraction) = s.split_once('.').unwrap_or((s, ""));
    match whole.parse::<i64>() {
        Ok(n) if n >= 0 && fraction.bytes().all(|c| c.is_ascii_digit()) => Ok(Some(n)),
        _ => bail!(
            "invalid time {}, expected seconds since 1970 or preserve",
            quote(s)
        ),
    }
}

/// Writes the entries to a tar archive, sorted by path. Paths must be unique.
pub fn write<W: Write>(w: W, entries: &[Entry], opts: Options) -> Result<W> {
    let mut w = tar::Writer::new(Compressor::new(w, opts.compression)?);
    let mut sorted: Vec<&Entry> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    // The first path of an inode has its content, whichever had it in the input.
    let mut written: HashMap<*const Inode, &BString> = HashMap::new();
    for (i, e) in sorted.iter().enumerate() {
        if e.path.is_empty() {
            continue; // Every image has a root directory.
        }
        if i > 0 && sorted[i - 1].path == e.path {
            bail!("internal error: duplicate path {}", e.path);
        }
        let mut h = tar::Header {
            kind: e.kind,
            name: [
                b"./",
                &e.path[..],
                b"/"[usize::from(!e.is_dir())..].as_ref(),
            ]
            .concat()
            .into(),
            link: e.link.clone(),
            mode: e.mode & 0o7777,
            uid: e.uid,
            gid: e.gid,
            size: 0,
            mtime: opts.mtime.map_or(e.mtime, |t| (t, 0)),
            major: e.major,
            minor: e.minor,
            pax: e.pax.clone(),
        };
        let mut body = None;
        let first = *written.entry(Arc::as_ptr(&e.node)).or_insert(&e.path);
        if *first != e.path && e.kind == tar::REG {
            h.kind = tar::LINK;
            h.link = [b"./", &first[..]].concat().into();
            h.pax.clear();
        } else if let Some(blob) = &e.body {
            h.size = blob.size;
            body = Some(blob);
        }
        w.write_header(&h).context(&e.path)?;
        if let Some(body) = body {
            body.copy_to(&mut w).context(&e.path)?;
        }
    }
    w.finish()?.finish()
}

/// Writes the entries to a file.
pub fn write_file(name: &str, entries: &[Entry], opts: Options) -> Result<()> {
    create_file(name, |w| write(w, entries, opts).map(|_| ()))
}

/// Replaces a file with what a function writes, but only if it succeeds.
pub fn create_file(name: &str, f: impl FnOnce(&mut dyn Write) -> Result<()>) -> Result<()> {
    let dir = match Path::new(name).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let file = tempfile::Builder::new()
        .prefix(".distroless-tool-")
        .tempfile_in(dir)
        .map_err(|e| match e.raw_os_error() {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::new(e.kind(), io_cause(&e)),
        })
        .with_context(|| format!("create {name}"))?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    f(&mut w)?;
    let file = w.into_inner().map_err(io::IntoInnerError::into_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o644))?;
    }
    file.persist(name)
        .map_err(|e| e.error)
        .with_context(|| format!("rename to {name}"))?;
    Ok(())
}

/// The reason for an error that also has the random name of a temporary file.
fn io_cause(e: &io::Error) -> String {
    let source = e.get_ref().and_then(|inner| inner.source());
    match source.and_then(|s| s.downcast_ref::<io::Error>()) {
        Some(e) => crate::util::Error::from(io::Error::from(e.kind())).to_string(),
        None => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::err;
    use crate::testutil::*;

    fn pack(entries: &[Entry], opts: Options) -> Vec<u8> {
        write(Vec::new(), entries, opts).unwrap()
    }

    #[test]
    fn writes() {
        let file = Entry::file("/usr/bin/b", 0o4755, "body");
        let hard = Entry {
            path: "usr/bin/a".into(),
            node: file.node.clone(),
        };
        let fifo = Inode {
            kind: tar::FIFO,
            mode: 0o600,
            uid: 1,
            gid: 2,
            ..Inode::default()
        };
        let mut entries = vec![
            file,
            hard,
            Entry::symlink("usr/bin/c", "a"),
            Entry::new("run/fifo", fifo),
            Entry::dir("usr/bin", 0o700),
            Entry::dir("", 0o755),
        ];
        add_parents(&mut entries);
        let out = pack(&entries, Options::default());
        assert_eq!(
            read_tar(&out),
            [
                "d 0755 0:0 ./run/",
                "p 0600 1:2 ./run/fifo",
                "d 0755 0:0 ./usr/",
                "d 0700 0:0 ./usr/bin/",
                "f 4755 0:0 ./usr/bin/a body",
                "h 4755 0:0 ./usr/bin/b -> ./usr/bin/a",
                "l 0777 0:0 ./usr/bin/c -> a",
            ]
        );
        // The order of the entries does not matter.
        entries.reverse();
        assert!(pack(&entries, Options::default()) == out);
        let twice = [Entry::dir("a", 0), Entry::dir("a", 0)];
        want_error(
            write(io::sink(), &twice, Options::default()),
            "duplicate path a",
        );
    }

    #[test]
    fn metadata() {
        let long = "d/".repeat(150) + "file";
        let node = Inode {
            kind: tar::REG,
            mode: 0o644,
            mtime: (5, 0),
            uid: 3_000_000, // Does not fit in the octal field.
            pax: [("SCHILY.xattr.security.capability".into(), b"\x01\0".into())].into(),
            ..Inode::default()
        };
        let e = Entry::new(&long, node);
        for (mtime, want) in [(None, 5), (Some(7), 7)] {
            let out = pack(
                std::slice::from_ref(&e),
                Options {
                    mtime,
                    ..Options::default()
                },
            );
            let h = tar::Reader::new(&out[..]).next_entry().unwrap().unwrap();
            assert_eq!(h.name, format!("./{long}"));
            assert_eq!((h.mtime, h.uid), ((want, 0), 3_000_000));
            assert_eq!(
                h.pax
                    .get(&b"SCHILY.xattr.security.capability".as_bstr().to_owned()),
                Some(&b"\x01\0".into())
            );
        }
    }

    #[test]
    fn store() {
        let s = Store {
            limit: 4,
            ..Store::default()
        };
        let texts = ["abc", "too long for memory", "d", "", "in the file"];
        let blobs = texts.map(|t| {
            s.put(&mut format!("{t}rest").as_bytes(), t.len() as i64)
                .unwrap()
        });
        assert!(s.state.lock().unwrap().file.is_some());
        drop(s);
        for (blob, text) in blobs.iter().zip(texts) {
            for _ in 0..2 {
                let mut got = Vec::new();
                blob.copy_to(&mut got).unwrap();
                assert_eq!(got, text.as_bytes());
            }
            assert_eq!(
                crate::util::hex(&blob.sha256),
                crate::util::sha256_hex(text.as_bytes())
            );
        }
        for limit in [10, 1] {
            let s = Store {
                limit,
                ..Store::default()
            };
            assert!(
                s.put(&mut &b"a"[..], 3).is_err(),
                "a truncated blob is valid"
            );
        }
    }

    #[test]
    fn cleans() {
        for (name, want) in [
            ("./a/", "a"),
            ("/a//b/./c", "a/b/c"),
            (".", ""),
            ("/", ""),
            ("../../a", "a"),
            ("a/../../b", "b"),
        ] {
            assert_eq!(clean(name.as_bytes()), want);
        }
        assert_eq!(parent(b"a/b/c"), b"a/b");
        assert_eq!(parent(b"a"), b"");
    }

    #[test]
    fn times() {
        for (s, want) in [
            ("0", 0),
            ("1700000000", 1_700_000_000),
            ("0.0", 0),
            ("12.75", 12),
        ] {
            assert_eq!(parse_time(s).unwrap(), Some(want));
        }
        assert_eq!(parse_time("preserve").unwrap(), None);
        for s in ["", "-1", "now", "1.x"] {
            assert!(parse_time(s).is_err(), "{s:?} is valid");
        }
    }

    #[test]
    fn creates_files() {
        let dir = TempDir::new();
        let name = dir.path("out");
        let put = |text: &str, result: Result<()>| {
            create_file(&name, |w| {
                w.write_all(text.as_bytes())?;
                result
            })
        };
        let read = || fs::read_to_string(&name).unwrap();
        put("old", Ok(())).unwrap();
        want_error(put("broken", Err(err!("failed"))), "failed");
        assert_eq!(read(), "old");
        put("new", Ok(())).unwrap();
        assert_eq!(read(), "new");
        assert_eq!(fs::read_dir(dir.path("")).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&name).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
        let missing = dir.path("missing/out");
        want_error(write_file(&missing, &[], Options::default()), "create ");
    }
}
