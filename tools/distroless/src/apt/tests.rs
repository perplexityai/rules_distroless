//! Tests with a small server.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use pgp::armor::BlockType;
use pgp::packet::SignatureType;

use super::*;
use crate::lock::Lockfile;
use crate::pgp::tests::{CREATED, TestKey, armored, ed25519, sign, sign_inline};
use crate::testutil::{TempDir, compress, want_error};
use crate::util::{Result, sha256_hex};

const NOW: i64 = CREATED + 366 * 24 * 3600; // 2025-01-01
pub const SUM: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Makes a stanza of a Packages file. The fields are like "Depends: b".
pub fn pkg(name: &str, version: &str, fields: &[&str]) -> String {
    let fields: String = fields.iter().map(|field| format!("{field}\n")).collect();
    format!(
        "Package: {name}\nVersion: {version}\nArchitecture: amd64\n{fields}Filename: pool/{name}_{version}.deb\nSize: 5\nSHA256: {SUM}\n\n"
    )
}

pub struct Request {
    pub head: String,
}

impl Request {
    pub fn path(&self) -> &str {
        self.head.split(' ').nth(1).unwrap()
    }

    /// The user and the password.
    pub fn login(&self) -> String {
        let login = self.head.lines().find_map(|line| {
            let (name, value) = line.split_once(": ")?;
            name.eq_ignore_ascii_case("authorization")
                .then(|| value.strip_prefix("Basic "))?
        });
        let login = login.map(|login| base64::prelude::BASE64_STANDARD.decode(login).unwrap());
        String::from_utf8(login.unwrap_or_default()).unwrap()
    }
}

pub struct Reply {
    pub status: u16,
    pub location: String,
    pub body: Vec<u8>,
    /// Another length than that of the body.
    pub length: Option<usize>,
}

impl Reply {
    pub fn status(status: u16) -> Reply {
        Reply {
            status,
            location: String::new(),
            body: Vec::new(),
            length: None,
        }
    }

    pub fn ok(body: impl AsRef<[u8]>) -> Reply {
        Reply {
            body: body.as_ref().into(),
            ..Reply::status(200)
        }
    }

    pub fn redirect(target: &str) -> Reply {
        Reply {
            location: format!("Location: {target}\r\n"),
            ..Reply::status(302)
        }
    }
}

/// Serves on a port of its own, and records the paths of the requests.
pub struct Server {
    pub url: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    /// The handler gets how often its path was requested so far.
    pub fn new(handler: impl Fn(&Request, usize) -> Reply + Send + Sync + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server {
            url: format!("http://{}", listener.local_addr().unwrap()),
            requests: Arc::default(),
        };
        let requests = server.requests.clone();
        let handler = Arc::new(handler);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (requests, handler) = (requests.clone(), handler.clone());
                std::thread::spawn(move || Self::serve(&stream, &requests, &*handler));
            }
        });
        server
    }

    fn serve(
        mut stream: &TcpStream,
        requests: &Mutex<Vec<String>>,
        handler: &dyn Fn(&Request, usize) -> Reply,
    ) -> Option<()> {
        let mut reader = BufReader::new(stream);
        loop {
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                if reader.read_line(&mut head).ok()? == 0 {
                    return None;
                }
            }
            let request = Request { head };
            let n = {
                let mut requests = requests.lock().unwrap();
                requests.push(request.path().into());
                requests.iter().filter(|p| *p == request.path()).count()
            };
            let r = handler(&request, n);
            let length = r.length.unwrap_or(r.body.len());
            let mut out = format!(
                "HTTP/1.1 {} X\r\n{}Content-Length: {length}\r\n\r\n",
                r.status, r.location
            )
            .into_bytes();
            out.extend(&r.body);
            stream.write_all(&out).ok()?;
            if length != r.body.len() {
                return None;
            }
        }
    }

    fn files(files: &Repository) -> Server {
        let files = files.clone();
        Server::new(move |request, _| {
            files
                .get(request.path())
                .map_or(Reply::status(404), Reply::ok)
        })
    }

    pub fn count(&self, path: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|p| *p == path)
            .count()
    }

    fn requested(&self, part: &str) -> bool {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.contains(part))
    }
}

/// The files of a server by their path.
type Repository = HashMap<String, Vec<u8>>;

const IN_RELEASE: &str = "/dists/stable/InRelease";
const RELEASE: &str = "/dists/stable/Release";

/// Adds a Packages file with the given compressions.
fn add(r: &mut Repository, arch: &str, packages: &str, extensions: &[&str]) {
    for ext in extensions {
        let name = format!("/dists/stable/main/binary-{arch}/Packages{ext}");
        r.insert(name, compress(packages.as_bytes(), ext));
    }
}

/// Makes the Release file of the suite, with the hashes of its files.
fn release(r: &Repository, fields: &str) -> String {
    let mut text = format!("Suite: stable\n{fields}SHA256:\n");
    for (path, data) in r {
        if let Some(name) = path
            .strip_prefix("/dists/stable/")
            .filter(|name| name.contains("Packages"))
        {
            text += &format!(" {} {} {name}\n", sha256_hex(data), data.len());
        }
    }
    text
}

struct Fixture {
    key: TestKey,
    /// Has the file key.gpg.
    dir: TempDir,
    /// More fields of the source, in YAML.
    source: &'static str,
}

impl Fixture {
    fn new() -> Fixture {
        let (key, dir) = (ed25519(), TempDir::new());
        dir.write("key.gpg", &key.public);
        Fixture {
            key,
            dir,
            source: "gpg_keys: [key.gpg]",
        }
    }

    fn sign(&self, r: &mut Repository, fields: &str) {
        r.insert(
            IN_RELEASE.into(),
            sign_inline(&release(r, fields), NOW, &[&self.key]),
        );
    }

    fn simple(&self) -> Repository {
        let mut r = Repository::new();
        add(&mut r, "amd64", &pkg("a", "1", &[]), &[".xz", ".gz"]);
        self.sign(&mut r, "");
        r
    }

    fn lock(&self, urls: &[&str]) -> (Result<Lockfile>, Vec<String>) {
        let text = format!(
            "sources: [{{urls: ['{}'], suites: [stable], components: [main], architectures: [amd64], {}}}]\npackages: [a]",
            urls.join("', '"),
            self.source
        );
        let m = Manifest::parse(text.as_bytes()).unwrap();
        let warnings = Mutex::new(Vec::new());
        let resolver = Resolver {
            fetcher: Fetcher {
                backoff: Duration::from_millis(1),
                ..Fetcher::default()
            },
            now: NOW,
            dir: self.dir.path("").into(),
            warn: &|w| warnings.lock().unwrap().push(w.into()),
        };
        let result = resolver.lock(&m, b"manifest");
        (result, warnings.into_inner().unwrap())
    }

    fn lock_files(&self, r: &Repository) -> Result<Lockfile> {
        self.lock(&[&Server::files(r).url]).0
    }
}

#[test]
fn load() {
    let mut f = Fixture::new();
    let r = f.simple();
    let s = Server::files(&r);
    let (l, warnings) = f.lock(&[&s.url]);
    let l = l.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(
        l.packages["stable/a:amd64=1"].urls,
        [format!("{}/pool/a_1.deb", s.url)]
    );
    assert_eq!(l.manifest_sha256, sha256_hex(b"manifest"));
    assert_eq!(l.sources.len(), 1);
    assert_eq!(l.sources[0].suite, "stable");
    assert!(l.sources[0].indices.is_empty());
    assert!(s.requested("Packages.xz") && !s.requested("Packages.gz"));

    f.source = "gpg_keys: [key.gpg], reproducible: true";
    let l = f.lock(&[&s.url]).0.unwrap();
    let [i] = l.sources[0].indices.as_slice() else {
        panic!("the indices are {:?}", l.sources[0].indices);
    };
    assert_eq!(i.path, "dists/stable/main/binary-amd64/Packages.xz");
    assert_eq!(i.size as usize, r[&format!("/{}", i.path)].len());
}

#[test]
fn compressions() {
    let f = Fixture::new();
    let all = [".zst", ".xz", ".gz", "", ".bz2"];
    for i in 0..all.len() {
        let mut r = Repository::new();
        add(&mut r, "amd64", &pkg("a", "1", &[]), &all[i..]);
        f.sign(&mut r, "");
        let s = Server::files(&r);
        f.lock(&[&s.url]).0.unwrap();
        let want = format!("/dists/stable/main/binary-amd64/Packages{}", all[i]);
        assert_eq!(*s.requests.lock().unwrap().last().unwrap(), want);
    }

    // A server does not have to have all files of the Release file.
    let mut r = f.simple();
    r.remove("/dists/stable/main/binary-amd64/Packages.xz");
    f.lock_files(&r).unwrap();
}

#[test]
fn by_hash() {
    let f = Fixture::new();
    let mut r = Repository::new();
    add(&mut r, "amd64", &pkg("a", "1", &[]), &[".gz"]);
    f.sign(&mut r, "Acquire-By-Hash: yes\n");
    let dir = "/dists/stable/main/binary-amd64";
    let data = r
        .insert(format!("{dir}/Packages.gz"), b"a newer version".into())
        .unwrap();
    r.insert(format!("{dir}/by-hash/SHA256/{}", sha256_hex(&data)), data);
    f.lock_files(&r).unwrap();
}

/// Changes the content of all Packages files.
fn change_packages(r: &mut Repository, change: impl Fn(&str, &[u8]) -> Vec<u8>) {
    for (path, data) in r.iter_mut().filter(|(path, _)| path.contains("Packages")) {
        *data = change(path, data);
    }
}

#[test]
fn mirrors() {
    let f = Fixture::new();
    let good = Server::files(&f.simple());
    let mut broken = f.simple();
    broken.insert(
        IN_RELEASE.into(),
        sign_inline("Suite: stable\n", NOW, &[&ed25519()]),
    );
    let mut tampered = f.simple();
    change_packages(&mut tampered, |path, _| {
        compress(pkg("a", "666", &[]).as_bytes(), &path[path.len() - 3..])
    });
    let empty = Server::files(&Repository::new());
    let (broken, tampered) = (Server::files(&broken), Server::files(&tampered));
    for bad in [&empty.url, &broken.url, &tampered.url, "http://127.0.0.1:1"] {
        let l = f.lock(&[bad, &good.url]).0.unwrap();
        let want = [bad, &good.url].map(|url| format!("{url}/pool/a_1.deb"));
        assert_eq!(l.packages["stable/a:amd64=1"].urls, want);
    }

    want_error(f.lock(&[&tampered.url]).0, "Packages.xz");
    let mut same_size = f.simple();
    change_packages(&mut same_size, |_, data| vec![0; data.len()]);
    let e = f.lock_files(&same_size).unwrap_err().to_string();
    assert!(
        e.contains("SHA256 is") && e.contains("but Release has"),
        "{e}"
    );
    let e = f
        .lock(&[&broken.url, &empty.url])
        .0
        .unwrap_err()
        .to_string();
    for want in ["suite stable", "GPG verification failed", "not found"] {
        assert!(e.contains(want), "{e}");
    }
}

#[test]
fn signatures() {
    let mut f = Fixture::new();
    let other = ed25519();
    let detached = |r: &mut Repository, key: &TestKey, armor: bool| {
        r.remove(IN_RELEASE);
        let text = release(r, "");
        let mut signature = sign(&key.secret, SignatureType::Binary, &text, NOW);
        if armor {
            signature = armored(&signature, BlockType::Signature);
        }
        r.insert(RELEASE.into(), text.into());
        r.insert(format!("{RELEASE}.gpg"), signature);
    };
    let tamper = |r: &Repository, name: &str| {
        let text = String::from_utf8(r[name].clone()).unwrap();
        text.replacen("Suite: stable", "Suite: staple", 1)
            .into_bytes()
    };
    for armor in [false, true] {
        let mut r = f.simple();
        detached(&mut r, &f.key, armor);
        f.lock_files(&r).unwrap();
    }
    let mut cases = Vec::new();
    let mut r = f.simple();
    detached(&mut r, &other, true);
    cases.push((r, "is not in the keyring"));

    let mut r = f.simple();
    detached(&mut r, &f.key, true);
    r.insert(RELEASE.into(), tamper(&r, RELEASE));
    cases.push((r, "the signature is invalid"));

    let mut r = f.simple();
    detached(&mut r, &f.key, true);
    r.remove("/dists/stable/Release.gpg");
    cases.push((r, "there is no signature"));

    let mut r = f.simple();
    r.insert(
        IN_RELEASE.into(),
        sign_inline(&release(&r, ""), NOW, &[&other]),
    );
    cases.push((r, "is not in the keyring"));

    let mut r = f.simple();
    r.insert(IN_RELEASE.into(), tamper(&r, IN_RELEASE));
    cases.push((r, "the signature is invalid"));

    // The good file must not replace the one with the bad signature.
    let mut r = f.simple();
    let bad = tamper(&r, IN_RELEASE);
    detached(&mut r, &f.key, true);
    r.insert(IN_RELEASE.into(), bad);
    cases.push((r, "the signature is invalid"));

    for (r, want) in cases {
        let e = f.lock_files(&r).unwrap_err().to_string();
        assert!(
            e.contains("GPG verification failed") && e.contains(want),
            "{e}, want {want}"
        );
    }

    f.source = "gpg_keys: [missing.gpg]";
    let s = Server::files(&f.simple());
    let e = f.lock(&[&s.url]).0.unwrap_err().to_string();
    assert!(
        e.contains("GPG verification failed") && e.contains("missing.gpg"),
        "{e}"
    );
    assert!(!s.requested(""), "it downloads files without a key");
}

#[test]
fn unsigned() {
    let mut f = Fixture::new();
    let mut r = f.simple();
    r.remove(IN_RELEASE);
    f.source = "allow_unsigned: true";

    let (l, warnings) = f.lock(&[&Server::files(&r).url]);
    assert_eq!(l.unwrap().packages.len(), 1);
    assert_eq!(
        warnings,
        ["suite stable has no Release file: not found; its packages cannot be checked"]
    );

    // With a Release file, the hashes have to match.
    r.insert(RELEASE.into(), release(&r, "").into());
    let (l, warnings) = f.lock(&[&Server::files(&r).url]);
    l.unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    change_packages(&mut r, |_, _| b"Package: b\n".into());
    want_error(f.lock_files(&r), "but Release has");
}

#[test]
fn release_file() {
    let f = Fixture::new();
    let good = format!("SHA256:\n {SUM} 1 main/x\n");
    for (text, want, warning) in [
        ("Suite: stable\n", "no SHA256 hashes", ""),
        (
            "Suite: stable\nSHA256:\n abc 1 main/x\n",
            "invalid line",
            "",
        ),
        (
            &format!("Suite: stable\nSHA256:\n {SUM} -1 main/x\n"),
            "invalid line",
            "",
        ),
        (
            &format!("Suite: stable\n{good}"),
            "no index for the component main and the architecture amd64",
            "",
        ),
        (
            &format!("Suite: oldstable\nCodename: old\n{good}"),
            "no index",
            "says that it is oldstable (old)",
        ),
        (
            &format!(
                "Suite: x\nCodename: stable\nValid-Until: Sat, 01 Jun 2024 00:00:00 UTC\n{good}"
            ),
            "no index",
            "outdated",
        ),
        ("garbage\n", "invalid Release file", ""),
    ] {
        let r = Repository::from([(IN_RELEASE.into(), sign_inline(text, NOW, &[&f.key]))]);
        let (l, warnings) = f.lock(&[&Server::files(&r).url]);
        want_error(l, want);
        let warnings = warnings.join("\n");
        assert_eq!(warnings.is_empty(), warning.is_empty(), "{warnings}");
        assert!(warnings.contains(warning), "{warnings}");
    }
}

#[test]
fn architecture_all() {
    let f = Fixture::new();
    let all = pkg("a", "1", &[]).replace("amd64", "all");
    let mut r = Repository::new();
    add(&mut r, "amd64", &pkg("b", "1", &[]), &[".gz"]);
    add(&mut r, "all", &all, &[".gz"]);
    f.sign(&mut r, "Architectures: all amd64\n");
    assert!(
        f.lock_files(&r)
            .unwrap()
            .packages
            .contains_key("stable/a:amd64=1")
    );

    // Debian has these packages in both files, and says so.
    add(&mut r, "amd64", &all, &[".gz"]);
    f.sign(
        &mut r,
        "Architectures: all amd64\nNo-Support-for-Architecture-all: Packages\n",
    );
    let s = Server::files(&r);
    f.lock(&[&s.url]).0.unwrap();
    assert!(!s.requested("binary-all"));
}

#[test]
fn local_repository() {
    let f = Fixture::new();
    let dir = TempDir::new();
    for (path, data) in f.simple() {
        let path = dir.path(&format!("with space{path}"));
        std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
    }
    let path = dir.path("with%20space").replace('\\', "/");
    let url = format!("file:///{}", path.trim_start_matches('/'));
    let l = f.lock(&[&url]).0.unwrap();
    assert_eq!(
        l.packages["stable/a:amd64=1"].urls,
        [format!("{url}/pool/a_1.deb")]
    );
}
