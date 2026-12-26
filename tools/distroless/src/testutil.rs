//! Builds packages and archives for tests.

use std::io::{Read, Write};

use crate::tar;
use crate::util::Result;

/// A directory that is removed at the end of the test.
pub struct TempDir(tempfile::TempDir);

impl TempDir {
    pub fn new() -> Self {
        TempDir(tempfile::tempdir().unwrap())
    }

    pub fn path(&self, name: &str) -> String {
        self.0.path().join(name).to_str().unwrap().into()
    }

    /// Writes a file, and returns its path.
    pub fn write(&self, name: &str, data: impl AsRef<[u8]>) -> String {
        let path = self.path(name);
        std::fs::write(&path, data).unwrap();
        path
    }
}

/// Reads the files in a text of testdata/generate.sh, which describes the format. Every file
/// starts with a line like `== name`.
pub fn fixtures(text: &'static str) -> Vec<(&'static str, Vec<u8>)> {
    text.split("\n== ")
        .skip(1)
        .map(|file| {
            let (name, text) = file.split_once('\n').unwrap();
            (name, unescape(&text.replace('\n', "")))
        })
        .collect()
}

fn unescape(mut text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(c) = text.chars().next() {
        if let Some(rest) = text.strip_prefix("\\n") {
            out.push(b'\n');
            text = rest;
        } else if let Some(rest) = text.strip_prefix("\\x") {
            let (byte, rest) = rest.split_at(2);
            out.push(u8::from_str_radix(byte, 16).unwrap());
            text = rest;
        } else if let Some(rest) = text.strip_prefix('{') {
            let (zeros, rest) = rest.split_once('}').unwrap();
            out.resize(out.len() + zeros.parse::<usize>().unwrap(), 0);
            text = rest;
        } else {
            assert!(c.is_ascii() && c != '\\', "invalid text: {c:?}");
            out.push(c as u8);
            text = &text[1..];
        }
    }
    out
}

/// The modification time of entries.
pub const TIME: i64 = 1_700_000_000;

/// An entry of an archive.
pub type File = (tar::Header, Vec<u8>);

/// Makes a file, or a directory if the name ends with a slash.
pub fn file(name: &str, body: &str) -> File {
    let dir = name.ends_with('/');
    let h = tar::Header {
        kind: if dir { tar::DIR } else { tar::REG },
        name: name.into(),
        mode: if dir { 0o755 } else { 0o644 },
        size: body.len() as i64,
        mtime: (TIME, 0),
        ..tar::Header::default()
    };
    (h, body.into())
}

/// Changes the metadata of a file.
pub fn with(mut file: File, f: impl FnOnce(&mut tar::Header)) -> File {
    f(&mut file.0);
    file
}

pub fn symlink(name: &str, target: &str) -> File {
    with(file(name, ""), |h| {
        (h.kind, h.link) = (tar::SYMLINK, target.into())
    })
}

pub fn hard_link(name: &str, target: &str) -> File {
    with(file(name, ""), |h| {
        (h.kind, h.link) = (tar::LINK, target.into())
    })
}

pub fn make_tar(files: &[File]) -> Vec<u8> {
    let mut w = tar::Writer::new(Vec::new());
    for (h, body) in files {
        w.write_header(h).unwrap();
        w.write_all(body).unwrap();
    }
    w.finish().unwrap()
}

/// Compresses data for an extension.
pub fn compress(data: &[u8], ext: &str) -> Vec<u8> {
    match ext {
        "" => data.to_vec(),
        ".gz" => {
            let mut w = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        ".xz" => {
            let options = lzma_rust2::XzOptions::with_preset(1);
            let mut w = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        ".lzma" => {
            let options = lzma_rust2::LzmaOptions::with_preset(1);
            let mut w = lzma_rust2::LzmaWriter::new_use_header(Vec::new(), &options, None).unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        ".zst" => {
            let mut w = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
            w.include_checksum(true).unwrap();
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        ".bz2" => {
            let mut w = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
            w.write_all(data).unwrap();
            w.finish().unwrap()
        }
        _ => panic!("no writer for {ext}"),
    }
}

/// Makes an ar archive.
pub fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        out.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                "100644",
                data.len()
            )
            .as_bytes(),
        );
        out.extend_from_slice(data);
        if data.len() % 2 != 0 {
            out.push(b'\n');
        }
    }
    out
}

/// Makes a Debian package. The extension is the compression of both archives.
pub fn deb(control: &str, ext: &str, files: &[File]) -> Vec<u8> {
    ar(&[
        ("debian-binary", b"2.0\n"),
        (
            &format!("control.tar{ext}"),
            &compress(&control_tar(control), ext),
        ),
        (&format!("data.tar{ext}"), &compress(&make_tar(files), ext)),
    ])
}

/// Makes the control archive of a package.
pub fn control_tar(control: &str) -> Vec<u8> {
    make_tar(&[
        file("./", ""),
        file("./control", control),
        file("./md5sums", "0  usr/file\n"),
    ])
}

/// Makes a control file. The last argument has more fields.
pub fn control(name: &str, version: &str, arch: &str, more: &str) -> String {
    format!("Package: {name}\nVersion: {version}\nArchitecture: {arch}\n{more}")
}

/// Reads an uncompressed tar archive. Every entry is a line with its type, mode,
/// owner, path, link and content.
pub fn read_tar(data: &[u8]) -> Vec<String> {
    let mut r = tar::Reader::new(data);
    let mut lines = Vec::new();
    while let Some(h) = r.next_entry().unwrap() {
        let mut body = Vec::new();
        r.read_to_end(&mut body).unwrap();
        let kind = match h.kind {
            tar::REG => "f",
            tar::DIR => "d",
            tar::SYMLINK => "l",
            tar::LINK => "h",
            tar::FIFO => "p",
            tar::CHAR => "c",
            _ => "?",
        };
        let mut line = format!("{kind} {:04o} {}:{} {}", h.mode, h.uid, h.gid, h.name);
        if !h.link.is_empty() {
            line += &format!(" -> {}", h.link);
        }
        if !body.is_empty() {
            line += &format!(" {}", String::from_utf8_lossy(&body));
        }
        lines.push(line);
    }
    lines
}

/// Checks that an error has a text.
#[track_caller]
pub fn want_error<T>(got: Result<T>, want: &str) {
    match got {
        Ok(_) => panic!("no error, want one with {want:?}"),
        Err(e) => assert!(
            e.to_string().contains(want),
            "error {:?} does not have {want:?}",
            e.to_string()
        ),
    }
}
