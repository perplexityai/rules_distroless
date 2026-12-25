//! Reads Debian packages and compressed tar archives.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};

use bstr::ByteSlice;

use crate::util::{Context, Error, Result, open, quote};
use crate::{bail, layer, tar};

/// Detects the compression from the first bytes. Data without a known signature is
/// returned as it is.
pub fn decompress<'a>(r: impl Read + 'a) -> Result<Box<dyn Read + 'a>> {
    let mut r = BufReader::with_capacity(1 << 16, r);
    // A pipe or a network filesystem can return less than the buffer has room for.
    let mut head = Vec::new();
    (&mut r).take(6).read_to_end(&mut head)?;
    let r = BufReader::with_capacity(1 << 16, io::Cursor::new(head.clone()).chain(r));
    Ok(if head.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::bufread::MultiGzDecoder::new(r))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let mut r = zstd::stream::read::Decoder::with_buffer(r)?;
        r.window_log_max(30)?;
        Box::new(r)
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        Box::new(lzma_rust2::XzReader::new(r, true))
    } else if head.starts_with(b"BZh") {
        Box::new(bzip2::bufread::MultiBzDecoder::new(r))
    } else if head.starts_with(&[0x5d, 0, 0]) {
        Box::new(lzma_rust2::LzmaReader::new_mem_limit(r, u32::MAX, None)?)
    } else {
        Box::new(r)
    })
}

/// The format of an output file, of those that OCI layers can have.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Compression {
    #[default]
    None,
    Gzip,
    Zstd,
}

impl Compression {
    /// Returns the compression with the given name. With "" or "auto" it depends on
    /// the extension of the path.
    pub fn new(name: &str, path: &str) -> Result<Compression> {
        let has = |ends: &[&str]| ends.iter().any(|end| path.ends_with(end));
        Ok(match name {
            "none" => Compression::None,
            "gzip" => Compression::Gzip,
            "zstd" => Compression::Zstd,
            "" | "auto" if has(&[".gz", ".tgz"]) => Compression::Gzip,
            "" | "auto" if has(&[".zst", ".tzst"]) => Compression::Zstd,
            "" | "auto" if has(&[".tar"]) => Compression::None,
            "" | "auto" => bail!(
                "cannot tell the compression of {} from its extension (.tar, .tar.gz or .tar.zst), set --compression",
                quote(path)
            ),
            _ => bail!(
                "unknown compression {}, expected auto, none, gzip or zstd",
                quote(name)
            ),
        })
    }
}

/// Compresses what is written to it. The output depends only on the input.
pub enum Compressor<W: Write> {
    None(W),
    Gzip(flate2::write::GzEncoder<W>),
    Zstd(zstd::stream::write::Encoder<'static, W>),
}

impl<W: Write> Compressor<W> {
    pub fn new(w: W, c: Compression) -> Result<Self> {
        Ok(match c {
            Compression::None => Compressor::None(w),
            // The header has no name and no time unless they are set. The operating
            // system is a part of it too, and must not depend on that of the user.
            Compression::Gzip => Compressor::Gzip(
                flate2::GzBuilder::new()
                    .operating_system(255)
                    .write(w, flate2::Compression::new(6)),
            ),
            Compression::Zstd => {
                let mut w = zstd::stream::write::Encoder::new(w, 3)?;
                w.include_checksum(true)?;
                Compressor::Zstd(w)
            }
        })
    }

    pub fn finish(self) -> Result<W> {
        Ok(match self {
            Compressor::None(w) => w,
            Compressor::Gzip(w) => w.finish()?,
            Compressor::Zstd(w) => w.finish()?,
        })
    }
}

impl<W: Write> Write for Compressor<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Compressor::None(w) => w.write(buf),
            Compressor::Gzip(w) => w.write(buf),
            Compressor::Zstd(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Compressor::None(w) => w.flush(),
            Compressor::Gzip(w) => w.flush(),
            Compressor::Zstd(w) => w.flush(),
        }
    }
}

const AR_MAGIC: &[u8; 8] = b"!<arch>\n";

/// A file in an ar archive.
#[derive(Debug, PartialEq)]
pub struct Member {
    pub name: String,
    offset: u64,
    size: u64,
}

impl Member {
    pub fn open<R: Read + Seek>(&self, mut r: R) -> Result<io::Take<R>> {
        r.seek(SeekFrom::Start(self.offset))?;
        Ok(r.take(self.size))
    }
}

/// Lists the members of an ar archive.
pub fn read_ar(r: &mut (impl Read + Seek)) -> Result<Vec<Member>> {
    let size = r.seek(SeekFrom::End(0))?;
    r.seek(SeekFrom::Start(0))?;
    let mut magic = [0; AR_MAGIC.len()];
    if r.read_exact(&mut magic).is_err() || &magic != AR_MAGIC {
        bail!("not an ar archive");
    }
    let mut members = Vec::new();
    let mut offset = magic.len() as u64;
    while offset < size {
        let mut header = [0; 60];
        r.seek(SeekFrom::Start(offset))?;
        r.read_exact(&mut header)
            .with_context(|| format!("ar archive is truncated in the header at offset {offset}"))?;
        if &header[58..] != b"`\n" {
            bail!("ar archive has an invalid header at offset {offset}");
        }
        offset += header.len() as u64;
        let length = header[48..58]
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&n| n <= size.saturating_sub(offset));
        let Some(length) = length else {
            bail!(
                "ar archive has an invalid member size {}",
                quote(&header[48..58])
            );
        };
        let name = header[..16].trim_end_with(|c| c == ' ');
        members.push(Member {
            name: name
                .strip_suffix(b"/")
                .unwrap_or(name)
                .to_str_lossy()
                .into(),
            offset,
            size: length,
        });
        offset += length + length % 2;
    }
    Ok(members)
}

/// The content of a control archive.
#[derive(Debug, Default)]
pub struct Control {
    pub control: Vec<u8>,
    /// The `md5sums` file, if there is one.
    pub md5sums: Option<Vec<u8>>,
}

impl Control {
    /// Reads a control archive that was extracted from its package.
    pub fn open(name: &str) -> Result<Control> {
        Control::read(open(name)?).context(name)
    }

    /// Reads a control archive with any compression.
    pub fn read(r: impl Read) -> Result<Control> {
        let mut control = None;
        let mut md5sums = None;
        each_entry(r, |h, body| {
            let file = match &layer::clean(&h.name)[..] {
                b"control" => &mut control,
                b"md5sums" => &mut md5sums,
                _ => return Ok(()),
            };
            body.read_to_end(file.insert(Vec::new()))?;
            Ok(())
        })?;
        match control {
            Some(control) => Ok(Control { control, md5sums }),
            None => bail!("control archive has no control file"),
        }
    }
}

/// An opened package or tar archive.
#[derive(Debug)]
pub struct Input {
    path: String,
    /// The control archive, if the file is a Debian package.
    pub control: Option<Control>,
    file: File,
    data: Option<Member>,
}

impl Input {
    /// Opens a .deb, or a tar archive with any compression.
    pub fn open(name: &str) -> Result<Input> {
        let mut input = Input {
            path: name.into(),
            control: None,
            file: open(name)?,
            data: None,
        };
        input.read_members().context(name)?;
        Ok(input)
    }

    fn read_members(&mut self) -> Result<()> {
        let mut head = Vec::new();
        (&self.file)
            .take(AR_MAGIC.len() as u64)
            .read_to_end(&mut head)?;
        if head != AR_MAGIC {
            self.file.seek(SeekFrom::Start(0))?;
            return Ok(());
        }
        let mut members = read_ar(&mut self.file)?.into_iter();
        let Some(first) = members.next().filter(|m| m.name == "debian-binary") else {
            bail!("not a Debian package: the first member is not debian-binary");
        };
        let mut version = Vec::new();
        first.open(&self.file)?.take(64).read_to_end(&mut version)?;
        if !version.starts_with(b"2.") {
            bail!(
                "unsupported Debian package format {}",
                quote(version.trim())
            );
        }
        let is = |m: &Member, stem: &str| {
            m.name
                .strip_prefix(stem)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
        };
        for m in members {
            if self.control.is_none() && is(&m, "control.tar") {
                self.control = Some(Control::read(m.open(&self.file)?).context(&m.name)?);
            } else if self.data.is_none() && is(&m, "data.tar") {
                self.data = Some(m);
            }
        }
        if self.control.is_none() {
            bail!("Debian package has no control archive");
        }
        if self.data.is_none() {
            bail!("Debian package has no data archive");
        }
        Ok(())
    }

    /// Returns the SHA256 of the file itself, not of its data archive.
    pub fn sha256(&mut self) -> Result<String> {
        use sha2::Digest;
        self.file.seek(SeekFrom::Start(0))?;
        let mut hash = sha2::Sha256::new();
        let mut r = BufReader::with_capacity(1 << 16, &self.file);
        loop {
            let data = r.fill_buf()?;
            if data.is_empty() {
                break;
            }
            hash.update(data);
            let n = data.len();
            r.consume(n);
        }
        self.file.seek(SeekFrom::Start(0))?;
        Ok(crate::util::hex(&hash.finalize()))
    }

    /// Calls a function for every entry of the data archive.
    pub fn each(&self, f: impl FnMut(&tar::Header, &mut dyn Read) -> Result<()>) -> Result<()> {
        match &self.data {
            Some(m) => m.open(&self.file).and_then(|r| each_entry(r, f)),
            None => each_entry(&self.file, f),
        }
        .context(&self.path)
    }
}

fn each_entry(
    r: impl Read,
    mut f: impl FnMut(&tar::Header, &mut dyn Read) -> Result<()>,
) -> Result<()> {
    let mut r = tar::Reader::new(decompress(r)?);
    while let Some(h) = r.next_entry()? {
        f(&h, &mut r)?;
    }
    // Read to the end, so that the decompressor checks its checksum.
    io::copy(&mut r.into_inner(), &mut io::sink()).map_err(Error::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::*;

    const CONTROL: &str = "Package: a\nVersion: 1\nArchitecture: all\n";

    fn names(path: &str) -> Vec<String> {
        let mut got = Vec::new();
        Input::open(path)
            .unwrap()
            .each(|h, r| {
                let mut body = String::new();
                r.read_to_string(&mut body)?;
                got.push(format!("{}={body}", h.name));
                Ok(())
            })
            .unwrap();
        got
    }

    #[test]
    fn packages() {
        let dir = TempDir::new();
        for ext in ["", ".gz", ".xz", ".zst", ".bz2", ".lzma"] {
            let path = dir.write(
                "a.deb",
                deb(CONTROL, ext, &[file("./usr/", ""), file("./usr/a", "x")]),
            );
            let control = Input::open(&path).unwrap().control.unwrap();
            assert_eq!(control.control, CONTROL.as_bytes());
            assert!(control.md5sums.is_some());
            assert_eq!(names(&path), ["./usr/=", "./usr/a=x"], "{ext}");
        }
        // GNU ar adds a slash.
        let path = dir.write(
            "a.deb",
            ar(&[
                ("debian-binary/", b"2.0\n"),
                ("control.tar/", &control_tar(CONTROL)),
                ("_gpgorigin/", b"x"),
                ("data.tar/", &make_tar(&[file("a", "x")])),
            ]),
        );
        assert_eq!(names(&path), ["a=x"]);
    }

    #[test]
    fn tars() {
        let dir = TempDir::new();
        for ext in ["", ".gz", ".xz", ".zst", ".bz2", ".lzma"] {
            // The name does not matter.
            let data = compress(&make_tar(&[file("a", "x")]), ext);
            assert_eq!(names(&dir.write("file", data)), ["a=x"], "{ext}");
        }
        assert!(names(&dir.write("empty.tar", "")).is_empty());
    }

    #[test]
    fn streams_can_be_concatenated() {
        for ext in [".gz", ".xz", ".zst", ".bz2"] {
            let data = [compress(b"one ", ext), compress(b"two", ext)].concat();
            let mut got = String::new();
            decompress(&data[..])
                .unwrap()
                .read_to_string(&mut got)
                .unwrap();
            assert_eq!(got, "one two", "{ext}");
        }
    }

    #[test]
    fn dpkg_deb() {
        let dir = TempDir::new();
        let root = dir.path("a");
        std::fs::create_dir_all(dir.path("a/DEBIAN")).unwrap();
        dir.write(
            "a/DEBIAN/control",
            format!("{CONTROL}Maintainer: a <a@example.com>\nDescription: a\n"),
        );
        dir.write("a/file", "x");
        for compression in ["none", "gzip", "xz", "zstd"] {
            let out = dir.path(&format!("{compression}.deb"));
            let status = std::process::Command::new("dpkg-deb")
                .arg(format!("-Z{compression}"))
                .args(["--root-owner-group", "--build", &root, &out])
                .output();
            if status.is_ok_and(|o| o.status.success()) {
                assert_eq!(names(&out), ["./=", "./file=x"], "{compression}");
            }
        }
    }

    #[test]
    fn invalid_packages() {
        let version: (&str, &[u8]) = ("debian-binary", b"2.0\n");
        let (ctl, empty) = (control_tar(CONTROL), make_tar(&[]));
        let ctl = ("control.tar", &ctl[..]);
        let data = ("data.tar", &empty[..]);
        let whole = deb(CONTROL, ".gz", &[file("a", "x")]);
        let mut bad_size = ar(&[version]);
        bad_size[8 + 48..][..10].copy_from_slice(b"999       ");
        let mut bad_magic = ar(&[version]);
        bad_magic[8 + 58] = b'x';
        let dir = TempDir::new();
        for (bytes, want) in [
            (ar(&[version, data]), "no control archive"),
            (ar(&[version, ctl]), "no data archive"),
            (ar(&[]), "not a Debian package"),
            (ar(&[ctl, data]), "not a Debian package"),
            (
                ar(&[("debian-binary", b"3.0\n"), ctl, data]),
                "unsupported Debian package format",
            ),
            (
                ar(&[version, ("control.tar", &empty), data]),
                "no control file",
            ),
            (whole[..whole.len() - 20].to_vec(), "invalid member size"),
            (ar(&[version])[..40].to_vec(), "truncated"),
            (bad_size, "invalid member size"),
            (bad_magic, "invalid header"),
        ] {
            let got = Input::open(&dir.write("a.deb", bytes));
            want_error(
                got.inspect_err(|e| {
                    assert!(e.to_string().contains("a.deb"));
                }),
                want,
            );
        }
        assert!(Input::open("does-not-exist").unwrap_err().not_found);
    }

    #[test]
    fn corrupt_data() {
        let dir = TempDir::new();
        let data = make_tar(&[file("a", "x")]);
        for ext in [".gz", ".xz", ".zst", ".bz2"] {
            let packed = compress(&data, ext);
            let path = dir.write("a.tar", &packed[..packed.len() - 6]);
            let got = Input::open(&path).unwrap().each(|_, _| Ok(()));
            assert!(got.is_err(), "{ext}: a truncated archive is valid");
        }
    }

    #[test]
    fn reads_ar() {
        let data = ar(&[("odd", b"abc"), ("even", b"abcd"), ("empty", b"")]);
        let mut r = io::Cursor::new(&data);
        let got: Vec<String> = read_ar(&mut r)
            .unwrap()
            .iter()
            .map(|m| {
                let mut body = String::new();
                m.open(&mut r).unwrap().read_to_string(&mut body).unwrap();
                format!("{}={body}", m.name)
            })
            .collect();
        assert_eq!(got, ["odd=abc", "even=abcd", "empty="]);
        assert!(read_ar(&mut io::Cursor::new(b"!<thin>\n")).is_err());
    }

    #[test]
    fn compression() {
        for (path, want) in [
            ("a.tar", Compression::None),
            ("a.tar.gz", Compression::Gzip),
            ("a.tgz", Compression::Gzip),
            ("a.tar.zst", Compression::Zstd),
            ("a.tzst", Compression::Zstd),
        ] {
            assert_eq!(Compression::new("auto", path).unwrap(), want, "{path}");
        }
        assert_eq!(
            Compression::new("gzip", "a.tar").unwrap(),
            Compression::Gzip
        );
        want_error(Compression::new("", "a.xz"), "set --compression");
        want_error(Compression::new("xz", "a"), r#"unknown compression "xz""#);

        let text = b"some text\n".repeat(1 << 17);
        for c in [Compression::None, Compression::Gzip, Compression::Zstd] {
            let pack = || {
                let mut w = Compressor::new(Vec::new(), c).unwrap();
                w.write_all(&text).unwrap();
                w.finish().unwrap()
            };
            let packed = pack();
            assert!(packed == pack(), "{c:?} is not deterministic");
            let mut got = Vec::new();
            decompress(&packed[..])
                .unwrap()
                .read_to_end(&mut got)
                .unwrap();
            assert!(got == text, "{c:?}");
        }
    }

    #[test]
    fn control_archives() {
        let dir = TempDir::new();
        let path = dir.write("control.tar.xz", compress(&control_tar(CONTROL), ".xz"));
        assert_eq!(Control::open(&path).unwrap().control, CONTROL.as_bytes());
        let path = dir.write("control.tar", make_tar(&[]));
        want_error(
            Control::open(&path),
            "control.tar: control archive has no control file",
        );
    }
}
