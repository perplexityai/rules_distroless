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
