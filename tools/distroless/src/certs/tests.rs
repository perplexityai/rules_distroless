use super::*;
use crate::testutil::*;

pub const AMAZON: &str = include_str!("../../testdata/amazon.crt");
pub const NAMES: &str = include_str!("../../testdata/names.crt");

fn render(entries: &[Entry]) -> Vec<String> {
    read_tar(&layer::write(Vec::new(), entries, layer::Options::default()).unwrap())
}

#[test]
fn bundles() {
    let names = NAMES.trim();
    let files = [
        file("./usr/share/ca-certificates/mozilla/b (x).crt", names),
        file("./usr/share/ca-certificates/mozilla/a.crt", AMAZON),
        file(
            "./usr/share/ca-certificates/mozilla/c.crt",
            &format!("{AMAZON}\n"),
        ),
        file("./usr/share/doc/ca-certificates/copyright", "copyright"),
        file("./etc/other", ""),
    ];
    let want = format!("{AMAZON}{names}\n{AMAZON}\n");
    let dir = TempDir::new();
    for name in ["a.deb", "a.tar.gz", "a.tar.xz", "a.tar.zst"] {
        let data = match name.strip_prefix("a.tar") {
            Some(ext) => compress(&make_tar(&files), ext),
            None => deb(&control("ca-certificates", "1", "all", ""), ".xz", &files),
        };
        let b = Bundle::read(&dir.write(name, data)).unwrap();
        assert_eq!(b.pem(), want.as_bytes());
        assert_eq!(
            render(&b.entries(0o600, false).unwrap()),
            [
                "d 0755 0:0 ./etc/",
                "d 0755 0:0 ./etc/ssl/",
                "d 0755 0:0 ./etc/ssl/certs/",
                &format!("f 0600 0:0 ./etc/ssl/certs/ca-certificates.crt {want}"),
                "d 0755 0:0 ./usr/",
                "d 0755 0:0 ./usr/share/",
                "d 0755 0:0 ./usr/share/doc/",
                "d 0755 0:0 ./usr/share/doc/ca-certificates/",
                "f 0600 0:0 ./usr/share/doc/ca-certificates/copyright copyright",
            ]
        );
        let mut links = render(&b.entries(0o644, true).unwrap());
        links.retain(|line| line.starts_with('l'));
        // The hashes are from `openssl x509 -hash`.
        assert_eq!(
            links,
            [
                "l 0777 0:0 ./etc/ssl/certs/a.pem -> /usr/share/ca-certificates/mozilla/a.crt",
                "l 0777 0:0 ./etc/ssl/certs/a9ab7567.0 -> b_=x=.pem",
                "l 0777 0:0 ./etc/ssl/certs/b_=x=.pem -> /usr/share/ca-certificates/mozilla/b (x).crt",
                "l 0777 0:0 ./etc/ssl/certs/c.pem -> /usr/share/ca-certificates/mozilla/c.crt",
                "l 0777 0:0 ./etc/ssl/certs/ce5e74ef.0 -> a.pem",
                "l 0777 0:0 ./etc/ssl/certs/ce5e74ef.1 -> c.pem",
            ]
        );
    }
}

#[test]
fn invalid_bundles() {
    let dir = TempDir::new();
    let cert = file("usr/share/ca-certificates/a.crt", "x");
    let doc = file("usr/share/doc/ca-certificates/copyright", "");
    let read = |files: &[File]| Bundle::read(&dir.write("a.tar", make_tar(files)));
    want_error(read(std::slice::from_ref(&doc)), "no certificates");
    want_error(read(std::slice::from_ref(&cert)), "copyright");
    want_error(
        read(&[cert, doc.clone()]).unwrap().entries(0o644, true),
        "a.crt: invalid certificate",
    );
    let same = [
        file("usr/share/ca-certificates/a/x.crt", AMAZON),
        file("usr/share/ca-certificates/b/x.crt", AMAZON),
        doc,
    ];
    want_error(
        read(&same).unwrap().entries(0o644, true),
        "the same link x.pem",
    );
}

#[test]
fn certificates() {
    let der = parse_certificates(AMAZON.as_bytes()).unwrap().remove(0).raw;
    let pem = |data: &[u8]| {
        let text = base64::engine::general_purpose::STANDARD.encode(data);
        format!("-----BEGIN CERTIFICATE-----\n{text}\n-----END CERTIFICATE-----\n").into_bytes()
    };
    let two = [&der[..], &der].concat();
    for (data, want) in [
        (AMAZON.into(), Ok(1)),
        (AMAZON.replace('\n', "\r\n").into(), Ok(1)),
        (format!("# comment\n{AMAZON}{NAMES}").into(), Ok(2)),
        (AMAZON.replacen('\n', "\nA: b\n\n", 1).into(), Ok(1)),
        (pem(&der), Ok(1)),
        (two, Ok(2)),
        (Vec::new(), Err("no certificates")),
        (
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n".to_vec(),
            Err("PRIVATE KEY"),
        ),
        (
            format!("{AMAZON}-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n").into(),
            Err("invalid PEM block"),
        ),
        (
            format!("{AMAZON}-----BEGIN CERTIFICATE-----\nAAAA\n").into(),
            Err("invalid PEM block"),
        ),
        (format!("x{AMAZON}").into(), Err("invalid PEM block")),
        (der[..100].to_vec(), Err("invalid certificate")),
        (pem(&[&der[..], b"\0"].concat()), Err("data after it")),
    ] {
        match (parse_certificates(&data), want) {
            (Ok(got), Ok(want)) => assert_eq!(got.len(), want),
            (got, want) => want_error(got, want.expect_err("an error")),
        }
    }
}

#[test]
fn names() {
    for (tag, body, want) in [
        (der::UTF8_STRING, &b"  A \t B  "[..], Some("a b")),
        (der::T61_STRING, b"\xc4B", Some("Äb")),
        (der::BMP_STRING, b"\0A\0B", Some("ab")),
        (der::BMP_STRING, b"\0A\0", None),
        (der::UNIVERSAL_STRING, b"\0\0\0A", Some("a")),
        (der::OCTET_STRING, b"A", None),
    ] {
        let got = string_value(&der::Value {
            tag,
            body,
            full: body,
        });
        assert_eq!(
            got.map(|text| canonical_text(&text)),
            want.map(|s| s.as_bytes().to_vec())
        );
    }
    want_error(subject_hash(b"x"), "invalid subject");
}
