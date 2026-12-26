use super::*;
use crate::certs::tests::{AMAZON, NAMES};
use crate::testutil::*;

// Java made the file, so this also tests the names of the entries.
#[test]
fn jks() {
    let mut k = Keystore::default();
    for _ in 0..2 {
        k.add(NAMES.as_bytes()).unwrap(); // A duplicate is ignored.
    }
    let data = k.jks(DEFAULT_PASSWORD).unwrap();
    assert!(data == include_bytes!("../../testdata/names.jks"));
    assert_ne!(k.jks("other").unwrap(), data);
    want_error(k.add(b"x"), "invalid certificate");
    k.0[0].alias = "x".repeat(1 << 16);
    want_error(k.jks(DEFAULT_PASSWORD), "too long");
}

#[test]
fn java_strings() {
    assert_eq!(
        java_utf("a\0é€😀").unwrap(),
        b"\0\x0ea\xc0\x80\xc3\xa9\xe2\x82\xac\xed\xa0\xbd\xed\xb8\x80"
    );
}

#[test]
fn aliases() {
    let mut der = parse_certificates(AMAZON.as_bytes()).unwrap().remove(0).raw;
    let mut k = Keystore::default();
    for _ in 0..3 {
        // The signature is not checked, so these are different certificates.
        k.add(&der).unwrap();
        *der.last_mut().unwrap() += 1;
    }
    let aliases: Vec<_> =
        k.0.iter()
            .map(|e| e.alias.strip_prefix("cn=amazon root ca 1,o=amazon,c=us"))
            .collect();
    assert_eq!(aliases, [Some(""), Some(" (2)"), Some(" (3)")]);
}

#[test]
fn escapes() {
    for (value, want) in [
        (&b"  a  b "[..], "a b"),
        (b"#a#", "\\#a#"),
        (b"a,b+\"c\"", "a\\,b\\+\\\"c\\\""),
        (b"a\xff\xffb\xff", "a\u{fffd}b\u{fffd}"),
        (b"\xff\xff", "\u{fffd}"),
    ] {
        assert_eq!(escape(value), want);
    }
}

// OpenSSL can read the file: `openssl pkcs12 -in testdata/amazon.p12 -passin pass:pass`.
#[test]
fn pkcs12() {
    let mut k = Keystore::default();
    k.add(format!("{AMAZON}{AMAZON}").as_bytes()).unwrap();
    assert!(k.pkcs12("pass").unwrap() == include_bytes!("../../testdata/amazon.p12"));
    assert_ne!(k.pkcs12("other").unwrap(), k.pkcs12("pass").unwrap());
    want_error(k.pkcs12("😀"), "UCS-2");
    let layer = layer::write(
        Vec::new(),
        &keystore_entries("/a/b", 0o600, b"x".into()),
        layer::Options::default(),
    );
    assert_eq!(
        read_tar(&layer.unwrap()),
        ["d 0755 0:0 ./a/", "f 0600 0:0 ./a/b x"]
    );
}
