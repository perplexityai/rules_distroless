use super::quote;

#[test]
fn quotes() {
    assert_eq!(
        quote(b"a\"\\\n\x01<b>&\xff\xfe \xc3\xa9"),
        r#""a\"\\\n\u0001\u003cb\u003e\u0026\ufffd\ufffd é""#
    );
}
