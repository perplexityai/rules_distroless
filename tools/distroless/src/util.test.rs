use super::*;

#[test]
fn quotes() {
    assert_eq!(quote("a\"b\\\n\x01é\u{200b}"), r#""a\"b\\\n\x01é\u200b""#);
    assert_eq!(quote(b"a\xff"), r#""a\xff""#);
    assert_eq!(quote_rune('\''), r"'\''");
}

#[test]
fn os_errors() {
    let e = read_file("does-not-exist").unwrap_err();
    assert!(e.not_found);
    assert_eq!(
        e.to_string(),
        "open does-not-exist: no such file or directory"
    );
}
