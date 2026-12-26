use super::*;
use crate::testutil::want_error;

#[test]
fn values() {
    for n in [0, 1, 0x7f, 0x80, 0xff, 0x100, 300, 0x1000] {
        let body = vec![7; n];
        let data = [&encode(OCTET_STRING, &body)[..], b"rest"].concat();
        let mut r = Reader(&data);
        assert_eq!(r.get(OCTET_STRING).unwrap().body, body);
        assert_eq!(r.0, b"rest");
    }
    for (data, want) in [
        (&b"\x04"[..], "truncated"),
        (b"\x04\x02a", "truncated"),
        (b"\x04\x82\x01", "truncated"),
        (b"\x04\x81\x01a", "not minimal"),
        (b"\x04\x82\x00\xffa", "not minimal"),
        (b"\x30\x80\x00\x00", "not valid"),
        (b"\x1f\x80\x00\x00", "not supported"),
        (b"\x05\x00", "instead of 0x04"),
    ] {
        want_error(Reader(data).get(OCTET_STRING), want);
    }
    for (n, want) in [
        (0, &b"\x02\x01\x00"[..]),
        (127, b"\x02\x01\x7f"),
        (128, b"\x02\x02\x00\x80"),
        (2048, b"\x02\x02\x08\x00"),
        (0x8000, b"\x02\x03\x00\x80\x00"),
    ] {
        assert_eq!(encode_int(n), want);
    }
}

#[test]
fn object_identifiers() {
    for (oid, want) in [
        (&[2, 5, 4, 3][..], &b"\x06\x03\x55\x04\x03"[..]),
        (&[1, 2, 840, 113_549], b"\x06\x06\x2a\x86\x48\x86\xf7\x0d"),
        (&[2, 999, 1], b"\x06\x03\x88\x37\x01"),
    ] {
        assert_eq!(encode_oid(oid), want);
        assert_eq!(decode_oid(&want[2..]).unwrap(), oid);
    }
    for body in [
        &b""[..],
        b"\x80\x01",
        b"\x55\x84",
        b"\x55\xff\xff\xff\xff\xff\x7f",
    ] {
        assert!(decode_oid(body).is_err());
    }
}

#[test]
fn times() {
    for (tag, text, want) in [
        (UTC_TIME, "700101000000Z", Some(0)),
        (UTC_TIME, "491231235959Z", Some(2_524_607_999)),
        (UTC_TIME, "500101000000Z", Some(-631_152_000)),
        (UTC_TIME, "0002290000Z", Some(951_782_400)),
        (UTC_TIME, "700101010000+0100", Some(0)),
        (GENERALIZED_TIME, "20500101000000Z", Some(2_524_608_000)),
        (GENERALIZED_TIME, "00010101000000Z", Some(-62_135_596_800)),
        (GENERALIZED_TIME, "205001010000Z", None),
        (UTC_TIME, "010229000000Z", None),
        (UTC_TIME, "001301000000Z", None),
        (UTC_TIME, "000100000000Z", None),
        (UTC_TIME, "000101240000Z", None),
        (UTC_TIME, "000101000000", None),
        (OCTET_STRING, "000101000000Z", None),
    ] {
        assert_eq!(
            Reader(&encode(tag, text.as_bytes())).time().ok(),
            want,
            "{text}"
        );
    }
}
