//! Reads and writes the encoding of certificates and keystores.

use bstr::ByteSlice as _;

use crate::bail;
use crate::time::unix_time;
use crate::util::Result;

pub const INTEGER: u8 = 2;
pub const BIT_STRING: u8 = 3;
pub const OCTET_STRING: u8 = 4;
pub const NULL: u8 = 5;
pub const OID: u8 = 6;
pub const UTF8_STRING: u8 = 12;
pub const PRINTABLE_STRING: u8 = 19;
pub const T61_STRING: u8 = 20;
pub const IA5_STRING: u8 = 22;
pub const UTC_TIME: u8 = 23;
pub const GENERALIZED_TIME: u8 = 24;
pub const VISIBLE_STRING: u8 = 26;
pub const UNIVERSAL_STRING: u8 = 28;
pub const BMP_STRING: u8 = 30;
pub const SEQUENCE: u8 = 0x30;
pub const SET: u8 = 0x31;
/// The tag [0], with a value in it.
pub const CONTEXT_0: u8 = 0xa0;

/// An encoded value.
#[derive(Clone, Copy, Debug)]
pub struct Value<'a> {
    /// The first byte, which has the class of the tag too.
    pub tag: u8,
    pub body: &'a [u8],
    pub full: &'a [u8],
}

/// Reads the values that are next to each other in some data.
#[derive(Clone, Copy, Debug)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn any(&mut self) -> Result<Value<'a>> {
        let data = self.0;
        let (&[tag, first], rest) = data.split_first_chunk().ok_or_else(truncated)?;
        if tag & 0x1f == 0x1f {
            bail!("a tag is not supported");
        }
        let (length, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81..=0x84 => {
                let (bytes, rest) = rest
                    .split_at_checked(usize::from(first & 0x7f))
                    .ok_or_else(truncated)?;
                let length = bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b));
                if bytes[0] == 0 || length < 0x80 {
                    bail!("a length is not minimal");
                }
                (length, rest)
            }
            _ => bail!("a length is not valid"),
        };
        let (body, rest) = rest.split_at_checked(length).ok_or_else(truncated)?;
        self.0 = rest;
        Ok(Value {
            tag,
            body,
            full: &data[..data.len() - rest.len()],
        })
    }

    /// Reads a value that must have a tag.
    pub fn get(&mut self, tag: u8) -> Result<Value<'a>> {
        let value = self.any()?;
        if value.tag != tag {
            bail!("the tag is {:#04x} instead of {tag:#04x}", value.tag);
        }
        Ok(value)
    }

    /// Reads a value that only counts if it has a tag.
    pub fn optional(&mut self, tag: u8) -> Result<Option<Value<'a>>> {
        if self.0.first() == Some(&tag) {
            self.any().map(Some)
        } else {
            Ok(None)
        }
    }

    /// Reads either type of time as seconds since 1970.
    pub fn time(&mut self) -> Result<i64> {
        let value = self.any()?;
        let time = match value.tag {
            UTC_TIME => parse_time(value.body, 2),
            GENERALIZED_TIME => parse_time(value.body, 4),
            _ => None,
        };
        match time {
            Some(time) => Ok(time),
            None => bail!("a time is not valid"),
        }
    }
}

fn truncated() -> crate::util::Error {
    crate::err!("the data is truncated")
}

/// Parses a time like 991231235959Z or 19991231235959+0100.
fn parse_time(text: &[u8], year_digits: usize) -> Option<i64> {
    let end = text.iter().position(|c| !c.is_ascii_digit())?;
    let (digits, zone) = text.split_at(end);
    let number = |s: &[u8]| s.to_str().ok()?.parse::<i64>().ok();
    let mut year = number(digits.get(..year_digits)?)?;
    if year_digits == 2 {
        year += if year >= 50 { 1900 } else { 2000 };
    }
    let rest = &digits[year_digits..];
    // Only the short form can be without seconds.
    if rest.len() != 10 && !(rest.len() == 8 && year_digits == 2) {
        return None;
    }
    let part = |i: usize| rest.get(2 * i..2 * i + 2).map_or(Some(0), number);
    let (month, day, hour, minute, second) = (part(0)?, part(1)?, part(2)?, part(3)?, part(4)?);
    let local = unix_time(year, month, day, hour, minute, second)?;
    let offset = match zone {
        b"Z" => 0,
        [sign @ (b'+' | b'-'), hhmm @ ..] if hhmm.len() == 4 => {
            let (h, m) = (number(&hhmm[..2])?, number(&hhmm[2..])?);
            let seconds = h * 3600 + m * 60;
            if m > 59 || h > 23 {
                return None;
            }
            if *sign == b'-' { -seconds } else { seconds }
        }
        _ => return None,
    };
    Some(local - offset)
}

/// Encodes a value.
pub fn encode(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = body.len().to_be_bytes();
    let length = &length[length
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(length.len() - 1)..];
    if body.len() >= 0x80 {
        out.push(0x80 | length.len() as u8);
    }
    out.extend_from_slice(length);
    out.extend_from_slice(body);
    out
}

/// Encodes a value that has others in it.
pub fn encode_all(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    encode(tag, &parts.concat())
}

/// Encodes a number that is not negative.
pub fn encode_int(n: u16) -> Vec<u8> {
    let bytes = [0, (n >> 8) as u8, n as u8];
    // The first bit is the sign.
    let start = (0..2)
        .find(|&i| bytes[i] != 0 || bytes[i + 1] >= 0x80)
        .unwrap_or(2);
    encode(INTEGER, &bytes[start..])
}

pub fn encode_oid(parts: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in std::iter::once(parts[0] * 40 + parts[1]).chain(parts[2..].iter().copied()) {
        for shift in (0..5).rev().map(|i| 7 * i) {
            if shift == 0 || part >> shift != 0 {
                body.push((part >> shift & 0x7f) as u8 | if shift == 0 { 0 } else { 0x80 });
            }
        }
    }
    encode(OID, &body)
}

/// Reads the numbers of an object identifier.
pub fn decode_oid(body: &[u8]) -> Result<Vec<u32>> {
    let mut parts = Vec::new();
    let mut n = 0u64;
    for (i, &b) in body.iter().enumerate() {
        if n == 0 && b == 0x80 || n >> 24 != 0 {
            bail!("an object identifier is not valid");
        }
        n = n << 7 | u64::from(b & 0x7f);
        if b & 0x80 != 0 {
            if i == body.len() - 1 {
                bail!("an object identifier is truncated");
            }
            continue;
        }
        if parts.is_empty() {
            let first = (n / 40).min(2);
            parts.push(first as u32);
            n -= first * 40;
        }
        parts.push(n as u32);
        n = 0;
    }
    if parts.is_empty() {
        bail!("an object identifier is empty");
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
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
}
