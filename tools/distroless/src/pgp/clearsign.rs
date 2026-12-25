//! Reads the cleartext signature framework of OpenPGP.

use bstr::ByteSlice as _;

pub const BEGIN: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
const END: &[u8] = b"-----END PGP SIGNATURE-----";
const HASHES: [&str; 9] = [
    "MD5",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3-256",
    "SHA3-512",
    "SHA1",
    "RIPEMD160",
];

pub struct Block<'a> {
    /// The text without its escapes.
    pub text: Vec<u8>,
    /// The text with the line endings that the signature is for.
    pub signed: Vec<u8>,
    /// The armored signature.
    pub signature: &'a [u8],
    /// What comes after the block.
    pub rest: &'a [u8],
}

/// Finds the first signed block.
pub fn decode(data: &[u8]) -> Option<Block<'_>> {
    // The first line has to be a line of its own.
    let start = if data.starts_with(BEGIN) {
        0
    } else {
        data.find([b"\n", BEGIN].concat())? + 1
    };
    let (suffix, mut rest) = line(&data[start + BEGIN.len()..]);
    if !suffix.is_empty() {
        return None;
    }

    // Other headers than the hash could trick a user, since they are not signed.
    loop {
        if rest.is_empty() {
            return None;
        }
        let (header, next) = line(rest);
        rest = next;
        if header.trim().is_empty() {
            break;
        }
        let (name, values) = header.to_str().ok()?.split_once(':')?;
        if name.trim() != "Hash"
            || !values
                .split(',')
                .all(|v| HASHES.contains(&&*v.trim().to_uppercase()))
        {
            return None;
        }
    }

    let mut lines = Vec::new();
    let armored = loop {
        let (text, next) = line(rest);
        if text.is_empty() && next.is_empty() {
            return None;
        }
        if text == super::BEGIN_SIGNATURE {
            break rest;
        }
        rest = next;
        let text = text.strip_prefix(b"- ").unwrap_or(text);
        lines.push(text.trim_end_with(|c| c == ' ' || c == '\t'));
    };
    let end = armored.find(END)? + END.len();
    Some(Block {
        text: lines.join(&b"\n"[..]),
        signed: lines.join(&b"\r\n"[..]),
        signature: &armored[..end],
        rest: &armored[end..],
    })
}

/// Splits after the first line, and removes its ending.
fn line(data: &[u8]) -> (&[u8], &[u8]) {
    let (line, rest) = data.split_once_str("\n").unwrap_or((data, b""));
    (line.strip_suffix(b"\r").unwrap_or(line), rest)
}
