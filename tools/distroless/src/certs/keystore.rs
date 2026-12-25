//! Writes trust stores for Java.

use aes::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use super::der::{self, encode, encode_all, encode_int, encode_oid};
use super::{Attribute, Certificate, parse_certificates, parse_name};
use crate::bail;
use crate::layer::{self, Entry};
use crate::util::{Result, hex};

/// Where Debian has the default trust store of Java.
pub const KEYSTORE_PATH: &str = "/etc/ssl/certs/java/cacerts";

/// The password that every Java runtime tries.
pub const DEFAULT_PASSWORD: &str = "changeit";

/// A list of trusted certificates.
#[derive(Debug, Default)]
pub struct Keystore(Vec<Trusted>);

#[derive(Debug)]
struct Trusted {
    alias: String,
    cert: Certificate,
}

impl Keystore {
    /// Adds the certificates of a PEM or DER file.
    pub fn add(&mut self, data: &[u8]) -> Result<()> {
        for cert in parse_certificates(data)? {
            if self.0.iter().any(|e| e.cert.raw == cert.raw) {
                continue;
            }
            // Java drops all but one entry with the same alias. Different certificates
            // can have the same subject, e.g. if a CA replaced its key.
            let name = canonical_name(&cert.subject)?;
            let mut alias = name.clone();
            let mut number = 1;
            while self.0.iter().any(|e| e.alias == alias) {
                number += 1;
                alias = format!("{name} ({number})");
            }
            self.0.push(Trusted { alias, cert });
        }
        Ok(())
    }

    /// Returns the keystore in the format that all versions of Java can read.
    /// https://github.com/openjdk/jdk17u/blob/master/src/java.base/share/classes/sun/security/provider/JavaKeyStore.java
    pub fn jks(&self, password: &str) -> Result<Vec<u8>> {
        const MAGIC: u32 = 0xfeed_feed;
        const VERSION: u32 = 2;
        const TRUSTED_CERT: u32 = 2;
        let mut out = Vec::new();
        for n in [MAGIC, VERSION, self.0.len() as u32] {
            out.extend(n.to_be_bytes());
        }
        for Trusted { alias, cert } in &self.0 {
            out.extend(TRUSTED_CERT.to_be_bytes());
            out.extend(java_utf(alias)?);
            out.extend((cert.not_before * 1000).to_be_bytes());
            out.extend(java_utf("X.509")?);
            out.extend((cert.raw.len() as u32).to_be_bytes());
            out.extend(&cert.raw);
        }
        // The hash detects changes, but the password is public.
        let hash = Sha1::new()
            .chain_update(utf16(password))
            .chain_update("Mighty Aphrodite")
            .chain_update(&out)
            .finalize();
        out.extend(hash);
        Ok(out)
    }

    /// Returns the keystore in the default format since Java 9. Older versions need Java
    /// 8u301 or later.
    pub fn pkcs12(&self, password: &str) -> Result<Vec<u8>> {
        const ITERATIONS: u16 = 2048;
        const DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 1];
        const ENCRYPTED_DATA: &[u32] = &[1, 2, 840, 113_549, 1, 7, 6];
        const CERT_BAG: &[u32] = &[1, 2, 840, 113_549, 1, 12, 10, 1, 3];
        const X509_CERTIFICATE: &[u32] = &[1, 2, 840, 113_549, 1, 9, 22, 1];
        const FRIENDLY_NAME: &[u32] = &[1, 2, 840, 113_549, 1, 9, 20];
        const JAVA_TRUST_STORE: &[u32] = &[2, 16, 840, 1, 113_894, 746_875, 1, 1];
        const ANY_EXTENDED_KEY_USAGE: &[u32] = &[2, 5, 29, 37, 0];
        const PBES2: &[u32] = &[1, 2, 840, 113_549, 1, 5, 13];
        const PBKDF2: &[u32] = &[1, 2, 840, 113_549, 1, 5, 12];
        const HMAC_SHA256: &[u32] = &[1, 2, 840, 113_549, 2, 9];
        const AES256_CBC: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
        const SHA256: &[u32] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
        let sequence = |parts: &[&[u8]]| encode_all(der::SEQUENCE, parts);
        let attribute =
            |kind, value: &[u8]| sequence(&[&encode_oid(kind), &encode(der::SET, value)]);
        let content =
            |kind, data: &[u8]| sequence(&[&encode_oid(kind), &encode(der::CONTEXT_0, data)]);

        let mut bags = Vec::new();
        let mut seed = Sha256::new();
        for Trusted { alias, cert } in &self.0 {
            seed.update(&cert.raw);
            let mut attributes = [
                attribute(JAVA_TRUST_STORE, &encode_oid(ANY_EXTENDED_KEY_USAGE)),
                attribute(FRIENDLY_NAME, &encode(der::BMP_STRING, &bmp(alias)?)),
            ];
            attributes.sort(); // As in every encoded set.
            let bag = content(X509_CERTIFICATE, &encode(der::OCTET_STRING, &cert.raw));
            bags.push(sequence(&[
                &encode_oid(CERT_BAG),
                &encode(der::CONTEXT_0, &bag),
                &encode(der::SET, &attributes.concat()),
            ]));
        }
        // The salts depend on the content, so that the output is reproducible. That is
        // fine, because certificates are not secret.
        let random = chacha8(seed.finalize().into());
        let [salt, iv, mac_salt] = [0, 16, 32].map(|i| &random[i..i + 16]);

        let mut key = [0; 32];
        let mut password_bmp = bmp(password)?;
        password_bmp.extend([0, 0]);
        pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, ITERATIONS.into(), &mut key);
        let Ok(cipher) = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, iv) else {
            unreachable!("the lengths of the key and of the block are constant")
        };
        let encrypted = cipher.encrypt_padded_vec::<Pkcs7>(&encode(der::SEQUENCE, &bags.concat()));
        let kdf = sequence(&[
            &encode(der::OCTET_STRING, salt),
            &encode_int(ITERATIONS),
            &sequence(&[&encode_oid(HMAC_SHA256), &encode(der::NULL, b"")]),
        ]);
        let encryption = sequence(&[
            &encode_oid(PBES2),
            &sequence(&[
                &sequence(&[&encode_oid(PBKDF2), &kdf]),
                &sequence(&[&encode_oid(AES256_CBC), &encode(der::OCTET_STRING, iv)]),
            ]),
        ]);
        const IMPLICIT_0: u8 = 0x80;
        let encrypted = sequence(&[
            &encode_int(0),
            &sequence(&[
                &encode_oid(DATA),
                &encryption,
                &encode(IMPLICIT_0, &encrypted),
            ]),
        ]);
        let safe = sequence(&[&content(ENCRYPTED_DATA, &encrypted)]);

        let key = mac_key(&password_bmp, mac_salt, ITERATIONS);
        let Ok(mac) = Hmac::<Sha256>::new_from_slice(&key) else {
            unreachable!("a key can have any length")
        };
        let mac = mac.chain_update(&safe).finalize().into_bytes();
        // Unlike the other algorithms, it has no parameters.
        let digest = sequence(&[
            &sequence(&[&encode_oid(SHA256)]),
            &encode(der::OCTET_STRING, &mac),
        ]);
        Ok(sequence(&[
            &encode_int(3),
            &content(DATA, &encode(der::OCTET_STRING, &safe)),
            &sequence(&[
                &digest,
                &encode(der::OCTET_STRING, mac_salt),
                &encode_int(ITERATIONS),
            ]),
        ]))
    }
}

/// Returns the layer with a keystore.
pub fn keystore_entries(name: &str, mode: i64, data: Vec<u8>) -> Vec<Entry> {
    let mut entries = vec![Entry::file(name, mode, data)];
    layer::add_parents(&mut entries);
    entries
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// Encodes text in the older form of UTF-16, which only has the first 65536 characters.
fn bmp(s: &str) -> Result<Vec<u8>> {
    if s.chars().any(|c| c.len_utf16() > 1) {
        bail!("pkcs12: string contains characters that cannot be encoded in UCS-2");
    }
    Ok(utf16(s))
}

/// Encodes a string like java.io.DataOutput.
fn java_utf(s: &str) -> Result<Vec<u8>> {
    let mut out = vec![0, 0];
    for c in s.encode_utf16() {
        let low = 0x80 | (c & 0x3f) as u8;
        match c {
            1..0x80 => out.push(c as u8),
            0 | 0x80..0x800 => out.extend([0xc0 | (c >> 6) as u8, low]),
            _ => out.extend([0xe0 | (c >> 12) as u8, 0x80 | (c >> 6 & 0x3f) as u8, low]),
        }
    }
    let Ok(length) = u16::try_from(out.len() - 2) else {
        bail!("the subject of a certificate is too long");
    };
    out[..2].copy_from_slice(&length.to_be_bytes());
    Ok(out)
}

/// Derives the key of the checksum: https://datatracker.ietf.org/doc/html/rfc7292#appendix-B.2
fn mac_key(password: &[u8], salt: &[u8], iterations: u16) -> [u8; 32] {
    const ID: u8 = 3;
    const BLOCK: usize = 64;
    let repeat = |data: &[u8]| {
        let length = data.len().div_ceil(BLOCK) * BLOCK;
        data.iter()
            .copied()
            .cycle()
            .take(length)
            .collect::<Vec<u8>>()
    };
    let first = Sha256::new()
        .chain_update([ID; BLOCK])
        .chain_update(repeat(salt))
        .chain_update(repeat(password));
    (1..iterations).fold(first.finalize().into(), |hash: [u8; 32], _| {
        Sha256::digest(hash).into()
    })
}

/// Returns the first bytes of https://c2sp.org/chacha8rand for a seed. It has the bytes
/// of four ChaCha8 streams next to each other.
fn chacha8(seed: [u8; 32]) -> [u8; 48] {
    let mut start = [0u32; 16];
    start[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    for (word, bytes) in start[4..12].iter_mut().zip(seed.as_chunks().0) {
        *word = u32::from_le_bytes(*bytes);
    }
    let mut out = [0; 48];
    for stream in 0..4 {
        let mut b = start;
        b[12] = stream as u32;
        let mut quarter = |i: usize, j: usize, k: usize, l: usize| {
            for (x, y) in [(16, 12), (8, 7)] {
                b[i] = b[i].wrapping_add(b[j]);
                b[l] = (b[l] ^ b[i]).rotate_left(x);
                b[k] = b[k].wrapping_add(b[l]);
                b[j] = (b[j] ^ b[k]).rotate_left(y);
            }
        };
        for _ in 0..4 {
            (0..4).for_each(|i| quarter(i, i + 4, i + 8, i + 12));
            (0..4).for_each(|i| quarter(i, (i + 1) % 4 + 4, (i + 2) % 4 + 8, (i + 3) % 4 + 12));
        }
        for (i, word) in b[..3].iter().enumerate() {
            out[16 * i + 4 * stream..][..4].copy_from_slice(&word.to_le_bytes());
        }
    }
    out
}

/// Returns the keyword of RFC 2253 for an object identifier. Java writes all others as
/// a number.
fn keyword(oid: &[u32]) -> Option<&'static str> {
    Some(match oid {
        [2, 5, 4, 3] => "cn",
        [2, 5, 4, 6] => "c",
        [2, 5, 4, 7] => "l",
        [2, 5, 4, 8] => "st",
        [2, 5, 4, 9] => "street",
        [2, 5, 4, 10] => "o",
        [2, 5, 4, 11] => "ou",
        [0, 9, 2342, 19_200_300, 100, 1, 1] => "uid",
        [0, 9, 2342, 19_200_300, 100, 1, 25] => "dc",
        _ => return None,
    })
}

/// Returns the same as `X500Principal.getName(X500Principal.CANONICAL)`.
fn canonical_name(raw: &[u8]) -> Result<String> {
    let mut parts = Vec::new();
    for attributes in parse_name(raw)?.iter().rev() {
        let mut values = Vec::new();
        for a in attributes {
            let oid = der::decode_oid(a.kind.body)?;
            let text = canonical_attribute(&oid, a);
            // Those with a keyword come first, in the order of their text.
            values.push(match keyword(&oid) {
                Some(_) => (false, text.clone(), Vec::new(), text),
                None => (true, String::new(), oid, text),
            });
        }
        values.sort_by(|a, b| (a.0, &a.1, &a.2).cmp(&(b.0, &b.1, &b.2)));
        parts.push(Vec::from_iter(values.into_iter().map(|v| v.3)).join("+"));
    }
    Ok(parts.join(","))
}

fn canonical_attribute(oid: &[u32], a: &Attribute) -> String {
    let is_string = matches!(a.value.tag, der::UTF8_STRING | der::PRINTABLE_STRING);
    let text = match keyword(oid) {
        Some(keyword) if is_string => format!("{keyword}={}", escape(a.value.body)),
        Some(keyword) => format!("{keyword}=#{}", hex(a.value.full)),
        None => {
            let oid: Vec<String> = oid.iter().map(ToString::to_string).collect();
            format!("{}=#{}", oid.join("."), hex(a.value.full))
        }
    };
    text.to_uppercase().to_lowercase().nfkd().collect()
}

/// Escapes special characters, and makes one space out of several.
fn escape(value: &[u8]) -> String {
    let mut text = String::new();
    for chunk in value.utf8_chunks() {
        // One replacement stands for all invalid bytes next to each other.
        if !chunk.valid().is_empty() || text.is_empty() {
            text.push_str(chunk.valid());
        }
        if !chunk.invalid().is_empty() && !(chunk.valid().is_empty() && text.ends_with('\u{fffd}'))
        {
            text.push('\u{fffd}');
        }
    }
    let mut out = String::new();
    let mut previous = None;
    for c in text.chars() {
        if c == ' ' && previous == Some(' ') {
            continue;
        }
        if c == '#' && previous.is_none() || ",+<>;\"\\".contains(c) {
            out.push('\\');
        }
        out.push(c);
        previous = Some(c);
    }
    out.trim_matches(|c| c <= ' ').into()
}

#[cfg(test)]
mod tests {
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
}
