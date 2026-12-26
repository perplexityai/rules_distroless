//! Makes layers with CA certificates.

mod der;
mod keystore;

use std::collections::{BTreeMap, HashMap};

use base64::Engine;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use bstr::{BStr, BString, ByteSlice};
use sha1::{Digest, Sha1};

pub use self::keystore::{DEFAULT_PASSWORD, KEYSTORE_PATH, Keystore, keystore_entries};
use crate::layer::{self, Entry};
use crate::util::{Context, Result, quote};
use crate::{archive, bail, err, tar};

const CERTS_DIR: &str = "usr/share/ca-certificates/";
const COPYRIGHT: &str = "usr/share/doc/ca-certificates/copyright";
const OUTPUT_DIR: &str = "etc/ssl/certs/";

/// The certificates of a ca-certificates package.
#[derive(Debug)]
pub struct Bundle {
    /// The names are relative to `CERTS_DIR`. Their order is that of a directory tree.
    files: Vec<(BString, Vec<u8>)>,
    copyright: Vec<u8>,
}

impl Bundle {
    /// Reads the package, or its data archive.
    pub fn read(name: &str) -> Result<Bundle> {
        let mut files = BTreeMap::new();
        let mut copyright = None;
        archive::Input::open(name)?.each(|h, r| {
            let path = layer::clean(&h.name);
            let cert = path.strip_prefix(CERTS_DIR.as_bytes());
            if h.kind != tar::REG || cert.is_none() && path != COPYRIGHT {
                return Ok(());
            }
            let mut data = Vec::new();
            r.read_to_end(&mut data)?;
            match cert {
                Some(cert) => drop(files.insert(BString::from(cert), data)),
                None => copyright = Some(data),
            }
            Ok(())
        })?;
        if files.is_empty() {
            bail!("{name} has no certificates in /{CERTS_DIR}");
        }
        let Some(copyright) = copyright else {
            bail!("{name} has no /{COPYRIGHT}");
        };
        let mut files = Vec::from_iter(files);
        files.sort_by(|(a, _), (b, _)| a.split_str("/").cmp(b.split_str("/")));
        Ok(Bundle { files, copyright })
    }

    /// Returns all certificates in one file.
    pub fn pem(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (_, data) in &self.files {
            out.extend_from_slice(data);
            if !data.is_empty() && !data.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
        out
    }

    /// Returns the layer. With links, it also has the single certificates, and links to
    /// them for programs that look up a certificate by its hash.
    pub fn entries(&self, mode: i64, links: bool) -> Result<Vec<Entry>> {
        let mut entries = vec![
            Entry::file(format!("{OUTPUT_DIR}ca-certificates.crt"), mode, self.pem()),
            Entry::file(COPYRIGHT, mode, self.copyright.clone()),
        ];
        let mut seen: HashMap<BString, &BString> = HashMap::new();
        let mut hashes: HashMap<String, usize> = HashMap::new();
        for (name, data) in self.files.iter().filter(|_| links) {
            // update-ca-certificates also ignores files with other names.
            let Some(stem) = name.strip_suffix(b".crt") else {
                continue;
            };
            let certs = parse_certificates(data).context(name)?;
            let mut file: BString = stem.rsplit(|&c| c == b'/').next().unwrap_or(stem).into();
            for c in file.iter_mut() {
                *c = match *c {
                    b' ' | b',' => b'_',
                    b'(' | b')' => b'=',
                    c => c,
                };
            }
            file.extend_from_slice(b".pem");
            if let Some(other) = seen.insert(file.clone(), name) {
                bail!("{other} and {name} need the same link {file}");
            }
            let hash = subject_hash(&certs[0].subject).context(name)?;
            let number = hashes.entry(hash.clone()).or_default();
            let path = [CERTS_DIR.as_bytes(), name].concat();
            entries.push(Entry::symlink(
                [OUTPUT_DIR.as_bytes(), &file].concat(),
                [b"/", &path[..]].concat(),
            ));
            entries.push(Entry::symlink(format!("{OUTPUT_DIR}{hash}.{number}"), file));
            entries.push(Entry::file(path, mode, data.clone()));
            *number += 1;
        }
        layer::add_parents(&mut entries);
        Ok(entries)
    }
}

/// The parts of a certificate that a keystore needs.
#[derive(Clone, Debug)]
pub struct Certificate {
    pub raw: Vec<u8>,
    /// The encoded name.
    pub subject: Vec<u8>,
    /// In seconds since 1970.
    pub not_before: i64,
}

/// Reads a certificate without checking it. Strict parsers reject some that Debian
/// still ships, for example those with a negative serial number.
fn parse_certificate(r: &mut der::Reader) -> Result<Certificate> {
    let cert = r.get(der::SEQUENCE)?;
    let mut outer = der::Reader(cert.body);
    let mut fields = der::Reader(outer.get(der::SEQUENCE)?.body);
    outer.any()?; // The algorithm of the signature.
    outer.get(der::BIT_STRING)?;
    fields.optional(der::CONTEXT_0)?; // The version.
    fields.get(der::INTEGER)?; // The serial number.
    fields.any()?; // The algorithm of the signature.
    fields.any()?; // The issuer.
    let mut validity = der::Reader(fields.get(der::SEQUENCE)?.body);
    let not_before = validity.time()?;
    validity.time()?;
    let subject = fields.any()?.full.to_vec();
    fields.any()?; // The public key.
    Ok(Certificate {
        raw: cert.full.to_vec(),
        subject,
        not_before,
    })
}

/// Parses PEM or DER with one or more certificates.
pub fn parse_certificates(data: &[u8]) -> Result<Vec<Certificate>> {
    let mut certs = Vec::new();
    if data.contains_str("-----BEGIN ") {
        // A broken block is an error, because a missing certificate is hard to notice.
        for start in data.find_iter("-----BEGIN ") {
            let Some((kind, body)) = decode_pem(data, start) else {
                bail!("the file has an invalid PEM block");
            };
            if kind != "CERTIFICATE" && kind != "X509 CERTIFICATE" {
                bail!("unexpected PEM block {}", quote(kind));
            }
            let mut r = der::Reader(&body);
            certs.push(parse_certificate(&mut r).context("invalid certificate")?);
            if !r.is_empty() {
                bail!("invalid certificate: there is data after it");
            }
        }
    } else {
        let mut r = der::Reader(data);
        while !r.is_empty() {
            certs.push(parse_certificate(&mut r).context("invalid certificate")?);
        }
    }
    if certs.is_empty() {
        bail!("the file has no certificates");
    }
    Ok(certs)
}

/// Decodes the PEM block at an offset. Returns its type and content.
fn decode_pem(data: &[u8], start: usize) -> Option<(&BStr, Vec<u8>)> {
    // Other software also writes files with bits after the last byte.
    const BASE64: GeneralPurpose = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    if start > 0 && data[start - 1] != b'\n' {
        return None;
    }
    let mut lines = data[start..].lines().map(ByteSlice::trim_end);
    let kind = lines
        .next()?
        .strip_prefix(b"-----BEGIN ")?
        .strip_suffix(b"-----")?;
    let end = [b"-----END ", kind, b"-----"].concat();
    let mut text = Vec::new();
    for line in lines {
        if line == end {
            return Some((kind.into(), BASE64.decode(text).ok()?));
        }
        // Headers like `Proc-Type: 4` can only be before the content.
        if !(text.is_empty() && line.contains(&b':')) {
            text.extend(line.iter().filter(|c| !matches!(c, b' ' | b'\t')));
        }
    }
    None
}

/// A part of a name, such as the common name.
struct Attribute<'a> {
    kind: der::Value<'a>,
    value: der::Value<'a>,
}

/// Splits an encoded name into its parts. Each one is a set of attributes.
fn parse_name(raw: &[u8]) -> Result<Vec<Vec<Attribute<'_>>>> {
    let parse = || {
        let mut name = Vec::new();
        let mut r = der::Reader(raw);
        let mut sets = der::Reader(r.get(der::SEQUENCE)?.body);
        while !sets.is_empty() {
            let mut attributes = Vec::new();
            let mut set = der::Reader(sets.get(der::SET)?.body);
            while !set.is_empty() {
                let mut attribute = der::Reader(set.get(der::SEQUENCE)?.body);
                let kind = attribute.get(der::OID)?;
                der::decode_oid(kind.body)?;
                attributes.push(Attribute {
                    kind,
                    value: attribute.any()?,
                });
            }
            name.push(attributes);
        }
        if r.is_empty() {
            Ok(name)
        } else {
            bail!("there is data after the name")
        }
    };
    parse().map_err(|_| err!("invalid subject"))
}

/// Returns the hash of `openssl x509 -hash`. It is the SHA-1 of the name in a form that
/// ignores case and repeated spaces.
fn subject_hash(raw: &[u8]) -> Result<String> {
    let mut hash = Sha1::new();
    for attributes in parse_name(raw)? {
        let mut set: Vec<Vec<u8>> = Vec::new();
        for a in attributes {
            let value = match string_value(&a.value) {
                Some(text) => der::encode(der::UTF8_STRING, &canonical_text(&text)),
                None => a.value.full.into(),
            };
            set.push(der::encode_all(der::SEQUENCE, &[a.kind.full, &value]));
        }
        set.sort();
        hash.update(der::encode(der::SET, &set.concat()));
    }
    let hash = hash.finalize();
    Ok(format!(
        "{:08x}",
        u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
    ))
}

/// Lowers ASCII letters, and makes one space out of all white space.
fn canonical_text(text: &[u8]) -> Vec<u8> {
    let words = text
        .split(|c| matches!(c, b' ' | b'\t'..=b'\r'))
        .filter(|word| !word.is_empty());
    bstr::join(" ", words).to_ascii_lowercase()
}

/// Decodes the string types that a name can have.
fn string_value(v: &der::Value) -> Option<Vec<u8>> {
    let text: String = match v.tag {
        der::UTF8_STRING | der::PRINTABLE_STRING | der::IA5_STRING | der::VISIBLE_STRING => {
            return Some(v.body.into());
        }
        // OpenSSL reads it as Latin-1.
        der::T61_STRING => v.body.iter().map(|&c| char::from(c)).collect(),
        der::BMP_STRING if v.body.len().is_multiple_of(2) => {
            let units = v
                .body
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        der::UNIVERSAL_STRING if v.body.len().is_multiple_of(4) => {
            let units = v
                .body
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]));
            units
                .map(|c| char::from_u32(c).unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        }
        _ => return None,
    };
    Some(text.into())
}

#[cfg(test)]
pub mod tests;
