//! Reads trusted keys, and checks the signatures that bind their parts.

use std::cmp::Reverse;
use std::io::Read as _;
use std::iter::Peekable;

use bstr::ByteSlice as _;
use pgp::armor::Dearmor;
use pgp::packet::{Packet, PublicKey, PublicSubkey, Signature, SignatureType, UserId};
use pgp::types::{KeyDetails, KeyId, KeyVersion, Tag};

use super::{can_sign, created, flags, packets};
use crate::util::{self, Context as _, Result};
use crate::{bail, err};

const BEGIN_KEY: &[u8] = b"-----BEGIN PGP PUBLIC KEY BLOCK-----";
const END_KEY: &[u8] = b"-----END PGP PUBLIC KEY BLOCK-----";

/// A list of trusted keys.
#[derive(Default)]
pub struct Keyring {
    entities: Vec<Entity>,
}

/// A primary key with its user IDs and subkeys. All its signatures are valid.
pub struct Entity {
    pub primary: PublicKey,
    pub revocations: Vec<Signature>,
    /// The signature on the key itself, which only new keys need.
    direct: Option<Signature>,
    identities: Vec<Identity>,
    subkeys: Vec<Subkey>,
}

struct Identity {
    self_signature: Option<Signature>,
    revocations: usize,
}

struct Subkey {
    key: PublicSubkey,
    binding: Signature,
    revocations: Vec<Signature>,
}

/// A primary key or a subkey, with the signature that binds it to its entity.
pub struct Key<'a> {
    pub details: &'a dyn KeyDetails,
    pub self_signature: Option<&'a Signature>,
    pub revocations: &'a [Signature],
    subkey: Option<&'a PublicSubkey>,
    primary: &'a PublicKey,
}

impl Key<'_> {
    /// Checks a signature of data, but not whether the key may make it.
    pub fn verify_data(&self, sig: &Signature, data: &[u8]) -> pgp::errors::Result<()> {
        match self.subkey {
            Some(key) => sig.verify(key, data),
            None => sig.verify(self.primary, data),
        }
    }
}

impl Entity {
    /// Returns the key with an ID.
    pub fn find(&self, id: &KeyId) -> Option<Key<'_>> {
        if self.primary.legacy_key_id() == *id {
            return Some(Key {
                details: &self.primary,
                self_signature: self.self_signature(),
                revocations: &self.revocations,
                subkey: None,
                primary: &self.primary,
            });
        }
        let sub = self.subkeys.iter().find(|s| s.key.legacy_key_id() == *id)?;
        Some(Key {
            details: &sub.key,
            self_signature: Some(&sub.binding),
            revocations: &sub.revocations,
            subkey: Some(&sub.key),
            primary: &self.primary,
        })
    }

    /// Returns the signature that has the properties of the primary key.
    pub fn self_signature(&self) -> Option<&Signature> {
        if self.primary.version() == KeyVersion::V6 {
            return self.direct.as_ref();
        }
        let best = self.identities.iter().max_by_key(|identity| {
            let sig = identity.self_signature.as_ref();
            (
                Reverse(identity.revocations),
                sig.is_some(),
                sig.is_some_and(|s| s.is_primary()),
                sig.map(created),
            )
        });
        best?.self_signature.as_ref()
    }
}

impl Keyring {
    pub fn entities(&self) -> &[Entity] {
        &self.entities
    }

    /// Adds the keys of a file. It can be a binary keyring, a GnuPG keybox, or text with any
    /// number of armored blocks.
    pub fn add_file(&mut self, name: &str) -> Result<()> {
        self.add(&util::read_file(name)?).context(name)
    }

    pub fn add(&mut self, data: &[u8]) -> Result<()> {
        let before = self.entities.len();
        if data.contains_str(BEGIN_KEY) {
            let mut rest = data;
            while let Some(start) = rest.find(BEGIN_KEY) {
                let Some(end) = rest[start..].find(END_KEY) else {
                    bail!("invalid GPG key: the armored block has no end");
                };
                let end = start + end + END_KEY.len();
                let mut raw = Vec::new();
                Dearmor::new(&rest[start..end])
                    .read_to_end(&mut raw)
                    .context("invalid GPG key")?;
                self.add_binary(&raw)?;
                rest = &rest[end..];
            }
        } else if data.get(8..12) == Some(b"KBXf") {
            self.add_keybox(data)?;
        } else {
            self.add_binary(data)?;
        }
        if self.entities.len() == before {
            bail!("invalid GPG key: the file has no public keys");
        }
        Ok(())
    }

    /// Reads the format of pubring.kbx, which is a list of blobs. A blob starts with its
    /// length, its type, and the position of the key in it.
    fn add_keybox(&mut self, mut data: &[u8]) -> Result<()> {
        const OPENPGP: u8 = 2;
        while data.len() >= 16 {
            let number = |at: usize| {
                u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]) as usize
            };
            let (size, start, length) = (number(0), number(8), number(12));
            if size < 16 || size > data.len() {
                bail!("invalid GPG keybox");
            }
            let (blob, rest) = data.split_at(size);
            data = rest;
            if blob[4] == OPENPGP {
                let key = start
                    .checked_add(length)
                    .and_then(|end| blob.get(start..end));
                self.add_binary(key.ok_or_else(|| err!("invalid GPG keybox"))?)?;
            }
        }
        Ok(())
    }

    /// Adds all keys that are valid. Without any, it returns the problem of the last one.
    fn add_binary(&mut self, data: &[u8]) -> Result<()> {
        let mut problem = None;
        let mut any = false;
        let mut packets = packets(data).peekable();
        while packets.peek().is_some() {
            match read_entity(&mut packets) {
                Ok(entity) => {
                    self.entities.push(entity);
                    any = true;
                }
                Err(e) => {
                    problem = Some(e);
                    while packets
                        .next_if(|p| !matches!(p, Ok(Packet::PublicKey(_))))
                        .is_some()
                    {}
                }
            }
        }
        match problem {
            Some(e) if !any => Err(e.context("invalid GPG key")),
            _ => Ok(()),
        }
    }
}

fn read_entity(packets: &mut Peekable<impl Iterator<Item = Result<Packet>>>) -> Result<Entity> {
    let primary = match packets.next() {
        Some(Ok(Packet::PublicKey(key))) => key,
        Some(Err(e)) => return Err(e),
        _ => bail!("the data does not start with a public key"),
    };
    if !can_sign(primary.algorithm()) {
        bail!("the primary key cannot make signatures");
    }
    let mut entity = Entity {
        primary,
        revocations: Vec::new(),
        direct: None,
        identities: Vec::new(),
        subkeys: Vec::new(),
    };
    while let Some(packet) = packets.next_if(|p| !matches!(p, Ok(Packet::PublicKey(_)))) {
        match packet? {
            Packet::UserId(id) => {
                let sigs = signatures(packets)?;
                entity.add_identity(&id, sigs)?;
            }
            Packet::PublicSubkey(key) => {
                let sigs = signatures(packets)?;
                entity.add_subkey(key, sigs)?;
            }
            Packet::Signature(sig) => match sig.typ() {
                Some(SignatureType::KeyRevocation) => {
                    sig.verify_key(&entity.primary)
                        .map_err(|e| err!("the revocation is invalid: {e}"))?;
                    entity.revocations.push(sig);
                }
                Some(SignatureType::Key) if entity.primary.version() == KeyVersion::V6 => {
                    sig.verify_key(&entity.primary)
                        .map_err(|e| err!("the self-signature is invalid: {e}"))?;
                    replace_older(&mut entity.direct, sig);
                }
                _ => {} // It does not follow what it belongs to.
            },
            _ => {}
        }
    }
    if entity.primary.version() == KeyVersion::V6 {
        if entity.direct.is_none() {
            bail!("the key has no self-signature");
        }
    } else if entity.identities.is_empty() {
        bail!("the key has no valid user ID");
    }
    Ok(entity)
}

/// Reads the signatures that follow a user ID or a subkey.
fn signatures(
    packets: &mut Peekable<impl Iterator<Item = Result<Packet>>>,
) -> Result<Vec<Signature>> {
    let mut out = Vec::new();
    while let Some(packet) = packets.next_if(|p| matches!(p, Ok(Packet::Signature(_)) | Err(_))) {
        if let Packet::Signature(sig) = packet? {
            out.push(sig);
        }
    }
    Ok(out)
}

fn replace_older(current: &mut Option<Signature>, new: Signature) {
    if current
        .as_ref()
        .is_none_or(|old| created(&new) > created(old))
    {
        *current = Some(new);
    }
}

impl Entity {
    /// Adds a user ID, unless the key did not sign it.
    fn add_identity(&mut self, id: &UserId, signatures: Vec<Signature>) -> Result<()> {
        let mut identity = Identity {
            self_signature: None,
            revocations: 0,
        };
        for sig in signatures {
            let revocation = sig.typ() == Some(SignatureType::CertRevocation);
            if !revocation && !sig.is_certification() {
                bail!("a signature of a user ID has the wrong type");
            }
            if !self.made(&sig) {
                continue; // Other people sign keys too.
            }
            sig.verify_certification(&self.primary, Tag::UserId, id)
                .map_err(|e| err!("the self-signature of a user ID is invalid: {e}"))?;
            if revocation {
                identity.revocations += 1;
            } else {
                replace_older(&mut identity.self_signature, sig);
            }
        }
        if identity.self_signature.is_some() || identity.revocations > 0 {
            self.identities.push(identity);
        }
        Ok(())
    }

    /// Tells whether a signature says that the primary key made it.
    fn made(&self, sig: &Signature) -> bool {
        match sig.issuer_fingerprint().first() {
            Some(fingerprint) => **fingerprint == self.primary.fingerprint(),
            None => sig
                .issuer_key_id()
                .first()
                .is_some_and(|id| **id == self.primary.legacy_key_id()),
        }
    }

    fn add_subkey(&mut self, key: PublicSubkey, signatures: Vec<Signature>) -> Result<()> {
        let mut binding = None;
        let mut revocations = Vec::new();
        for sig in signatures {
            sig.verify_subkey_binding(&self.primary, &key)
                .map_err(|e| err!("the signature of a subkey is invalid: {e}"))?;
            if sig.typ() == Some(SignatureType::SubkeyRevocation) {
                revocations.push(sig);
                continue;
            }
            // Without a signature of the subkey, anyone could claim to own it.
            if flags(&sig) == Some(true) {
                let Some(embedded) = sig.embedded_signature() else {
                    bail!("a subkey for signing has no cross-signature");
                };
                embedded
                    .verify_primary_key_binding(&key, &self.primary)
                    .map_err(|e| err!("the cross-signature of a subkey is invalid: {e}"))?;
            }
            replace_older(&mut binding, sig);
        }
        let Some(binding) = binding else {
            bail!("a subkey has no signature")
        };
        self.subkeys.push(Subkey {
            key,
            binding,
            revocations,
        });
        Ok(())
    }
}
