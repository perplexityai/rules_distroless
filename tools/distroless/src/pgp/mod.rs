//! Verifies the signatures of Debian repositories.

mod clearsign;
mod keyring;
#[cfg(test)]
pub mod tests;

use std::io::Read;

use bstr::ByteSlice as _;
use pgp::armor::Dearmor;
use pgp::crypto::hash::HashAlgorithm;
use pgp::crypto::public_key::PublicKeyAlgorithm;
use pgp::errors::Error as PgpError;
use pgp::packet::{Packet, PacketParser, Signature, SignatureType, SubpacketData};
use pgp::types::{KeyDetails, KeyId, KeyVersion, PublicParams};

pub use self::keyring::Keyring;
use self::keyring::{Entity, Key};
use crate::util::Result;
use crate::{bail, err, time};

const BEGIN_SIGNATURE: &[u8] = b"-----BEGIN PGP SIGNATURE-----";

/// Controls the verification.
#[derive(Clone, Copy)]
pub struct Options {
    /// The current time.
    pub now: i64,
    /// Checks the expiration of keys at the time of the signature, instead of now. The files
    /// of a snapshot do not change, so their keys expire.
    pub at_signing: bool,
}

impl Keyring {
    /// Verifies a clear-signed file, and returns the text that is signed.
    pub fn verify_inline(&self, data: &[u8], opts: Options) -> Result<Vec<u8>> {
        let Some(block) = clearsign::decode(data) else {
            bail!("GPG verification failed: the file is not clear-signed");
        };
        // Everything outside the block is not signed, so it must not be there.
        if !data.trim().starts_with(clearsign::BEGIN) || !block.rest.trim().is_empty() {
            bail!("GPG verification failed: the file has text that is not signed");
        }
        let signature = dearmor(block.signature)?;
        self.verify(&block.signed, &signature, opts)?;
        Ok(block.text)
    }

    /// Verifies a signature, armored or binary, that is in another file.
    pub fn verify_detached(&self, data: &[u8], signature: &[u8], opts: Options) -> Result<()> {
        if signature.trim().starts_with(BEGIN_SIGNATURE) {
            return self.verify(data, &dearmor(signature.trim())?, opts);
        }
        self.verify(data, signature, opts)
    }

    /// Succeeds if there is a valid signature from a trusted key. Repositories sign with
    /// several keys while they replace one, so not all have to be known.
    fn verify(&self, data: &[u8], signature: &[u8], opts: Options) -> Result<()> {
        let mut problems = Vec::new();
        for packet in packets(signature) {
            let sig = match packet {
                Ok(Packet::Signature(sig)) => sig,
                Ok(_) => continue,
                Err(e) => {
                    problems.push(e.to_string());
                    break;
                }
            };
            match self.verify_signature(data, &sig, opts) {
                Ok(()) => return Ok(()),
                Err(e) => problems.push(e.to_string()),
            }
        }
        if problems.is_empty() {
            problems.push("there is no signature".to_owned());
        }
        bail!("GPG verification failed: {}", problems.join("; "))
    }

    fn verify_signature(&self, data: &[u8], sig: &Signature, opts: Options) -> Result<()> {
        let typ = sig.typ().ok_or_else(|| err!("the signature has no type"))?;
        if !matches!(typ, SignatureType::Binary | SignatureType::Text) {
            bail!("signature type {} does not sign data", u8::from(typ));
        }
        let id = issuer(sig).ok_or_else(|| err!("the signature does not name its key"))?;
        match sig.hash_alg() {
            Some(
                HashAlgorithm::Sha256
                | HashAlgorithm::Sha384
                | HashAlgorithm::Sha512
                | HashAlgorithm::Sha3_256
                | HashAlgorithm::Sha3_512,
            ) => {}
            other => {
                let name = other.map_or("unknown".to_owned(), |h| h.to_string());
                bail!("the signature uses the weak hash algorithm {name}");
            }
        }

        let hex = crate::util::hex(id.as_ref()).to_uppercase();
        let mut problem = err!("key {hex} is not in the keyring");
        for entity in self.entities() {
            let Some(key) = entity.find(&id) else {
                continue;
            };
            // Another entity can have the same ID, so try all.
            match check_signature(data, sig, entity, &key, opts) {
                Ok(()) => return Ok(()),
                Err(e) => problem = e.context(format!("key {hex}")),
            }
        }
        Err(problem)
    }
}

fn check_signature(
    data: &[u8],
    sig: &Signature,
    entity: &Entity,
    key: &Key,
    opts: Options,
) -> Result<()> {
    let Some(self_sig) = key.self_signature else {
        bail!("the key has no self-signature")
    };
    if !can_sign(key.details.algorithm()) || flags(self_sig).is_some_and(|sign| !sign) {
        bail!("the key is not for signing");
    }
    match key.details.public_params() {
        PublicParams::DSA(_) => bail!("DSA keys are too weak"),
        PublicParams::RSA(rsa) => {
            // This is the size of the modulus.
            let bits = pgp::ser::Serialize::to_bytes(rsa)
                .ok()
                .and_then(|b| Some(usize::from(u16::from_be_bytes([*b.first()?, *b.get(1)?]))));
            if bits.is_none_or(|n| n < 2048) {
                bail!("RSA keys below 2048 bits are too weak");
            }
        }
        _ => {}
    }

    key.verify_data(sig, data)
        .map_err(|_| err!("the signature is invalid"))?;

    let created = created(sig);
    // Allow some difference between the clocks.
    if created > opts.now + 24 * 3600 {
        bail!(
            "the signature is from the future, {}",
            time::format(created)
        );
    }
    let now = if opts.at_signing || created > opts.now {
        created
    } else {
        opts.now
    };
    if expired(sig, now) {
        bail!("the signature has expired");
    }
    if revoked(&entity.revocations, now) || revoked(key.revocations, now) {
        bail!("the key was revoked");
    }
    let Some(primary) = entity.self_signature() else {
        bail!("the primary key has no self-signature")
    };
    if key_expired(key.details, self_sig, now) || key_expired(&entity.primary, primary, now) {
        bail!("the key has expired");
    }
    Ok(())
}

/// Reads packets until the first one that is broken. It leaves out what it does not support.
fn packets(data: &[u8]) -> impl Iterator<Item = Result<Packet>> {
    PacketParser::new(data).filter_map(|packet| match packet {
        Ok(Packet::Signature(sig)) if !supported(&sig) => None,
        // GnuPG has notes of its own between a user ID and its signatures.
        Ok(Packet::Trust(_) | Packet::Marker(_)) => None,
        Ok(packet) => Some(Ok(packet)),
        Err(e) if unsupported(&e) => None,
        Err(e) => Some(Err(err!("{e}"))),
    })
}

fn unsupported(e: &PgpError) -> bool {
    match e {
        PgpError::Unsupported { .. } => true,
        PgpError::InvalidPacketContent { source } | PgpError::InvalidPublicSubkey { source } => {
            unsupported(source)
        }
        _ => false,
    }
}

/// Tells whether a signature has a time, and nothing that must be understood but is not.
fn supported(sig: &Signature) -> bool {
    let Some(config) = sig.config() else {
        return false;
    };
    config.created().is_some()
        && !config.hashed_subpackets().any(|p| {
            p.is_critical
                && matches!(
                    p.data,
                    SubpacketData::Other(..) | SubpacketData::Experimental(..)
                )
        })
}

fn dearmor(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    Dearmor::new(data)
        .read_to_end(&mut out)
        .map_err(|e| err!("GPG verification failed: {e}"))?;
    Ok(out)
}

/// Returns the ID of the key that made a signature.
fn issuer(sig: &Signature) -> Option<KeyId> {
    if let Some(id) = sig.issuer_key_id().first() {
        return Some(**id);
    }
    let fingerprint = *sig.issuer_fingerprint().first()?;
    let bytes = fingerprint.as_bytes();
    let id = match fingerprint.version()? {
        KeyVersion::V6 => bytes.first_chunk::<8>(),
        _ => bytes.last_chunk::<8>(),
    };
    Some(KeyId::new(*id?))
}

fn can_sign(algorithm: PublicKeyAlgorithm) -> bool {
    use PublicKeyAlgorithm as A;
    matches!(
        algorithm,
        A::RSA | A::RSASign | A::DSA | A::ECDSA | A::EdDSALegacy | A::Ed25519 | A::Ed448
    )
}

/// Returns whether a key may sign data, if its self-signature has flags.
fn flags(sig: &Signature) -> Option<bool> {
    sig.config()?
        .hashed_subpackets()
        .find_map(|p| match &p.data {
            SubpacketData::KeyFlags(flags) => Some(flags.sign()),
            _ => None,
        })
}

fn created(sig: &Signature) -> i64 {
    sig.created().map_or(0, |t| i64::from(t.as_secs()))
}

fn expired(sig: &Signature, now: i64) -> bool {
    let created = created(sig);
    let lifetime = sig.signature_expiration_time().and_then(|d| d.as_secs());
    created > now || lifetime.is_some_and(|seconds| now > created + i64::from(seconds))
}

fn key_expired(key: &dyn KeyDetails, self_sig: &Signature, now: i64) -> bool {
    let created = i64::from(key.created_at().as_secs());
    let lifetime = self_sig.key_expiration_time().and_then(|d| d.as_secs());
    created > now || lifetime.is_some_and(|seconds| now > created + i64::from(seconds))
}

fn revoked(revocations: &[Signature], now: i64) -> bool {
    revocations.iter().any(|sig| {
        // Someone else can have a stolen key, and set any date.
        sig.revocation_reason_code() == Some(&pgp::packet::RevocationCode::KeyCompromised)
            || !expired(sig, now)
    })
}
