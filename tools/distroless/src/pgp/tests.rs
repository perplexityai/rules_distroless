use std::process::{Command, Stdio};
use std::sync::LazyLock;

use pgp::armor::{self, BlockType};
use pgp::composed::KeyType;
use pgp::packet::{
    KeyFlags, PacketTrait, PubKeyInner, RevocationCode, SecretKey, SecretSubkey, SignatureConfig,
    Subpacket,
};
use pgp::types::{ExpirationDuration, PacketHeaderVersion, Password, SigningKey, Timestamp};

use super::*;
use crate::testutil::{TempDir, want_error};

const DAY: i64 = 24 * 3600;
pub const CREATED: i64 = 1_704_067_200; // 2024-01-01
const LATER: i64 = CREATED + 30 * DAY;
const TEXT: &str = "Origin: Test\nSuite: stable\n- dash\nSHA256:\n abc 1 main/Packages\n";
const NOW: Options = Options {
    now: LATER,
    at_signing: false,
};

/// A key that can sign, and the packets of its public part.
pub struct TestKey {
    pub secret: SecretKey,
    pub public: Vec<u8>,
}

fn at(time: i64) -> Timestamp {
    Timestamp::from_secs(time.try_into().unwrap())
}

fn seconds(n: i64) -> ExpirationDuration {
    std::time::Duration::from_secs(n as u64).try_into().unwrap()
}

fn config(
    key: &impl SigningKey,
    typ: SignatureType,
    time: i64,
    more: Vec<SubpacketData>,
) -> SignatureConfig {
    let mut config = SignatureConfig::v4(typ, key.algorithm(), HashAlgorithm::Sha256);
    let mut data = vec![SubpacketData::SignatureCreationTime(at(time))];
    data.extend(more);
    config.hashed_subpackets = data
        .into_iter()
        .map(|d| Subpacket::regular(d).unwrap())
        .collect();
    config.unhashed_subpackets =
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).unwrap()];
    config
}

fn sign_flag() -> SubpacketData {
    let mut flags = KeyFlags::default();
    flags.set_sign(true);
    SubpacketData::KeyFlags(flags)
}

fn packet(p: &impl PacketTrait) -> Vec<u8> {
    let mut out = Vec::new();
    p.to_writer_with_header(&mut out).unwrap();
    out
}

fn inner(typ: &KeyType) -> (PubKeyInner, pgp::types::SecretParams) {
    let (public, secret) = typ.generate(&mut rand::rng()).unwrap();
    (
        PubKeyInner::new(KeyVersion::V4, typ.to_alg(), at(CREATED), None, public).unwrap(),
        secret,
    )
}

fn new_key(typ: KeyType, more: Vec<SubpacketData>) -> TestKey {
    let (public, secret) = inner(&typ);
    let public = pgp::packet::PublicKey::from_inner(public).unwrap();
    let secret = SecretKey::new(public.clone(), secret).unwrap();
    let id = UserId::from_str(PacketHeaderVersion::New, "Test <test@example.com>").unwrap();
    let mut data = vec![sign_flag()];
    data.extend(more);
    let sig = config(&secret, SignatureType::CertPositive, CREATED, data)
        .sign_certification(
            &secret,
            &public,
            &Password::empty(),
            pgp::types::Tag::UserId,
            &id,
        )
        .unwrap();
    TestKey {
        secret,
        public: [packet(&public), packet(&id), packet(&sig)].concat(),
    }
}

use pgp::packet::UserId;

pub fn ed25519() -> TestKey {
    new_key(KeyType::Ed25519Legacy, Vec::new())
}

/// An RSA key takes long to make, so tests share it.
static RSA: LazyLock<TestKey> = LazyLock::new(|| new_key(KeyType::Rsa(2048), Vec::new()));

pub fn sign(key: &impl SigningKey, typ: SignatureType, data: &str, time: i64) -> Vec<u8> {
    packet(
        &config(key, typ, time, Vec::new())
            .sign(key, &Password::empty(), data.as_bytes())
            .unwrap(),
    )
}

struct Raw(Vec<u8>);

impl pgp::ser::Serialize for Raw {
    fn to_writer<W: std::io::Write>(&self, w: &mut W) -> pgp::errors::Result<()> {
        Ok(w.write_all(&self.0)?)
    }
    fn write_len(&self) -> usize {
        self.0.len()
    }
}

pub fn armored(data: &[u8], typ: BlockType) -> Vec<u8> {
    let mut out = Vec::new();
    armor::write(&Raw(data.to_vec()), typ, &mut out, None, true).unwrap();
    out
}

pub fn sign_inline(text: &str, time: i64, keys: &[&TestKey]) -> Vec<u8> {
    let text = text.strip_suffix('\n').unwrap();
    let canonical = text.replace('\n', "\r\n");
    let sigs: Vec<u8> = keys
        .iter()
        .flat_map(|k| sign(&k.secret, SignatureType::Text, &canonical, time))
        .collect();
    let escaped = text.replace("\n-", "\n- -");
    let mut out =
        format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n{escaped}\n").into_bytes();
    out.extend(armored(&sigs, BlockType::Signature));
    out
}

fn keyring(keys: &[&TestKey]) -> Keyring {
    let mut out = Keyring::default();
    for key in keys {
        out.add(&armored(&key.public, BlockType::PublicKey))
            .unwrap();
    }
    out
}

fn replace(data: &[u8], from: &str, to: &str) -> Vec<u8> {
    bstr::ByteSlice::replace(data, from, to)
}

#[test]
fn inline() {
    let (key, other) = (ed25519(), &*RSA);
    let signed = sign_inline(TEXT, CREATED, &[&key]);
    let got = keyring(&[other, &key]).verify_inline(&signed, NOW).unwrap();
    assert_eq!(String::from_utf8(got).unwrap(), TEXT.trim_end());
    keyring(&[&key])
        .verify_inline(&replace(&signed, "\n", "\r\n"), NOW)
        .expect("other line endings");
    keyring(&[other])
        .verify_inline(&sign_inline(TEXT, CREATED, &[&key, other]), NOW)
        .expect("one of two signatures");
    // A difference of the clocks is fine.
    keyring(&[&key])
        .verify_inline(&sign_inline(TEXT, LATER + 3600, &[&key]), NOW)
        .unwrap();

    let cases: [(&str, Keyring, Vec<u8>, &str); 8] = [
        (
            "tampered",
            keyring(&[&key]),
            replace(&signed, "stable", "staple"),
            "the signature is invalid",
        ),
        (
            "wrong key",
            keyring(&[other]),
            signed.clone(),
            "is not in the keyring",
        ),
        (
            "empty",
            Keyring::default(),
            signed.clone(),
            "is not in the keyring",
        ),
        (
            "not signed",
            keyring(&[&key]),
            TEXT.into(),
            "not clear-signed",
        ),
        (
            "before",
            keyring(&[&key]),
            [b"Suite: evil\n", &signed[..]].concat(),
            "text that is not signed",
        ),
        (
            "after",
            keyring(&[&key]),
            [&signed[..], b"\nSuite: evil\n"].concat(),
            "text that is not signed",
        ),
        (
            "header",
            keyring(&[&key]),
            replace(&signed, "Hash: SHA256", "Suite: evil"),
            "not clear-signed",
        ),
        (
            "future",
            keyring(&[&key]),
            sign_inline(TEXT, LATER + 2 * DAY, &[&key]),
            "from the future, 2024-02-02T",
        ),
    ];
    for (name, keys, data, want) in cases {
        let got = keys.verify_inline(&data, NOW);
        assert!(got.is_err(), "{name}");
        want_error(got, want);
        want_error(keys.verify_inline(&data, NOW), "GPG verification failed");
    }
}

#[test]
fn detached() {
    let key = ed25519();
    let keys = keyring(&[&key]);
    let binary = sign(&key.secret, SignatureType::Binary, TEXT, CREATED);
    let text = sign(&key.secret, SignatureType::Text, TEXT, CREATED);
    for signature in [armored(&binary, BlockType::Signature), binary, text] {
        keys.verify_detached(TEXT.as_bytes(), &signature, NOW)
            .unwrap();
        let got = keys.verify_detached(format!("{TEXT}x").as_bytes(), &signature, NOW);
        want_error(got, "the signature is invalid");
    }
    for bad in ["", "garbage", "-----BEGIN PGP SIGNATURE-----\n\nbad"] {
        want_error(
            keys.verify_detached(TEXT.as_bytes(), bad.as_bytes(), NOW),
            "GPG verification failed: ",
        );
    }
}

#[test]
fn expired_keys() {
    let key = new_key(
        KeyType::Ed25519Legacy,
        vec![SubpacketData::KeyExpirationTime(seconds(10 * DAY))],
    );
    let keys = keyring(&[&key]);
    let signed = sign_inline(TEXT, CREATED + 3600, &[&key]);
    keys.verify_inline(
        &signed,
        Options {
            now: CREATED + DAY,
            at_signing: false,
        },
    )
    .unwrap();
    want_error(keys.verify_inline(&signed, NOW), "the key has expired");
    // This is a snapshot from before the key expired.
    let snapshot = Options {
        now: LATER,
        at_signing: true,
    };
    keys.verify_inline(&signed, snapshot).unwrap();
    let late = sign_inline(TEXT, CREATED + 11 * DAY, &[&key]);
    want_error(keys.verify_inline(&late, snapshot), "the key has expired");

    let key = ed25519();
    let lifetime = vec![SubpacketData::SignatureExpirationTime(seconds(3600))];
    let sig = config(&key.secret, SignatureType::Binary, CREATED, lifetime)
        .sign(&key.secret, &Password::empty(), TEXT.as_bytes())
        .unwrap();
    want_error(
        keyring(&[&key]).verify_detached(TEXT.as_bytes(), &packet(&sig), NOW),
        "the signature has expired",
    );
}

/// Adds a revocation after the primary key.
fn revoke(key: &TestKey, signer: &TestKey, reason: RevocationCode, time: i64) -> TestKey {
    let reason = SubpacketData::RevocationReason(reason, Default::default());
    let sig = config(
        &signer.secret,
        SignatureType::KeyRevocation,
        time,
        vec![reason],
    )
    .sign_key(&signer.secret, &Password::empty(), key.secret.public_key())
    .unwrap();
    let primary = packet(key.secret.public_key());
    let public = [&primary[..], &packet(&sig), &key.public[primary.len()..]].concat();
    TestKey {
        secret: key.secret.clone(),
        public,
    }
}

#[test]
fn revoked_keys() {
    let key = ed25519();
    let signed = sign_inline(TEXT, CREATED, &[&key]);
    let snapshot = Options {
        now: LATER,
        at_signing: true,
    };
    let stolen = keyring(&[&revoke(
        &key,
        &key,
        RevocationCode::KeyCompromised,
        CREATED + 3600,
    )]);
    want_error(stolen.verify_inline(&signed, NOW), "the key was revoked");
    want_error(
        stolen.verify_inline(&signed, snapshot),
        "the key was revoked",
    );
    let retired = keyring(&[&revoke(
        &key,
        &key,
        RevocationCode::KeyRetired,
        CREATED + 3600,
    )]);
    want_error(retired.verify_inline(&signed, NOW), "the key was revoked");
    retired
        .verify_inline(&signed, snapshot)
        .expect("a signature from before the key was retired");

    let forged = revoke(&key, &ed25519(), RevocationCode::KeyCompromised, CREATED);
    want_error(
        Keyring::default().add(&forged.public),
        "the revocation is invalid",
    );
}

#[test]
fn weak_algorithms() {
    // The RSA key of 1024 bits is from GnuPG, since the library does not make any.
    let key = include_bytes!("../../testdata/weak.asc");
    let signed = include_bytes!("../../testdata/weak.InRelease");
    let mut keys = Keyring::default();
    keys.add(key).unwrap();
    let now = Options {
        now: 4_000_000_000,
        at_signing: false,
    };
    want_error(keys.verify_inline(signed, now), "GPG verification failed");
    want_error(
        keys.verify_inline(signed, now),
        "RSA keys below 2048 bits are too weak",
    );

    let key = ed25519();
    for hash in [
        HashAlgorithm::Sha1,
        HashAlgorithm::Md5,
        HashAlgorithm::Ripemd160,
        HashAlgorithm::Sha224,
    ] {
        let mut config = config(&key.secret, SignatureType::Binary, CREATED, Vec::new());
        config.hash_alg = hash;
        let sig = Signature::from_config(config, [0; 2], pgp::types::SignatureBytes::Mpis(vec![]))
            .unwrap();
        want_error(
            keyring(&[&key]).verify_signature(TEXT.as_bytes(), &sig, NOW),
            "weak hash algorithm",
        );
    }
}

/// Returns a key that has a subkey for signing, and the subkey.
fn with_subkey(cross_signed: bool) -> (TestKey, SecretSubkey) {
    let key = ed25519();
    let (public, secret) = inner(&KeyType::Ed25519Legacy);
    let public = pgp::packet::PublicSubkey::from_inner(public).unwrap();
    let sub = SecretSubkey::new(public.clone(), secret).unwrap();
    let primary = key.secret.public_key();
    let mut data = vec![sign_flag()];
    if cross_signed {
        let cross = config(&sub, SignatureType::KeyBinding, CREATED, Vec::new())
            .sign_primary_key_binding(&sub, &public, &Password::empty(), primary)
            .unwrap();
        data.push(SubpacketData::EmbeddedSignature(Box::new(cross)));
    }
    let binding = config(&key.secret, SignatureType::SubkeyBinding, CREATED, data)
        .sign_subkey_binding(&key.secret, primary, &Password::empty(), &public)
        .unwrap();
    let public = [&key.public[..], &packet(&public), &packet(&binding)].concat();
    (
        TestKey {
            secret: key.secret,
            public,
        },
        sub,
    )
}

#[test]
fn subkeys() {
    let (key, sub) = with_subkey(true);
    let signature = sign(&sub, SignatureType::Binary, TEXT, CREATED + 3600);
    keyring(&[&key])
        .verify_detached(TEXT.as_bytes(), &signature, NOW)
        .unwrap();
    want_error(
        Keyring::default().add(&with_subkey(false).0.public),
        "no cross-signature",
    );
}

#[test]
fn keyring_formats() {
    let (a, b) = (ed25519(), &*RSA);
    let binary = [&a.public[..], &b.public].concat();
    let text = [
        armored(&a.public, BlockType::PublicKey),
        b"\n".to_vec(),
        armored(&b.public, BlockType::PublicKey),
    ];
    let text = text.concat();
    let blob = |typ: u8, key: &[u8]| {
        let number = |n: usize| (n as u32).to_be_bytes();
        [
            &number(20 + key.len())[..],
            &[typ, 0, 0, 0],
            &number(20),
            &number(key.len()),
            &[0; 4],
            key,
        ]
        .concat()
    };
    let mut head = vec![0; 32];
    head[3] = 32;
    head[4] = 1;
    head[8..12].copy_from_slice(b"KBXf");
    let keybox = [&head[..], &blob(2, &a.public), &blob(2, &b.public)].concat();
    // One key that is broken does not make the others useless.
    let one_broken = [&with_subkey(false).0.public[..], &binary].concat();

    let dir = TempDir::new();
    let signed = sign_inline(TEXT, CREATED, &[b]);
    for (name, data) in [
        ("armored", [b"A comment.\n\n", &text[..]].concat()),
        ("windows", replace(&text, "\n", "\r\n")),
        ("binary", binary.clone()),
        ("keybox", keybox),
        ("one broken", one_broken),
    ] {
        let mut keys = Keyring::default();
        keys.add_file(&dir.write("key", data))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(keys.entities().len(), 2, "{name}");
        keys.verify_inline(&signed, NOW)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for (name, data) in [
        ("empty", Vec::new()),
        ("text", b"not a key".to_vec()),
        ("html", b"<html>404</html>".to_vec()),
        ("open block", text[..200].to_vec()),
        ("truncated", binary[..30].to_vec()),
        (
            "broken keybox",
            [&head[..], &[0xff, 0xff, 0xff, 0xff, 2], &[0; 11]].concat(),
        ),
        (
            "key in the void",
            [
                &head[..],
                &[0, 0, 0, 16, 2, 0, 0, 0, 0, 0, 0, 99, 0, 0, 0, 1],
            ]
            .concat(),
        ),
        ("keybox without keys", head.clone()),
    ] {
        let got = Keyring::default().add_file(&dir.write("key", data));
        assert!(got.is_err(), "{name}");
        want_error(got, "invalid GPG key");
    }
    assert!(Keyring::default().add_file("does-not-exist").is_err());
}

/// Checks files that GnuPG made.
#[test]
fn gnupg() {
    let home = TempDir::new();
    let dir = home.path("");
    let run = |stdin: &str, args: &[&str]| -> Option<Vec<u8>> {
        let mut child = Command::new("gpg")
            .args([
                "--homedir",
                &dir,
                "--batch",
                "--quiet",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        std::io::Write::write_all(&mut child.stdin.take()?, stdin.as_bytes()).ok()?;
        let out = child.wait_with_output().ok()?;
        out.status.success().then_some(out.stdout)
    };
    let made = run(
        "",
        &[
            "--quick-generate-key",
            "test@example.com",
            "rsa3072",
            "sign",
            "0",
        ],
    );
    let Some(public) = made.and_then(|_| run("", &["--export"])) else {
        eprintln!("gpg does not work here");
        return;
    };
    let mut keys = Keyring::default();
    keys.add(&public).unwrap();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let opts = Options {
        now,
        at_signing: false,
    };
    keys.verify_inline(&run(TEXT, &["--clearsign"]).unwrap(), opts)
        .unwrap();
    for args in [
        &["--detach-sign"][..],
        &["--detach-sign", "--armor"],
        &["--detach-sign", "--textmode"],
    ] {
        keys.verify_detached(TEXT.as_bytes(), &run(TEXT, args).unwrap(), opts)
            .unwrap();
    }
    let _ = Command::new("gpgconf")
        .args(["--homedir", &dir, "--kill", "all"])
        .status();
}

/// Files like pubring.gpg have a trust packet after every other one.
#[test]
fn trust_packets() {
    let key = ed25519();
    let mut data = Vec::new();
    let mut rest = &key.public[..];
    while let [_, length, ..] = *rest {
        assert!(length < 192, "the length has more than one byte");
        let (packet, others) = rest.split_at(2 + usize::from(length));
        data.extend(packet);
        data.extend(b"\xb0\x02\x00\x03");
        rest = others;
    }
    let mut keys = Keyring::default();
    keys.add(&data).unwrap();
    keys.verify_inline(&sign_inline(TEXT, CREATED, &[&key]), NOW)
        .unwrap();
}
