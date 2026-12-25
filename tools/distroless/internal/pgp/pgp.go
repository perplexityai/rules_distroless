// Package pgp verifies the signatures of Debian repositories.
package pgp

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// Keyring is a list of trusted keys.
type Keyring struct{ entities openpgp.EntityList }

const (
	beginKey = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
	endKey   = "-----END PGP PUBLIC KEY BLOCK-----"
)

// AddFile adds the keys of a file. It can be a binary keyring, a GnuPG keybox, or
// text with any number of armored blocks.
func (k *Keyring) AddFile(name string) error {
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if err := k.Add(data); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Add adds the keys in data.
func (k *Keyring) Add(data []byte) error {
	before := len(k.entities)
	switch {
	case bytes.Contains(data, []byte(beginKey)):
		for rest := data; ; {
			start := bytes.Index(rest, []byte(beginKey))
			if start < 0 {
				break
			}
			end := bytes.Index(rest[start:], []byte(endKey))
			if end < 0 {
				return errors.New("invalid GPG key: the armored block has no end")
			}
			end += start + len(endKey)
			block, err := armor.Decode(bytes.NewReader(append(rest[start:end:end], '\n')))
			if err != nil {
				return fmt.Errorf("invalid GPG key: %w", err)
			}
			raw, err := io.ReadAll(block.Body)
			if err != nil {
				return fmt.Errorf("invalid GPG key: %w", err)
			}
			if err := k.addBinary(raw); err != nil {
				return err
			}
			rest = rest[end:]
		}
	case len(data) > 12 && string(data[8:12]) == "KBXf":
		if err := k.addKeybox(data); err != nil {
			return err
		}
	default:
		if err := k.addBinary(data); err != nil {
			return err
		}
	}
	if len(k.entities) == before {
		return errors.New("invalid GPG key: the file has no public keys")
	}
	return nil
}

func (k *Keyring) addBinary(data []byte) error {
	entities, err := openpgp.ReadKeyRing(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("invalid GPG key: %w", err)
	}
	k.entities = append(k.entities, entities...)
	return nil
}

// addKeybox reads the format of pubring.kbx, which is a list of blobs. A blob
// starts with its length, its type, and the position of the key in it.
func (k *Keyring) addKeybox(data []byte) error {
	const typeOpenPGP = 2
	for len(data) >= 16 {
		size := binary.BigEndian.Uint32(data)
		if size < 16 || uint64(size) > uint64(len(data)) {
			return errors.New("invalid GPG keybox")
		}
		blob := data[:size]
		data = data[size:]
		if blob[4] != typeOpenPGP {
			continue
		}
		start, length := uint64(binary.BigEndian.Uint32(blob[8:])), uint64(binary.BigEndian.Uint32(blob[12:]))
		if start+length > uint64(size) {
			return errors.New("invalid GPG keybox")
		}
		if err := k.addBinary(blob[start : start+length]); err != nil {
			return err
		}
	}
	return nil
}

// Len returns the number of keys.
func (k *Keyring) Len() int { return len(k.entities) }

// Options control the verification.
type Options struct {
	// Now is the current time.
	Now time.Time
	// AtSigning checks the expiration of keys at the time of the signature, instead
	// of now. The files of a snapshot do not change, so their keys expire.
	AtSigning bool
}

// VerifyInline verifies a clear-signed file, and returns the text that is signed.
func (k *Keyring) VerifyInline(data []byte, opts Options) ([]byte, error) {
	block, rest := clearsign.Decode(data)
	if block == nil {
		return nil, errors.New("GPG verification failed: the file is not clear-signed")
	}
	// Everything outside the block is not signed, so it must not be there.
	start := bytes.TrimSpace(data)
	if !bytes.HasPrefix(start, []byte("-----BEGIN PGP SIGNED MESSAGE-----")) || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("GPG verification failed: the file has text that is not signed")
	}
	signature, err := io.ReadAll(block.ArmoredSignature.Body)
	if err != nil {
		return nil, fmt.Errorf("GPG verification failed: %w", err)
	}
	// block.Bytes has canonical line endings already.
	if err := k.verify(block.Bytes, signature, opts); err != nil {
		return nil, err
	}
	return block.Plaintext, nil
}

// VerifyDetached verifies a signature, armored or binary, that is in another file.
func (k *Keyring) VerifyDetached(data, signature []byte, opts Options) error {
	if bytes.HasPrefix(bytes.TrimSpace(signature), []byte("-----BEGIN PGP SIGNATURE-----")) {
		block, err := armor.Decode(bytes.NewReader(signature))
		if err != nil {
			return fmt.Errorf("GPG verification failed: %w", err)
		}
		if signature, err = io.ReadAll(block.Body); err != nil {
			return fmt.Errorf("GPG verification failed: %w", err)
		}
	}
	return k.verify(data, signature, opts)
}

// verify succeeds if there is a valid signature from a trusted key. Repositories
// sign with several keys while they replace one, so not all have to be known.
func (k *Keyring) verify(data, signature []byte, opts Options) error {
	var problems []string
	packets := packet.NewReader(bytes.NewReader(signature))
	for {
		p, err := packets.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			problems = append(problems, err.Error())
			break
		}
		sig, ok := p.(*packet.Signature)
		if !ok {
			continue
		}
		if err := k.verifySignature(data, sig, opts); err != nil {
			problems = append(problems, err.Error())
			continue
		}
		return nil
	}
	if len(problems) == 0 {
		problems = []string{"there is no signature"}
	}
	return fmt.Errorf("GPG verification failed: %s", strings.Join(problems, "; "))
}

func (k *Keyring) verifySignature(data []byte, sig *packet.Signature, opts Options) error {
	if sig.SigType != packet.SigTypeBinary && sig.SigType != packet.SigTypeText {
		return fmt.Errorf("signature type %d does not sign data", sig.SigType)
	}
	if sig.IssuerKeyId == nil {
		return errors.New("the signature does not name its key")
	}
	switch sig.Hash {
	case crypto.SHA256, crypto.SHA384, crypto.SHA512, crypto.SHA3_256, crypto.SHA3_512:
	default:
		return fmt.Errorf("the signature uses the weak hash algorithm %v", sig.Hash)
	}

	err := fmt.Errorf("key %016X is not in the keyring", *sig.IssuerKeyId)
	for _, entity := range k.entities {
		key, self, revoked := findKey(entity, *sig.IssuerKeyId)
		if key == nil {
			continue
		}
		// Another entity can have the same ID, so try all.
		if e := checkSignature(data, sig, entity, key, self, revoked, opts); e != nil {
			err = fmt.Errorf("key %016X: %w", *sig.IssuerKeyId, e)
			continue
		}
		return nil
	}
	return err
}

// findKey returns the key with an ID, the signature that binds it to its entity,
// and a function that tells whether it is revoked.
func findKey(entity *openpgp.Entity, id uint64) (*packet.PublicKey, *packet.Signature, func(time.Time) bool) {
	if entity.PrimaryKey.KeyId == id {
		self, _ := entity.PrimarySelfSignature()
		return entity.PrimaryKey, self, entity.Revoked
	}
	for _, sub := range entity.Subkeys {
		if sub.PublicKey.KeyId == id {
			return sub.PublicKey, sub.Sig, sub.Revoked
		}
	}
	return nil, nil, nil
}

func checkSignature(data []byte, sig *packet.Signature, entity *openpgp.Entity, key *packet.PublicKey, self *packet.Signature, revoked func(time.Time) bool, opts Options) error {
	if self == nil {
		return errors.New("the key has no self-signature")
	}
	if !key.CanSign() || self.FlagsValid && !self.FlagSign {
		return errors.New("the key is not for signing")
	}
	switch key.PubKeyAlgo {
	case packet.PubKeyAlgoDSA:
		return errors.New("DSA keys are too weak")
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSASignOnly:
		if pub, ok := key.PublicKey.(*rsa.PublicKey); !ok || pub.N.BitLen() < 2048 {
			return errors.New("RSA keys below 2048 bits are too weak")
		}
	}

	h, err := sig.PrepareVerify()
	if err != nil {
		return err
	}
	var w hash.Hash = h
	if sig.SigType == packet.SigTypeText {
		w = openpgp.NewCanonicalTextHash(h)
	}
	w.Write(data)
	if err := key.VerifySignature(h, sig); err != nil {
		return errors.New("the signature is invalid")
	}

	// Allow some difference between the clocks.
	if sig.CreationTime.After(opts.Now.Add(24 * time.Hour)) {
		return fmt.Errorf("the signature is from the future, %s", sig.CreationTime.UTC().Format(time.RFC3339))
	}
	now := opts.Now
	if opts.AtSigning || sig.CreationTime.After(now) {
		now = sig.CreationTime
	}
	if sig.SigExpired(now) {
		return errors.New("the signature has expired")
	}
	if entity.Revoked(now) || revoked(now) {
		return errors.New("the key was revoked")
	}
	primarySelf, _ := entity.PrimarySelfSignature()
	if primarySelf == nil {
		return errors.New("the primary key has no self-signature")
	}
	if key.KeyExpired(self, now) || entity.PrimaryKey.KeyExpired(primarySelf, now) {
		return errors.New("the key has expired")
	}
	return nil
}
