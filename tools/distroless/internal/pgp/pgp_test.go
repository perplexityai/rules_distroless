package pgp

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

var (
	created = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	later   = created.Add(30 * 24 * time.Hour)
)

const text = "Origin: Test\nSuite: stable\n- dash\nSHA256:\n abc 1 main/Packages\n"

type keyOptions struct {
	bits     int
	lifetime time.Duration
	at       time.Time
}

func newKey(t testing.TB, o keyOptions) *openpgp.Entity {
	t.Helper()
	at := o.at
	if at.IsZero() {
		at = created
	}
	c := &packet.Config{Time: func() time.Time { return at }, KeyLifetimeSecs: uint32(o.lifetime / time.Second), Algorithm: packet.PubKeyAlgoEdDSA}
	if o.bits != 0 {
		c.Algorithm, c.RSABits = packet.PubKeyAlgoRSA, o.bits
	}
	e, err := openpgp.NewEntity("Test", "", "test@example.com", c)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func config(at time.Time) *packet.Config {
	return &packet.Config{Time: func() time.Time { return at }, DefaultHash: crypto.SHA256}
}

func signInline(t testing.TB, message string, at time.Time, keys ...*openpgp.Entity) []byte {
	t.Helper()
	var private []*packet.PrivateKey
	for _, k := range keys {
		private = append(private, k.PrivateKey)
	}
	var b bytes.Buffer
	w, err := clearsign.EncodeMulti(&b, private, config(at))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte(message)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func public(t testing.TB, armored bool, keys ...*openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, k := range keys {
		if !armored {
			if err := k.Serialize(&b); err != nil {
				t.Fatal(err)
			}
			continue
		}
		w, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Serialize(w); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		b.WriteString("\n")
	}
	return b.Bytes()
}

func keyring(t testing.TB, keys ...*openpgp.Entity) *Keyring {
	t.Helper()
	k := &Keyring{}
	if err := k.Add(public(t, true, keys...)); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestInline(t *testing.T) {
	key, other := newKey(t, keyOptions{}), newKey(t, keyOptions{bits: 2048})
	signed := signInline(t, text, created, key)
	opts := Options{Now: later}

	got, err := keyring(t, other, key).VerifyInline(signed, opts)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(got)) != strings.TrimSpace(text) {
		t.Errorf("got %q", got)
	}
	if _, err := keyring(t, key).VerifyInline(bytes.ReplaceAll(signed, []byte("\n"), []byte("\r\n")), opts); err != nil {
		t.Errorf("other line endings: %v", err)
	}
	if _, err := keyring(t, other).VerifyInline(signInline(t, text, created, key, other), opts); err != nil {
		t.Errorf("one of two signatures: %v", err)
	}
	if _, err := keyring(t, other).VerifyInline(signInline(t, text, created, other), opts); err != nil {
		t.Errorf("RSA: %v", err)
	}

	tampered := bytes.Replace(signed, []byte("stable"), []byte("staple"), 1)
	for name, c := range map[string]struct {
		keys *Keyring
		data []byte
		opts Options
		want string
	}{
		"tampered":    {keyring(t, key), tampered, opts, "the signature is invalid"},
		"wrong key":   {keyring(t, other), signed, opts, "is not in the keyring"},
		"empty":       {&Keyring{}, signed, opts, "is not in the keyring"},
		"not signed":  {keyring(t, key), []byte(text), opts, "not clear-signed"},
		"text before": {keyring(t, key), append([]byte("Suite: evil\n"), signed...), opts, "text that is not signed"},
		"text after":  {keyring(t, key), append(bytes.Clone(signed), "\nSuite: evil\n"...), opts, "text that is not signed"},
		"future":      {keyring(t, key), signInline(t, text, later.Add(48*time.Hour), key), opts, "from the future"},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := c.keys.VerifyInline(c.data, c.opts)
			testutil.WantError(t, err, "GPG verification failed", c.want)
			if got != nil {
				t.Errorf("it returns %q", got)
			}
		})
	}
	// A difference of the clocks is fine.
	if _, err := keyring(t, key).VerifyInline(signInline(t, text, later.Add(time.Hour), key), opts); err != nil {
		t.Error(err)
	}
}

func TestDetached(t *testing.T) {
	key := newKey(t, keyOptions{})
	keys := keyring(t, key)
	opts := Options{Now: later}
	for name, sign := range map[string]func(b *bytes.Buffer, message string, c *packet.Config) error{
		"armored": func(b *bytes.Buffer, m string, c *packet.Config) error {
			return openpgp.ArmoredDetachSign(b, key, strings.NewReader(m), c)
		},
		"binary": func(b *bytes.Buffer, m string, c *packet.Config) error {
			return openpgp.DetachSign(b, key, strings.NewReader(m), c)
		},
		"text": func(b *bytes.Buffer, m string, c *packet.Config) error {
			return openpgp.DetachSignText(b, key, strings.NewReader(m), c)
		},
	} {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			if err := sign(&b, text, config(created)); err != nil {
				t.Fatal(err)
			}
			if err := keys.VerifyDetached([]byte(text), b.Bytes(), opts); err != nil {
				t.Error(err)
			}
			err := keys.VerifyDetached([]byte(text+"x"), b.Bytes(), opts)
			testutil.WantError(t, err, "GPG verification failed", "the signature is invalid")
		})
	}
	for _, bad := range []string{"", "garbage", "-----BEGIN PGP SIGNATURE-----\n\nbad"} {
		if keys.VerifyDetached([]byte(text), []byte(bad), opts) == nil {
			t.Errorf("%q is a valid signature", bad)
		}
	}
}

func TestExpired(t *testing.T) {
	key := newKey(t, keyOptions{lifetime: 10 * 24 * time.Hour})
	keys := keyring(t, key)
	signed := signInline(t, text, created.Add(time.Hour), key)
	if _, err := keys.VerifyInline(signed, Options{Now: created.Add(24 * time.Hour)}); err != nil {
		t.Errorf("before the key expires: %v", err)
	}
	_, err := keys.VerifyInline(signed, Options{Now: later})
	testutil.WantError(t, err, "GPG verification failed", "the key has expired")
	if _, err := keys.VerifyInline(signed, Options{Now: later, AtSigning: true}); err != nil {
		t.Errorf("a snapshot from before the key expired: %v", err)
	}
	late := signInline(t, text, created.Add(11*24*time.Hour), key)
	_, err = keys.VerifyInline(late, Options{Now: later, AtSigning: true})
	testutil.WantError(t, err, "the key has expired")

	c := config(created)
	c.SigLifetimeSecs = 3600
	unlimited := newKey(t, keyOptions{})
	var b bytes.Buffer
	if err := openpgp.DetachSign(&b, unlimited, strings.NewReader(text), c); err != nil {
		t.Fatal(err)
	}
	err = keyring(t, unlimited).VerifyDetached([]byte(text), b.Bytes(), Options{Now: later})
	testutil.WantError(t, err, "the signature has expired")
}

func TestRevoked(t *testing.T) {
	key := newKey(t, keyOptions{})
	signed := signInline(t, text, created, key)
	if err := key.RevokeKey(packet.KeyCompromised, "", config(created.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	for _, atSigning := range []bool{false, true} {
		_, err := keyring(t, key).VerifyInline(signed, Options{Now: later, AtSigning: atSigning})
		testutil.WantError(t, err, "the key was revoked")
	}
}

func TestWeak(t *testing.T) {
	key := newKey(t, keyOptions{bits: 1024})
	_, err := keyring(t, key).VerifyInline(signInline(t, text, created, key), Options{Now: later})
	testutil.WantError(t, err, "GPG verification failed", "too weak")

	// The library does not make such signatures, so change the algorithm afterwards.
	strong := newKey(t, keyOptions{bits: 2048})
	var b bytes.Buffer
	if err := openpgp.DetachSign(&b, strong, strings.NewReader(text), config(created)); err != nil {
		t.Fatal(err)
	}
	p, err := packet.Read(&b)
	if err != nil {
		t.Fatal(err)
	}
	for _, hash := range []crypto.Hash{crypto.SHA1, crypto.MD5, crypto.RIPEMD160, crypto.SHA224} {
		sig := p.(*packet.Signature)
		sig.Hash = hash
		testutil.WantError(t, keyring(t, strong).verifySignature([]byte(text), sig, Options{Now: later}), "weak hash algorithm")
	}
}

func TestSubkey(t *testing.T) {
	key := newKey(t, keyOptions{})
	c := config(created)
	c.Algorithm = packet.PubKeyAlgoEdDSA
	if err := key.AddSigningSubkey(c); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := openpgp.DetachSign(&b, key, strings.NewReader(text), config(created.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	p, err := packet.Read(bytes.NewReader(b.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if id := *p.(*packet.Signature).IssuerKeyId; id == key.PrimaryKey.KeyId {
		t.Fatal("the primary key made the signature")
	}
	if err := keyring(t, key).VerifyDetached([]byte(text), b.Bytes(), Options{Now: later}); err != nil {
		t.Error(err)
	}
}

func TestKeyringFormats(t *testing.T) {
	a, b := newKey(t, keyOptions{}), newKey(t, keyOptions{bits: 2048})
	keybox := func() []byte {
		out := make([]byte, 32)
		binary.BigEndian.PutUint32(out, 32)
		out[4] = 1
		copy(out[8:], "KBXf")
		for _, k := range []*openpgp.Entity{a, b} {
			key := public(t, false, k)
			head := make([]byte, 20)
			binary.BigEndian.PutUint32(head, uint32(20+len(key)))
			head[4] = 2
			binary.BigEndian.PutUint32(head[8:], 20)
			binary.BigEndian.PutUint32(head[12:], uint32(len(key)))
			out = append(append(out, head...), key...)
		}
		return out
	}()
	for name, data := range map[string][]byte{
		"armored": append([]byte("A comment.\n\n"), public(t, true, a, b)...),
		"windows": bytes.ReplaceAll(public(t, true, a, b), []byte("\n"), []byte("\r\n")),
		"binary":  public(t, false, a, b),
		"keybox":  keybox,
	} {
		t.Run(name, func(t *testing.T) {
			k := &Keyring{}
			if err := k.AddFile(testutil.Write(t, "key", data)); err != nil {
				t.Fatal(err)
			}
			if k.Len() != 2 {
				t.Errorf("it has %d keys", k.Len())
			}
			if _, err := k.VerifyInline(signInline(t, text, created, b), Options{Now: later}); err != nil {
				t.Error(err)
			}
		})
	}
	for name, data := range map[string][]byte{
		"empty":           nil,
		"text":            []byte("not a key"),
		"html":            []byte("<html>404</html>"),
		"open block":      public(t, true, a)[:200],
		"truncated":       public(t, false, a)[:30],
		"broken keybox":   append(bytes.Clone(keybox[:32]), 0xff, 0xff, 0xff, 0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
		"key in the void": append(bytes.Clone(keybox[:32]), 0, 0, 0, 16, 2, 0, 0, 0, 0, 0, 0, 99, 0, 0, 0, 1),
		"keybox, no keys": keybox[:32],
	} {
		t.Run(name, func(t *testing.T) {
			err := (&Keyring{}).AddFile(testutil.Write(t, "key", data))
			testutil.WantError(t, err, "invalid GPG", "key")
		})
	}
	if err := (&Keyring{}).AddFile("does-not-exist"); err == nil {
		t.Error("a missing file is fine")
	}
}

// TestGnuPG checks files that GnuPG made.
func TestGnuPG(t *testing.T) {
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg is not installed")
	}
	home := t.TempDir()
	run := func(stdin string, args ...string) []byte {
		t.Helper()
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Skipf("gpg %v: %v", args, err)
		}
		return out
	}
	t.Cleanup(func() { _ = exec.Command("gpgconf", "--homedir", home, "--kill", "all").Run() })
	run("", "--quick-generate-key", "test@example.com", "rsa3072", "sign", "0")
	k := &Keyring{}
	if err := k.Add(run("", "--export")); err != nil {
		t.Fatal(err)
	}
	opts := Options{Now: time.Now()}
	if _, err := k.VerifyInline(run(text, "--clearsign"), opts); err != nil {
		t.Error(err)
	}
	for _, args := range [][]string{{"--detach-sign"}, {"--detach-sign", "--armor"}, {"--detach-sign", "--textmode"}} {
		if err := k.VerifyDetached([]byte(text), run(text, args...), opts); err != nil {
			t.Errorf("%v: %v", args, err)
		}
	}
}
