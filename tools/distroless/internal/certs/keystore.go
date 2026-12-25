package certs

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"unicode/utf16"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// KeystorePath is where Debian has the default trust store of Java.
const KeystorePath = "/etc/ssl/certs/java/cacerts"

// DefaultPassword is the password that every Java runtime tries.
const DefaultPassword = "changeit"

// Keystore is a list of trusted certificates.
type Keystore struct{ entries []keystoreEntry }

type keystoreEntry struct {
	alias string
	cert  *Certificate
}

// Add adds the certificates of a PEM or DER file.
func (k *Keystore) Add(data []byte) error {
	certs, err := ParseCertificates(data)
	if err != nil {
		return err
	}
	for _, cert := range certs {
		if slices.ContainsFunc(k.entries, func(e keystoreEntry) bool { return bytes.Equal(e.cert.Raw, cert.Raw) }) {
			continue
		}
		name, err := canonicalName(cert.Subject)
		if err != nil {
			return err
		}
		// Java drops all but one entry with the same alias. Different certificates
		// can have the same subject, e.g. if a CA replaced its key.
		alias := name
		for i := 2; slices.ContainsFunc(k.entries, func(e keystoreEntry) bool { return e.alias == alias }); i++ {
			alias = fmt.Sprintf("%s (%d)", name, i)
		}
		k.entries = append(k.entries, keystoreEntry{alias, cert})
	}
	return nil
}

// JKS returns the keystore in the format that all versions of Java can read.
// https://github.com/openjdk/jdk17u/blob/master/src/java.base/share/classes/sun/security/provider/JavaKeyStore.java
func (k *Keystore) JKS(password string) ([]byte, error) {
	const (
		magic       = 0xfeedfeed
		version     = 2
		trustedCert = 2
	)
	var b bytes.Buffer
	number := func(n uint32) { b.Write(binary.BigEndian.AppendUint32(nil, n)) }
	number(magic)
	number(version)
	number(uint32(len(k.entries)))
	for _, e := range k.entries {
		number(trustedCert)
		if err := writeUTF(&b, e.alias); err != nil {
			return nil, err
		}
		b.Write(binary.BigEndian.AppendUint64(nil, uint64(e.cert.NotBefore.UnixMilli())))
		if err := writeUTF(&b, "X.509"); err != nil {
			return nil, err
		}
		number(uint32(len(e.cert.Raw)))
		b.Write(e.cert.Raw)
	}
	// The hash detects changes, but the password is public.
	h := sha1.New()
	for _, c := range utf16.Encode([]rune(password)) {
		h.Write([]byte{byte(c >> 8), byte(c)})
	}
	h.Write([]byte("Mighty Aphrodite"))
	h.Write(b.Bytes())
	return h.Sum(b.Bytes()), nil
}

// writeUTF writes a string like java.io.DataOutput.
func writeUTF(b *bytes.Buffer, s string) error {
	var out []byte
	for _, c := range utf16.Encode([]rune(s)) {
		switch {
		case c != 0 && c < 0x80:
			out = append(out, byte(c))
		case c < 0x800:
			out = append(out, 0xc0|byte(c>>6), 0x80|byte(c&0x3f))
		default:
			out = append(out, 0xe0|byte(c>>12), 0x80|byte(c>>6&0x3f), 0x80|byte(c&0x3f))
		}
	}
	if len(out) > 0xffff {
		return errors.New("the subject of a certificate is too long")
	}
	b.Write(binary.BigEndian.AppendUint16(nil, uint16(len(out))))
	b.Write(out)
	return nil
}

// PKCS12 returns the keystore in the default format since Java 9. Older versions
// need Java 8u301 or later.
func (k *Keystore) PKCS12(password string) ([]byte, error) {
	var entries []pkcs12.TrustStoreEntry
	h := sha256.New()
	for _, e := range k.entries {
		entries = append(entries, pkcs12.TrustStoreEntry{Cert: &x509.Certificate{Raw: e.cert.Raw}, FriendlyName: e.alias})
		h.Write(e.cert.Raw)
	}
	// The salts depend on the content, so that the output is reproducible. That is
	// fine, because certificates are not secret.
	random := rand.NewChaCha8([32]byte(h.Sum(nil)))
	return pkcs12.Modern2023.WithRand(random).EncodeTrustStoreEntries(entries, password)
}

// KeystoreEntries returns the layer with a keystore.
func KeystoreEntries(name string, mode int64, data []byte) []*layer.Entry {
	return layer.WithParents([]*layer.Entry{layer.File(name, mode, data)})
}

// Keywords of RFC 2253. Java writes all other types as a number.
var keywords = map[string]string{
	"2.5.4.3":                    "cn",
	"2.5.4.6":                    "c",
	"2.5.4.7":                    "l",
	"2.5.4.8":                    "st",
	"2.5.4.9":                    "street",
	"2.5.4.10":                   "o",
	"2.5.4.11":                   "ou",
	"0.9.2342.19200300.100.1.1":  "uid",
	"0.9.2342.19200300.100.1.25": "dc",
}

// canonicalName returns the same as X500Principal.getName(X500Principal.CANONICAL).
func canonicalName(raw []byte) (string, error) {
	name, err := parseName(raw)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, attributes := range slices.Backward(name) {
		slices.SortStableFunc(attributes, func(a, b attribute) int {
			ka, kb := keywords[a.Type.String()], keywords[b.Type.String()]
			switch {
			case ka != "" && kb != "":
				return strings.Compare(canonicalAttribute(a), canonicalAttribute(b))
			case ka != "":
				return -1
			case kb != "":
				return 1
			}
			return slices.Compare(a.Type, b.Type)
		})
		var values []string
		for _, a := range attributes {
			values = append(values, canonicalAttribute(a))
		}
		parts = append(parts, strings.Join(values, "+"))
	}
	return strings.Join(parts, ","), nil
}

func canonicalAttribute(a attribute) string {
	const special = `,+<>;"\`
	keyword := keywords[a.Type.String()]
	var text string
	if isString := a.Value.Tag == asn1.TagUTF8String || a.Value.Tag == asn1.TagPrintableString; keyword == "" || !isString {
		if keyword == "" {
			keyword = a.Type.String()
		}
		text = "#" + hex.EncodeToString(a.Value.FullBytes)
	} else {
		var b strings.Builder
		space := false
		for i, c := range strings.ToValidUTF8(string(a.Value.Bytes), "\ufffd") {
			if c == ' ' {
				if !space {
					b.WriteByte(' ')
				}
				space = true
				continue
			}
			space = false
			if i == 0 && c == '#' || strings.ContainsRune(special, c) {
				b.WriteByte('\\')
			}
			b.WriteRune(c)
		}
		text = strings.TrimFunc(b.String(), func(c rune) bool { return c <= ' ' })
	}
	text = cases.Lower(language.Und).String(cases.Upper(language.Und).String(keyword + "=" + text))
	return norm.NFKD.String(text)
}
