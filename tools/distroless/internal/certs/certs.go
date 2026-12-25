// Package certs makes layers with CA certificates.
package certs

import (
	"archive/tar"
	"bytes"
	"crypto/sha1"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

const (
	certsDir  = "usr/share/ca-certificates/"
	copyright = "usr/share/doc/ca-certificates/copyright"
	outputDir = "etc/ssl/certs/"
)

// Bundle has the certificates of a ca-certificates package.
type Bundle struct {
	names     []string // Relative to certsDir.
	files     map[string][]byte
	copyright []byte
}

// ReadBundle reads the package, or its data archive.
func ReadBundle(name string) (*Bundle, error) {
	f, err := archive.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := &Bundle{files: map[string][]byte{}}
	err = f.Each(func(h *tar.Header, r io.Reader) error {
		p := layer.Clean(h.Name)
		cert, isCert := strings.CutPrefix(p, certsDir)
		if h.Typeflag != tar.TypeReg || !isCert && p != copyright {
			return nil
		}
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if !isCert {
			b.copyright = data
			return nil
		}
		if b.files[cert] == nil {
			b.names = append(b.names, cert)
		}
		b.files[cert] = data
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(b.names) == 0 {
		return nil, fmt.Errorf("%s has no certificates in /%s", name, certsDir)
	}
	if b.copyright == nil {
		return nil, fmt.Errorf("%s has no /%s", name, copyright)
	}
	slices.SortFunc(b.names, func(a, b string) int { return slices.Compare(strings.Split(a, "/"), strings.Split(b, "/")) })
	return b, nil
}

// PEM returns all certificates in one file.
func (b *Bundle) PEM() []byte {
	var out bytes.Buffer
	for _, name := range b.names {
		data := b.files[name]
		out.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			out.WriteByte('\n')
		}
	}
	return out.Bytes()
}

// Entries returns the layer. With links, it also has the single certificates, and
// links to them for programs that look up a certificate by its hash.
func (b *Bundle) Entries(mode int64, links bool) ([]*layer.Entry, error) {
	entries := []*layer.Entry{
		layer.File(outputDir+"ca-certificates.crt", mode, b.PEM()),
		layer.File(copyright, mode, b.copyright),
	}
	if !links {
		return layer.WithParents(entries), nil
	}
	seen := map[string]string{}
	hashes := map[string]int{}
	rename := strings.NewReplacer(" ", "_", "(", "=", ")", "=", ",", "_")
	for _, name := range b.names {
		if !strings.HasSuffix(name, ".crt") {
			continue // update-ca-certificates also ignores these.
		}
		certs, err := ParseCertificates(b.files[name])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		file := rename.Replace(strings.TrimSuffix(path.Base(name), ".crt")) + ".pem"
		if other, ok := seen[file]; ok {
			return nil, fmt.Errorf("%s and %s need the same link %s", other, name, file)
		}
		seen[file] = name
		hash, err := subjectHash(certs[0].Subject)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		entries = append(entries,
			layer.File(certsDir+name, mode, b.files[name]),
			layer.Symlink(outputDir+file, "/"+certsDir+name),
			layer.Symlink(fmt.Sprintf("%s%s.%d", outputDir, hash, hashes[hash]), file),
		)
		hashes[hash]++
	}
	return layer.WithParents(entries), nil
}

// Certificate has the fields that a keystore needs.
type Certificate struct {
	Raw       []byte
	Subject   []byte // The encoded name.
	NotBefore time.Time
}

// parseCertificate reads a certificate without checking it. crypto/x509 rejects some
// that Debian still ships, for example those with a negative serial number.
func parseCertificate(der []byte) (*Certificate, []byte, error) {
	var c struct {
		TBS struct {
			Version            int `asn1:"optional,explicit,default:0,tag:0"`
			SerialNumber       *big.Int
			SignatureAlgorithm asn1.RawValue
			Issuer             asn1.RawValue
			Validity           struct{ NotBefore, NotAfter time.Time }
			Subject            asn1.RawValue
			PublicKey          asn1.RawValue
		}
		SignatureAlgorithm asn1.RawValue
		Signature          asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &c)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid certificate: %w", err)
	}
	return &Certificate{der[:len(der)-len(rest)], c.TBS.Subject.FullBytes, c.TBS.Validity.NotBefore}, rest, nil
}

// ParseCertificates parses PEM or DER with one or more certificates.
func ParseCertificates(data []byte) ([]*Certificate, error) {
	var certs []*Certificate
	begin := []byte("-----BEGIN ")
	if !bytes.Contains(data, begin) {
		for len(data) > 0 {
			cert, rest, err := parseCertificate(data)
			if err != nil {
				return nil, err
			}
			certs, data = append(certs, cert), rest
		}
	} else {
		// pem.Decode skips broken blocks, and a missing certificate is hard to notice.
		want := bytes.Count(data, begin)
		for {
			var block *pem.Block
			if block, data = pem.Decode(data); block == nil {
				break
			}
			if block.Type != "CERTIFICATE" && block.Type != "X509 CERTIFICATE" {
				return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
			}
			cert, rest, err := parseCertificate(block.Bytes)
			if err != nil {
				return nil, err
			}
			if len(rest) > 0 {
				return nil, errors.New("invalid certificate: there is data after it")
			}
			certs = append(certs, cert)
		}
		if len(certs) != want {
			return nil, errors.New("the file has an invalid PEM block")
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("the file has no certificates")
	}
	return certs, nil
}

// attribute is an AttributeTypeAndValue. The value keeps its encoding.
type attribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// parseName splits an encoded name into its parts.
func parseName(raw []byte) ([][]attribute, error) {
	var name []asn1.RawValue
	if rest, err := asn1.Unmarshal(raw, &name); err != nil || len(rest) > 0 {
		return nil, errors.New("invalid subject")
	}
	var result [][]attribute
	for _, rdn := range name {
		var attributes []attribute
		if rest, err := asn1.UnmarshalWithParams(rdn.FullBytes, &attributes, "set"); err != nil || len(rest) > 0 {
			return nil, errors.New("invalid subject")
		}
		result = append(result, attributes)
	}
	return result, nil
}

// subjectHash returns the hash of `openssl x509 -hash`. It is the SHA-1 of the name
// in a form that ignores case and repeated spaces.
func subjectHash(raw []byte) (string, error) {
	name, err := parseName(raw)
	if err != nil {
		return "", err
	}
	h := sha1.New()
	for _, attributes := range name {
		var set [][]byte
		for _, a := range attributes {
			if text, ok := stringValue(a.Value); ok {
				a.Value = asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(canonicalText(text))}
			}
			der, err := asn1.Marshal(a)
			if err != nil {
				return "", err
			}
			set = append(set, der)
		}
		slices.SortFunc(set, bytes.Compare)
		der, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: bytes.Join(set, nil)})
		if err != nil {
			return "", err
		}
		h.Write(der)
	}
	return fmt.Sprintf("%08x", binary.LittleEndian.Uint32(h.Sum(nil))), nil
}

// canonicalText lowers ASCII letters, and makes one space out of all white space.
func canonicalText(text string) string {
	var b strings.Builder
	space := false
	for _, c := range []byte(text) {
		if c == ' ' || c >= '\t' && c <= '\r' {
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

// stringValue decodes the string types that a name can have.
func stringValue(v asn1.RawValue) (string, bool) {
	const visibleString, universalString = 26, 28
	if v.Class != asn1.ClassUniversal {
		return "", false
	}
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String, visibleString:
		return string(v.Bytes), true
	case asn1.TagT61String: // OpenSSL reads it as Latin-1.
		runes := make([]rune, len(v.Bytes))
		for i, c := range v.Bytes {
			runes[i] = rune(c)
		}
		return string(runes), true
	case asn1.TagBMPString:
		if len(v.Bytes)%2 != 0 {
			return "", false
		}
		units := make([]uint16, len(v.Bytes)/2)
		for i := range units {
			units[i] = binary.BigEndian.Uint16(v.Bytes[2*i:])
		}
		return string(utf16.Decode(units)), true
	case universalString:
		if len(v.Bytes)%4 != 0 {
			return "", false
		}
		runes := make([]rune, len(v.Bytes)/4)
		for i := range runes {
			runes[i] = rune(binary.BigEndian.Uint32(v.Bytes[4*i:]))
		}
		return string(runes), true
	}
	return "", false
}
