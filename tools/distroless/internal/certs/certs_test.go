package certs

import (
	"bytes"
	"encoding/pem"
	"os"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

type file = testutil.File

func read(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func render(t *testing.T, entries []*layer.Entry) []string {
	t.Helper()
	var b bytes.Buffer
	if err := layer.Write(&b, entries, layer.Options{Compression: archive.None}); err != nil {
		t.Fatal(err)
	}
	return testutil.ReadTar(t, &b)
}

func TestBundle(t *testing.T) {
	amazon, names := read(t, "amazon.crt"), strings.TrimSpace(read(t, "names.crt"))
	files := []file{
		{Name: "./usr/share/ca-certificates/mozilla/b (x).crt", Body: names},
		{Name: "./usr/share/ca-certificates/mozilla/a.crt", Body: amazon},
		{Name: "./usr/share/ca-certificates/mozilla/c.crt", Body: amazon + "\n"},
		{Name: "./usr/share/doc/ca-certificates/copyright", Body: "copyright"},
		{Name: "./etc/other"},
	}
	want := amazon + names + "\n" + amazon + "\n"
	for _, name := range []string{"a.deb", "a.tar.gz", "a.tar.xz", "a.tar.zst"} {
		ext := strings.TrimPrefix(strings.TrimPrefix(name, "a.tar"), "a.deb")
		data := testutil.Compress(t, testutil.Tar(t, files...), ext)
		if name == "a.deb" {
			data = testutil.Deb(t, testutil.Control("ca-certificates", "1", "all"), ".xz", files...)
		}
		b, err := ReadBundle(testutil.Write(t, name, data))
		if err != nil {
			t.Fatal(err)
		}
		if string(b.PEM()) != want {
			t.Errorf("%s: the bundle is %q", name, b.PEM())
		}
		entries, err := b.Entries(0o600, false)
		if err != nil {
			t.Fatal(err)
		}
		testutil.WantLines(t, render(t, entries),
			"d 0755 0:0 ./etc/", "d 0755 0:0 ./etc/ssl/", "d 0755 0:0 ./etc/ssl/certs/", "f 0600 0:0 ./etc/ssl/certs/ca-certificates.crt "+want,
			"d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/share/", "d 0755 0:0 ./usr/share/doc/", "d 0755 0:0 ./usr/share/doc/ca-certificates/", "f 0600 0:0 ./usr/share/doc/ca-certificates/copyright copyright")
		if entries, err = b.Entries(0o644, true); err != nil {
			t.Fatal(err)
		}
		var links []string
		for _, line := range render(t, entries) {
			if line[0] == 'l' {
				links = append(links, line)
			}
		}
		// The hashes are from `openssl x509 -hash`.
		testutil.WantLines(t, links,
			"l 0777 0:0 ./etc/ssl/certs/a.pem -> /usr/share/ca-certificates/mozilla/a.crt",
			"l 0777 0:0 ./etc/ssl/certs/a9ab7567.0 -> b_=x=.pem",
			"l 0777 0:0 ./etc/ssl/certs/b_=x=.pem -> /usr/share/ca-certificates/mozilla/b (x).crt",
			"l 0777 0:0 ./etc/ssl/certs/c.pem -> /usr/share/ca-certificates/mozilla/c.crt",
			"l 0777 0:0 ./etc/ssl/certs/ce5e74ef.0 -> a.pem",
			"l 0777 0:0 ./etc/ssl/certs/ce5e74ef.1 -> c.pem")
	}
}

func TestInvalidBundle(t *testing.T) {
	cert := file{Name: "usr/share/ca-certificates/a.crt", Body: "x"}
	doc := file{Name: "usr/share/doc/ca-certificates/copyright"}
	for want, files := range map[string][]file{"no certificates": {doc}, "copyright": {cert}} {
		_, err := ReadBundle(testutil.Write(t, "a.tar", testutil.Tar(t, files...)))
		testutil.WantError(t, err, want)
	}
	entries := func(files ...file) error {
		b, err := ReadBundle(testutil.Write(t, "a.tar", testutil.Tar(t, append(files, doc)...)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = b.Entries(0o644, true)
		return err
	}
	testutil.WantError(t, entries(cert), "a.crt: invalid certificate")
	amazon := read(t, "amazon.crt")
	testutil.WantError(t, entries(file{Name: "usr/share/ca-certificates/a/x.crt", Body: amazon}, file{Name: "usr/share/ca-certificates/b/x.crt", Body: amazon}), "the same link x.pem")
}

func TestParseCertificates(t *testing.T) {
	amazon := read(t, "amazon.crt")
	block, _ := pem.Decode([]byte(amazon))
	for name, c := range map[string]struct {
		data string
		want int
		err  string
	}{
		"pem":       {amazon, 1, ""},
		"two":       {"# comment\n" + amazon + read(t, "names.crt"), 2, ""},
		"der":       {string(block.Bytes) + string(block.Bytes), 2, ""},
		"empty":     {"", 0, "no certificates"},
		"key":       {"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", 0, "PRIVATE KEY"},
		"broken":    {amazon + "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----\n", 0, "invalid PEM block"},
		"truncated": {string(block.Bytes[:100]), 0, "invalid certificate"},
		"trailing":  {string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: append(block.Bytes[:len(block.Bytes):len(block.Bytes)], 0)})), 0, "data after it"},
	} {
		certs, err := ParseCertificates([]byte(c.data))
		if c.err != "" {
			testutil.WantError(t, err, c.err)
		} else if err != nil || len(certs) != c.want {
			t.Errorf("%s: got %d, %v", name, len(certs), err)
		}
	}
}

// Java made the file, so this also tests the names of the entries.
func TestJKS(t *testing.T) {
	var k Keystore
	for range 2 { // A duplicate is ignored.
		if err := k.Add([]byte(read(t, "names.crt"))); err != nil {
			t.Fatal(err)
		}
	}
	data, err := k.JKS(DefaultPassword)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != read(t, "names.jks") {
		t.Error("the keystore is not the same as that of Java")
	}
	if other, err := k.JKS("other"); err != nil || bytes.Equal(other, data) {
		t.Error("the password has no effect")
	}
	testutil.WantError(t, k.Add([]byte("x")), "invalid certificate")
	k.entries[0].alias = strings.Repeat("x", 1<<16)
	_, err = k.JKS(DefaultPassword)
	testutil.WantError(t, err, "too long")
}

func TestAliases(t *testing.T) {
	block, _ := pem.Decode([]byte(read(t, "amazon.crt")))
	var k Keystore
	for range 3 { // The signature is not checked, so these are different certificates.
		if err := k.Add(block.Bytes); err != nil {
			t.Fatal(err)
		}
		block.Bytes = bytes.Clone(block.Bytes)
		block.Bytes[len(block.Bytes)-1]++
	}
	for i, want := range []string{"", " (2)", " (3)"} {
		if got := k.entries[i].alias; got != "cn=amazon root ca 1,o=amazon,c=us"+want {
			t.Errorf("alias %d is %q", i, got)
		}
	}
}

func TestPKCS12(t *testing.T) {
	var k Keystore
	if err := k.Add([]byte(read(t, "amazon.crt") + read(t, "amazon.crt"))); err != nil {
		t.Fatal(err)
	}
	one, err := k.PKCS12("pass")
	if err != nil {
		t.Fatal(err)
	}
	two, err := k.PKCS12("pass")
	if err != nil || !bytes.Equal(one, two) {
		t.Errorf("the output is not deterministic: %v", err)
	}
	certs, err := pkcs12.DecodeTrustStore(one, "pass")
	if err != nil || len(certs) != 1 || certs[0].Subject.CommonName != "Amazon Root CA 1" {
		t.Errorf("got %v, %v", certs, err)
	}
	if _, err := pkcs12.DecodeTrustStore(one, "wrong"); err == nil {
		t.Error("the wrong password works")
	}
	testutil.WantLines(t, render(t, KeystoreEntries("/a/b", 0o600, []byte("x"))), "d 0755 0:0 ./a/", "f 0600 0:0 ./a/b x")
}
