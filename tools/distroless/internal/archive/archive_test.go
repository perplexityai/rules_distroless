package archive

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

const control = "Package: a\nVersion: 1\nArchitecture: all\n"

// controlBzip2 is a control archive, because Go cannot compress with bzip2.
const controlBzip2 = "QlpoOTFBWSZTWb1kz+AAAF9/hMqQAEBAAfcQIABBgGrtngAAAIAoIAB0GlNMjT0gDTQaaAyDKamQ00AaAA0CG7k+IIErCCCF1SBGqWHKJICANpyWyCPP1jHgyItqSCZzFrnNp8gGymSGP9Rs3N59pVzR3H1EYKQFxUgThP0mYxuWpYsY6s5MIiA/F3JFOFCQvWTP4A=="

func names(t *testing.T, name string) []string {
	t.Helper()
	in, err := Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	var got []string
	if err := in.Each(func(h *tar.Header, r io.Reader) error {
		body, err := io.ReadAll(r)
		got = append(got, h.Name+"="+string(body))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestOpenDeb(t *testing.T) {
	for _, ext := range []string{"", ".gz", ".xz", ".zst"} {
		t.Run("compression"+ext, func(t *testing.T) {
			p := testutil.Write(t, "a.deb", testutil.Deb(t, control, ext, testutil.File{Name: "./usr/"}, testutil.File{Name: "./usr/a", Body: "x"}))
			in, err := Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			if !in.IsDeb || string(in.Control.Control) != control || in.Control.MD5Sums == nil {
				t.Errorf("got %+v", in.Control)
			}
			testutil.WantLines(t, names(t, p), "./usr/=", "./usr/a=x")
		})
	}
	t.Run("compression.bz2", func(t *testing.T) {
		bz2, err := base64.StdEncoding.DecodeString(controlBzip2)
		if err != nil {
			t.Fatal(err)
		}
		p := testutil.Write(t, "a.deb", testutil.Ar(
			testutil.Member{Name: "debian-binary", Data: []byte("2.0\n")},
			testutil.Member{Name: "control.tar.bz2/", Data: bz2}, // GNU ar adds a slash.
			testutil.Member{Name: "data.tar.bz2/", Data: bz2},
		))
		testutil.WantLines(t, names(t, p), "./control="+control)
	})
}

func TestOpenTar(t *testing.T) {
	data := testutil.Tar(t, testutil.File{Name: "a", Body: "x"})
	for _, ext := range []string{"", ".gz", ".xz", ".zst"} {
		// The name does not matter.
		testutil.WantLines(t, names(t, testutil.Write(t, "file", testutil.Compress(t, data, ext))), "a=x")
	}
	if got := names(t, testutil.Write(t, "empty.tar", nil)); len(got) != 0 {
		t.Errorf("an empty file has %q", got)
	}
}

func TestDpkgDeb(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb is not installed")
	}
	dir := filepath.Join(t.TempDir(), "a")
	if err := os.MkdirAll(filepath.Join(dir, "DEBIAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "DEBIAN", "control"), []byte(control+"Maintainer: a <a@example.com>\nDescription: a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, compression := range []string{"none", "gzip", "xz", "zstd"} {
		out := dir + "-" + compression + ".deb"
		if text, err := exec.Command("dpkg-deb", "-Z"+compression, "--root-owner-group", "--build", dir, out).CombinedOutput(); err != nil {
			t.Logf("dpkg-deb does not support %s: %s", compression, text)
			continue
		}
		testutil.WantLines(t, names(t, out), "./=", "./file=x")
	}
}

func TestInvalidPackages(t *testing.T) {
	version := testutil.Member{Name: "debian-binary", Data: []byte("2.0\n")}
	ctl := testutil.Member{Name: "control.tar", Data: testutil.ControlTar(t, control)}
	data := testutil.Member{Name: "data.tar", Data: testutil.Tar(t)}
	whole := testutil.Deb(t, control, ".gz", testutil.File{Name: "a", Body: "x"})
	badSize := testutil.Ar(version)
	copy(badSize[8+48:], "999       ")
	badMagic := testutil.Ar(version)
	badMagic[8+58] = 'x'
	for name, c := range map[string]struct {
		data []byte
		want string
	}{
		"no control":      {testutil.Ar(version, data), "no control archive"},
		"no data":         {testutil.Ar(version, ctl), "no data archive"},
		"empty":           {testutil.Ar(), "not a Debian package"},
		"other ar":        {testutil.Ar(ctl, data), "not a Debian package"},
		"other version":   {testutil.Ar(testutil.Member{Name: "debian-binary", Data: []byte("3.0\n")}, ctl, data), "unsupported Debian package format"},
		"no control file": {testutil.Ar(version, testutil.Member{Name: "control.tar", Data: testutil.Tar(t)}, data), "no control file"},
		"truncated":       {whole[:len(whole)-20], "invalid member size"},
		"half a header":   {testutil.Ar(version)[:40], "truncated"},
		"invalid size":    {badSize, "invalid member size"},
		"invalid header":  {badMagic, "invalid header"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Open(testutil.Write(t, "a.deb", c.data))
			testutil.WantError(t, err, c.want, "a.deb")
		})
	}
	if _, err := Open("does-not-exist"); !os.IsNotExist(err) {
		t.Errorf("got %v", err)
	}
}

func TestCorruptData(t *testing.T) {
	data := testutil.Tar(t, testutil.File{Name: "a", Body: "x"})
	for _, ext := range []string{".gz", ".xz", ".zst"} {
		packed := testutil.Compress(t, data, ext)
		in, err := Open(testutil.Write(t, "a.tar"+ext, packed[:len(packed)-6]))
		if err != nil {
			t.Fatal(err)
		}
		if err := in.Each(func(*tar.Header, io.Reader) error { return nil }); err == nil {
			t.Errorf("%s: a truncated archive is valid", ext)
		}
		in.Close()
	}
}

func TestReadAr(t *testing.T) {
	data := testutil.Ar(testutil.Member{Name: "odd", Data: []byte("abc")}, testutil.Member{Name: "even", Data: []byte("abcd")}, testutil.Member{Name: "empty"})
	members, err := ReadAr(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range members {
		body, _ := io.ReadAll(m.Data)
		got = append(got, m.Name+"="+string(body))
	}
	testutil.WantLines(t, got, "odd=abc", "even=abcd", "empty=")
	if _, err := ReadAr(bytes.NewReader([]byte("!<thin>\n")), 8); err == nil {
		t.Error("a thin archive is valid")
	}
}

func FuzzReadAr(f *testing.F) {
	f.Add(testutil.Ar(testutil.Member{Name: "a", Data: []byte("abc")}))
	f.Fuzz(func(t *testing.T, data []byte) {
		members, err := ReadAr(bytes.NewReader(data), int64(len(data)))
		for _, m := range members {
			if n, _ := io.Copy(io.Discard, m.Data); err == nil && n != m.Data.Size() {
				t.Errorf("%s is truncated", m.Name)
			}
		}
	})
}

func TestCompression(t *testing.T) {
	for p, want := range map[string]Compression{"a.tar": None, "a.tar.gz": Gzip, "a.tgz": Gzip, "a.tar.zst": Zstd, "a.tzst": Zstd} {
		if got, err := CompressionFor("auto", p); err != nil || got != want {
			t.Errorf("%s has %q, %v", p, got, err)
		}
	}
	if got, err := CompressionFor("gzip", "a.tar"); err != nil || got != Gzip {
		t.Errorf("got %q, %v", got, err)
	}
	_, err := CompressionFor("", "a.xz")
	testutil.WantError(t, err, "set --compression")
	_, err = CompressionFor("xz", "a")
	testutil.WantError(t, err, `unknown compression "xz"`)

	text := bytes.Repeat([]byte("some text\n"), 1<<17)
	for _, c := range []Compression{None, Gzip, Zstd} {
		var out [2]bytes.Buffer
		for i := range out {
			w, err := NewWriter(&out[i], c)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(text); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if !bytes.Equal(out[0].Bytes(), out[1].Bytes()) {
			t.Errorf("%s is not deterministic", c)
		}
		r, err := Decompress(&out[0])
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(r); err != nil || !bytes.Equal(got, text) {
			t.Errorf("%s: %d bytes, %v", c, len(got), err)
		}
	}
	if _, err := NewWriter(io.Discard, "xz"); err == nil {
		t.Error("NewWriter supports xz")
	}
}

func TestOpenControl(t *testing.T) {
	c, err := OpenControl(testutil.Write(t, "control.tar.xz", testutil.Compress(t, testutil.ControlTar(t, control), ".xz")))
	if err != nil || string(c.Control) != control {
		t.Errorf("got %+v, %v", c, err)
	}
	_, err = OpenControl(testutil.Write(t, "control.tar", testutil.Tar(t)))
	testutil.WantError(t, err, "no control file", "control.tar")
}
