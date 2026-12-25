package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

type tfile = testutil.File

func run(t testing.TB, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = Main(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func ok(t testing.TB, args ...string) string {
	t.Helper()
	code, stdout, stderr := run(t, args...)
	if code != 0 || stderr != "" {
		t.Fatalf("%q: exit code %d, %s", args, code, stderr)
	}
	return stdout
}

func fails(t testing.TB, want string, args ...string) {
	t.Helper()
	if code, _, stderr := run(t, args...); code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("%q: exit code %d, %q does not have %q", args, code, stderr, want)
	}
}

func readLayer(t testing.TB, name string) []string {
	t.Helper()
	f, err := archive.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	raw, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	r, err := archive.Decompress(raw)
	if err != nil {
		t.Fatal(err)
	}
	return testutil.ReadTar(t, r)
}

func TestUsage(t *testing.T) {
	if code, _, stderr := run(t); code != 2 || !strings.Contains(stderr, "apt-lock") {
		t.Errorf("got %d, %s", code, stderr)
	}
	if out := ok(t, "help"); !strings.Contains(out, "java-keystore") {
		t.Errorf("got %s", out)
	}
	if out := ok(t, "version"); out != "dev\n" {
		t.Errorf("got %q", out)
	}
	if code, _, stderr := run(t, "x"); code != 2 || !strings.Contains(stderr, `unknown command "x"`) {
		t.Errorf("got %d, %s", code, stderr)
	}
	for _, c := range commands {
		if code, _, stderr := run(t, c.name, "--help"); code != 0 || !strings.Contains(stderr, "Usage: distroless-tool "+c.name) {
			t.Errorf("%s: got %d, %s", c.name, code, stderr)
		}
		if code, _, stderr := run(t, c.name, "--not-a-flag"); code != 2 || !strings.Contains(stderr, "not-a-flag") {
			t.Errorf("%s: got %d, %s", c.name, code, stderr)
		}
		if code, _, stderr := run(t, c.name); code != 1 || !strings.HasPrefix(stderr, "error: "+c.name+": ") {
			t.Errorf("%s: got %d, %s", c.name, code, stderr)
		}
	}
}

func TestSpecs(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out.tar")
	for _, c := range []struct {
		command, spec string
		flags, want   []string
	}{
		{"passwd", `[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/x"}]`, nil, []string{"d 0755 0:0 ./etc/", "f 0644 0:0 ./etc/passwd a:!:1:1::/:/x\n"}},
		{"group", `[{"name": "a", "gid": 1}]`, []string{"--mode=0600"}, []string{"d 0755 0:0 ./etc/", "f 0600 0:0 ./etc/group a:!:1:\n"}},
		{"os-release", `{"ID": "x"}`, []string{"--path=/etc/os-release"}, []string{"d 0755 0:0 ./etc/", "f 0644 0:0 ./etc/os-release ID=x\n"}},
		{"home", `[{"home": "/a", "uid": 1, "gid": 2}]`, nil, []string{"d 0700 1:2 ./a/"}},
	} {
		spec := testutil.Write(t, "spec.json", []byte(c.spec))
		ok(t, append([]string{c.command, "--spec", spec, "--out", out}, c.flags...)...)
		testutil.WantLines(t, readLayer(t, out), c.want...)
		fails(t, "--spec is missing", c.command, "--out", out)
		fails(t, "--out is missing", c.command, "--spec", spec)
		fails(t, "unexpected argument", c.command, "--spec", spec, "--out", out, "x")
		fails(t, "does-not-exist", c.command, "--spec", "does-not-exist", "--out", out)
		fails(t, "bad.json", c.command, "--spec", testutil.Write(t, "bad.json", []byte("x")), "--out", out)
		if c.command != "home" {
			fails(t, "--mode", c.command, "--spec", spec, "--out", out, "--mode=x")
		}
	}
}

func deb(t testing.TB, name string, files ...tfile) string {
	t.Helper()
	return testutil.Write(t, name+".deb", testutil.Deb(t, testutil.Control(name, "1", "amd64"), ".xz", files...))
}

func TestRootfs(t *testing.T) {
	dir := t.TempDir()
	a := deb(t, "a", tfile{Name: "./bin/x", Body: "a"}, tfile{Name: "./doc/x"})
	b := deb(t, "b", tfile{Name: "./usr/bin/x", Body: "b"})
	out, status := filepath.Join(dir, "out.tar.zst"), filepath.Join(dir, "status")
	fails(t, "/usr/bin/x: a and b (different content)", "rootfs", "--merged-usr", "--out", out, a, b)
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("there is an output after an error: %v", err)
	}

	// Flags can be after the inputs, and in a file.
	params := testutil.Write(t, "params", []byte("--merged-usr\n"+a+"\r\n\n"+b+"\n--exclude=doc\n"))
	merged := func(x string) []string {
		return []string{"l 0777 0:0 ./bin -> usr/bin", "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/bin/", "f 0644 0:0 ./usr/bin/x " + x}
	}
	for _, c := range []struct{ flag, want string }{{"--conflict-policy=last-wins", "b"}, {"--allow-overwrite=/usr/bin/x", "b"}, {"--layer-order=a,b", "b"}, {"--layer-order=b,a", "a"}} {
		ok(t, "rootfs", "@"+params, c.flag, "--out", out, "--dpkg-status-out", status)
		testutil.WantLines(t, readLayer(t, out), merged(c.want)...)
	}
	text, err := os.ReadFile(status)
	if err != nil || strings.Count(string(text), "Status: install ok installed") != 2 {
		t.Errorf("got %s, %v", text, err)
	}

	inputs := testutil.Write(t, "inputs.json", fmt.Appendf(nil, `[{"path": %q, "strip_prefix": "doc"}]`, a))
	ok(t, "rootfs", "--inputs", inputs, "--out", out, "--embed-dpkg-status", "--create-parents")
	testutil.WantLines(t, readLayer(t, out), "d 0755 0:0 ./var/", "d 0755 0:0 ./var/lib/", "d 0755 0:0 ./var/lib/dpkg/", "f 0644 0:0 ./var/lib/dpkg/status Package: a\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n", "f 0644 0:0 ./x")

	ok(t, "rootfs", a, "--dpkg-status-out", filepath.Join(dir, "s.tar.gz"), "--dpkg-status-format=status.d")
	if lines := readLayer(t, filepath.Join(dir, "s.tar.gz")); len(lines) != 6 || !strings.Contains(lines[4], "status.d/a Package: a") {
		t.Errorf("got %q", lines)
	}
	for want, args := range map[string][]string{
		"no inputs":            {"--out", out},
		"--out is missing":     {a},
		"--conflict-policy":    {a, "--out", out, "--conflict-policy=x"},
		"--dpkg-status-format": {a, "--out", out, "--dpkg-status-format=x"},
		"--exclude":            {a, "--out", out, "--exclude=[x"},
		"has to be a .tar":     {a, "--dpkg-status-out", status, "--dpkg-status-format=status.d"},
		"--mtime":              {a, "--out", out, "--mtime=x"},
		"not a lockfile":       {a, "--out", out, "--lock", testutil.Write(t, "lock", []byte("{}"))},
		"unknown field":        {"--out", out, "--inputs", testutil.Write(t, "in", []byte(`[{"paht": "x"}]`))},
		"does-not-exist":       {"@does-not-exist"},
	} {
		fails(t, want, append([]string{"rootfs"}, args...)...)
	}
}

func TestDeterminism(t *testing.T) {
	dir := t.TempDir()
	a, b := deb(t, "a", tfile{Name: "./bin/x", Body: "a"}, tfile{Name: "./bin/y", Hard: "./bin/x"}), deb(t, "b", tfile{Name: "./usr/z", Link: "x"})
	for _, ext := range []string{".tar", ".tar.gz", ".tar.zst"} {
		var first []byte
		for i, inputs := range [][]string{{a, b}, {a, b}, {b, a}} { // Without conflicts, the order does not matter.
			out := filepath.Join(dir, fmt.Sprint(i)+ext)
			ok(t, append([]string{"rootfs", "--merged-usr", "--embed-dpkg-status", "--out", out}, inputs...)...)
			data, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if first == nil {
				first = data
			}
			if !bytes.Equal(first, data) {
				t.Errorf("%s: run %d is different", ext, i)
			}
		}
	}
}

func TestCertificates(t *testing.T) {
	dir := t.TempDir()
	cert, err := os.ReadFile("../certs/testdata/amazon.crt")
	if err != nil {
		t.Fatal(err)
	}
	input := deb(t, "ca-certificates", tfile{Name: "./usr/share/ca-certificates/a.crt", Body: string(cert)}, tfile{Name: "./usr/share/doc/ca-certificates/copyright"})
	out, pem := filepath.Join(dir, "out.tar"), filepath.Join(dir, "out.pem")
	ok(t, "cacerts", input, "--out", out, "--pem-out", pem)
	if n := len(readLayer(t, out)); n != 9 {
		t.Errorf("the layer has %d entries", n)
	}
	if got, err := os.ReadFile(pem); err != nil || !bytes.Equal(got, cert) {
		t.Errorf("got %s, %v", got, err)
	}
	ok(t, "cacerts", input, "--out", out, "--symlinks")
	if lines := strings.Join(readLayer(t, out), "\n"); !strings.Contains(lines, "./etc/ssl/certs/ce5e74ef.0 -> a.pem") {
		t.Errorf("got %s", lines)
	}

	store := filepath.Join(dir, "store")
	for format, magic := range map[string]string{"jks": "\xfe\xed\xfe\xed", "pkcs12": "\x30\x82"} {
		ok(t, "java-keystore", pem, "--out", out, "--format", format, "--keystore-out", store)
		data, err := os.ReadFile(store)
		if err != nil || !strings.HasPrefix(string(data), magic) {
			t.Errorf("%s: got %.8q, %v", format, data, err)
		}
		if lines := readLayer(t, out); lines[len(lines)-1] != "f 0644 0:0 ./etc/ssl/certs/java/cacerts "+string(data) {
			t.Errorf("%s: the layer is %.100q", format, lines)
		}
	}
	fails(t, "--format", "java-keystore", pem, "--out", out, "--format=x")
	fails(t, "invalid certificate", "java-keystore", input, "--out", out)
}

func TestLocale(t *testing.T) {
	input := deb(t, "libc-bin", tfile{Name: "./usr/lib/locale/C.utf8/x", Body: "x"})
	out := filepath.Join(t.TempDir(), "out.tar.gz")
	ok(t, "locale", input, "--out", out)
	if lines := readLayer(t, out); lines[len(lines)-1] != "f 0644 0:0 ./usr/lib/locale/C.utf8/x x" {
		t.Errorf("got %q", lines)
	}
	fails(t, `the locale "x"`, "locale", input, "--out", out, "--locale=x")
}

func TestContents(t *testing.T) {
	input := deb(t, "a", tfile{Name: "./"}, tfile{Name: "./a", Body: "xy", Mode: 0o4755}, tfile{Name: "./b", Hard: "./a"}, tfile{Name: "./c", Link: "./a"})
	want := `[
  {
    "path": "a",
    "type": "file",
    "mode": "4755",
    "size": 2
  },
  {
    "path": "b",
    "type": "hardlink",
    "mode": "0644",
    "link": "a"
  },
  {
    "path": "c",
    "type": "symlink",
    "mode": "0644",
    "link": "./a"
  }
]
`
	got := ok(t, "contents", input)
	if got != want {
		t.Errorf("got %s", got)
	}
	out := filepath.Join(t.TempDir(), "out.json")
	ok(t, "contents", input, "--out", out)
	if data, err := os.ReadFile(out); err != nil || string(data) != got {
		t.Errorf("got %s, %v", data, err)
	}
}

func TestExtract(t *testing.T) {
	input := deb(t, "a", tfile{Name: "./d/a", Body: "xy", Mode: 0o755}, tfile{Name: "./d/b", Hard: "./d/a"}, tfile{Name: "./c", Body: "c"}, tfile{Name: "./empty/"})
	dir := t.TempDir()
	ok(t, "extract", "--out-dir", dir, input, "/d/b")
	if data, err := os.ReadFile(filepath.Join(dir, "d/b")); err != nil || string(data) != "xy" {
		t.Errorf("got %s, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "c")); !os.IsNotExist(err) {
		t.Errorf("another file is there: %v", err)
	}
	for range 2 { // It replaces files.
		ok(t, "extract", "--out-dir", dir, input)
	}
	for _, name := range []string{"c", "d/a", "empty"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	fails(t, "does not have x", "extract", "--out-dir", dir, input, "x")

	// An archive cannot write to another directory through a symlink.
	outside := t.TempDir()
	evil := testutil.Write(t, "evil.tar", testutil.Tar(t, tfile{Name: "l", Link: outside}, tfile{Name: "l/x", Body: "x"}))
	fails(t, "l", "extract", "--out-dir", dir, evil)
	if _, err := os.Stat(filepath.Join(outside, "x")); !os.IsNotExist(err) {
		t.Errorf("the file is outside of the directory: %v", err)
	}
}

func TestAptLock(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		name = filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	packages := func(version string) {
		text := "Package: a\nVersion: " + version + "\nArchitecture: amd64\nFilename: pool/a.deb\nSize: 1\nSHA256: " + strings.Repeat("0", 64) + "\n"
		write("repo/dists/s/main/binary-amd64/Packages", text)
		write("repo/dists/s/Release", fmt.Sprintf("Suite: s\nDate: %s\nSHA256:\n %x %d main/binary-amd64/Packages\n", time.Now().UTC().Format(time.RFC1123), sha256.Sum256([]byte(text)), len(text)))
	}
	packages("1")
	url := "file://" + filepath.ToSlash(filepath.Join(dir, "repo"))
	manifest, out := filepath.Join(dir, "manifest.yaml"), filepath.Join(dir, "lock.json")
	write("manifest.yaml", fmt.Sprintf("sources:\n  - urls: [%q]\n    suites: [s]\n    components: [main]\n    architectures: [amd64]\n    allow_unsigned: true\npackages: [a]\n", url))
	lock := func(args ...string) (int, string) {
		code, _, stderr := run(t, append([]string{"apt-lock", "--manifest", manifest, "--out", out}, args...)...)
		return code, stderr
	}
	if code, stderr := lock(); code != 0 {
		t.Fatal(stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(data), `"s/a:amd64=1"`) {
		t.Errorf("got %s, %v", data, err)
	}
	if code, stderr := lock("--check"); code != 0 {
		t.Error(stderr)
	}
	packages("2")
	if code, stderr := lock("--check"); code != 1 || !strings.Contains(stderr, "not up to date") {
		t.Errorf("got %d, %s", code, stderr)
	}
	if after, _ := os.ReadFile(out); !bytes.Equal(after, data) {
		t.Error("--check writes the lockfile")
	}
	write("manifest.yaml", "packages: [a]\n")
	if code, _ := lock(); code != 1 {
		t.Error("the manifest without sources is valid")
	}
	fails(t, "--manifest or --out is missing", "apt-lock", "--out", out)
}
