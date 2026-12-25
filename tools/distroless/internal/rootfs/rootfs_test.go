package rootfs

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/glob"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

type file = testutil.File

func deb(t testing.TB, name string, fields []string, files ...file) Input {
	t.Helper()
	return Input{Path: testutil.Write(t, name+".deb", testutil.Deb(t, testutil.Control(name, "1", "amd64", fields...), ".gz", files...))}
}

func tarball(t testing.TB, name string, files ...file) Input {
	t.Helper()
	return Input{Path: testutil.Write(t, name, testutil.Tar(t, files...))}
}

func globs(t testing.TB, patterns ...string) glob.Set {
	t.Helper()
	s, err := glob.Compile(patterns)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func merge(t testing.TB, opts Options, inputs ...Input) ([]string, error) {
	t.Helper()
	store := layer.NewStore()
	defer store.Close()
	tree, err := Merge(store, inputs, opts)
	if err != nil {
		return nil, err
	}
	return render(t, tree), nil
}

func render(t testing.TB, tree *Tree) []string {
	t.Helper()
	var b bytes.Buffer
	if err := layer.Write(&b, tree.Entries, layer.Options{Compression: archive.None}); err != nil {
		t.Fatal(err)
	}
	return testutil.ReadTar(t, &b)
}

func want(t testing.TB, opts Options, inputs []Input, lines ...string) {
	t.Helper()
	got, err := merge(t, opts, inputs...)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WantLines(t, got, lines...)
}

func TestMerge(t *testing.T) {
	a := deb(t, "a", nil, file{Name: "./"}, file{Name: "./usr/", Mode: 0o700}, file{Name: "./usr/su", Body: "x", Mode: 0o4755, UID: 1, GID: 2}, file{Name: "./usr/hard", Hard: "./usr/su"}, file{Name: "./usr/link", Link: "su"})
	b := tarball(t, "b.tar", file{Name: "usr/"}, file{Name: "/usr//b", Body: "y"}, file{Name: "run/pipe", Type: tar.TypeFifo})
	lines := []string{
		"p 0644 0:0 ./run/pipe",
		"d 0755 0:0 ./usr/",
		"f 0644 0:0 ./usr/b y",
		"f 4755 1:2 ./usr/hard x",
		"l 0777 0:0 ./usr/link -> su",
		"h 4755 1:2 ./usr/su -> ./usr/hard",
	}
	want(t, Options{}, []Input{a, b}, lines...)
	want(t, Options{Parents: true}, []Input{a, b}, append([]string{"d 0755 0:0 ./run/"}, lines...)...)
	want(t, Options{}, nil)
}

func TestMergedUsr(t *testing.T) {
	a := deb(t, "a", nil,
		file{Name: "./bin/"}, file{Name: "./bin/sh", Link: "dash"}, file{Name: "./bin/dash", Body: "x"},
		file{Name: "./bin/up", Link: "../usr/bin/env"}, file{Name: "./bin/etc", Link: "../etc/x"}, file{Name: "./bin/abs", Link: "/bin/dash"},
		file{Name: "./lib64/"}, file{Name: "./lib64/ld.so", Link: "../lib/x/ld.so"},
		file{Name: "./lib/x/ld.so", Body: "ld"}, file{Name: "./lib/x/hard", Hard: "./lib/x/ld.so"},
		file{Name: "./usr/lib/up.so", Link: "../../lib/x/ld.so"}, // From below /usr, it still works.
		file{Name: "./usr/bin/same", Link: "/bin/same"}, file{Name: "./bin/same", Body: "same"},
	)
	base := deb(t, "base", nil, file{Name: "./bin", Link: "usr/bin"}, file{Name: "./sbin", Link: "/usr/sbin"}, file{Name: "./usr/bin/", Mode: 0o711}, file{Name: "./usr/sbin/"})
	lines := []string{
		"l 0777 0:0 ./bin -> usr/bin",
		"l 0777 0:0 ./lib -> usr/lib",
		"l 0777 0:0 ./lib64 -> usr/lib64",
		"d 0755 0:0 ./usr/",
		"d 0711 0:0 ./usr/bin/",
		"l 0777 0:0 ./usr/bin/abs -> /bin/dash",
		"f 0644 0:0 ./usr/bin/dash x",
		"l 0777 0:0 ./usr/bin/etc -> ../../etc/x",
		"f 0644 0:0 ./usr/bin/same same",
		"l 0777 0:0 ./usr/bin/sh -> dash",
		"l 0777 0:0 ./usr/bin/up -> env",
		"d 0755 0:0 ./usr/lib/",
		"l 0777 0:0 ./usr/lib/up.so -> ../../lib/x/ld.so",
		"f 0644 0:0 ./usr/lib/x/hard ld",
		"h 0644 0:0 ./usr/lib/x/ld.so -> ./usr/lib/x/hard",
		"d 0755 0:0 ./usr/lib64/",
		"l 0777 0:0 ./usr/lib64/ld.so -> ../lib/x/ld.so",
		"d 0755 0:0 ./usr/sbin/",
	}
	lines = append(lines[:3:3], append([]string{"l 0777 0:0 ./sbin -> usr/sbin"}, lines[3:]...)...)
	want(t, Options{MergedUsr: true}, []Input{a, base}, lines...)

	for _, name := range []string{"bin", "sbin", "lib", "lib32", "lib64", "libx32"} {
		want(t, Options{MergedUsr: true}, []Input{tarball(t, "a.tar", file{Name: name + "/x"})},
			"l 0777 0:0 ./"+name+" -> usr/"+name, "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/"+name+"/", "f 0644 0:0 ./usr/"+name+"/x")
	}
	// There is nothing to link.
	want(t, Options{MergedUsr: true}, []Input{tarball(t, "a.tar", file{Name: "library/x"})}, "f 0644 0:0 ./library/x")

	// The paths are different in the packages, but not after the merge.
	one, two := tarball(t, "one.tar", file{Name: "bin/x", Body: "1"}), tarball(t, "two.tar", file{Name: "usr/bin/x", Body: "2"})
	_, err := merge(t, Options{MergedUsr: true}, one, two)
	testutil.WantError(t, err, "/usr/bin/x: one.tar and two.tar (different content)")
	if _, err := merge(t, Options{}, one, two); err != nil {
		t.Error(err)
	}
}

func TestSymlinkedDirectories(t *testing.T) {
	// The second package has files below a symlink of the first.
	want(t, Options{}, []Input{
		tarball(t, "a.tar", file{Name: "usr/lib/"}, file{Name: "lib", Link: "usr/lib"}),
		tarball(t, "b.tar", file{Name: "lib/"}, file{Name: "lib/x", Body: "x"}),
	}, "l 0777 0:0 ./lib -> usr/lib", "d 0755 0:0 ./usr/lib/", "f 0644 0:0 ./usr/lib/x x")
	_, err := merge(t, Options{}, tarball(t, "a.tar", file{Name: "a", Link: "b"}, file{Name: "b", Link: "a"}, file{Name: "a/x"}))
	testutil.WantError(t, err, "too many levels of symlinks")
}

func TestConflicts(t *testing.T) {
	a := deb(t, "a", nil, file{Name: "etc/x", Body: "1"})
	for name, c := range map[string]struct {
		file file
		want string
	}{
		"content":   {file{Name: "etc/x", Body: "2"}, "different content"},
		"mode":      {file{Name: "etc/x", Body: "1", Mode: 0o755}, "modes 0644 and 0755"},
		"owner":     {file{Name: "etc/x", Body: "1", UID: 5}, "owners 0:0 and 5:0"},
		"symlink":   {file{Name: "etc/x", Link: "y"}, "file and symlink"},
		"directory": {file{Name: "etc/x/"}, "file and directory"},
		"below":     {file{Name: "etc/x/y"}, "file, but another input has etc/x/y"},
		"xattr":     {file{Name: "etc/x", Body: "1", PAX: map[string]string{"SCHILY.xattr.user.a": "b"}}, "different extended attributes"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := merge(t, Options{}, a, tarball(t, "b.tar", c.file))
			testutil.WantError(t, err, "1 file conflict(s)", "/etc/x: a and b.tar ("+c.want+")", "--allow-overwrite")
		})
	}
	_, err := merge(t, Options{}, tarball(t, "a.tar", file{Name: "l", Link: "a"}), tarball(t, "b.tar", file{Name: "l", Link: "b"}))
	testutil.WantError(t, err, "symlinks to a and b")

	var one, two []file
	for i := range 30 {
		one = append(one, file{Name: fmt.Sprintf("f%02d", i), Body: "1"})
		two = append(two, file{Name: fmt.Sprintf("f%02d", i), Body: "2"})
	}
	_, err = merge(t, Options{}, tarball(t, "a.tar", one...), tarball(t, "b.tar", two...))
	testutil.WantError(t, err, "30 file conflict(s)", "/f00", "/f19", "and 10 more")

	// The same file twice is fine, whatever its time is. Directories can differ.
	want(t, Options{}, []Input{a, deb(t, "b", nil, file{Name: "etc/", Mode: 0o700}, file{Name: "etc/x", Body: "1"}), tarball(t, "c.tar", file{Name: "etc/", UID: 3})},
		"d 0755 3:0 ./etc/", "f 0644 0:0 ./etc/x 1")
	// In a single archive, the last one wins, as with tar.
	want(t, Options{}, []Input{tarball(t, "a.tar", file{Name: "x", Body: "1"}, file{Name: "x", Body: "2"})}, "f 0644 0:0 ./x 2")
}

func TestConflictPolicies(t *testing.T) {
	a := deb(t, "a", nil, file{Name: "x", Body: "1"}, file{Name: "y", Body: "1"})
	b := deb(t, "b", nil, file{Name: "x", Body: "2"})
	second := []string{"f 0644 0:0 ./x 2", "f 0644 0:0 ./y 1"}
	first := []string{"f 0644 0:0 ./x 1", "f 0644 0:0 ./y 1"}
	want(t, Options{LastWins: true}, []Input{a, b}, second...)
	want(t, Options{LastWins: true}, []Input{b, a}, first...)
	want(t, Options{AllowOverwrite: globs(t, "x")}, []Input{a, b}, second...)
	want(t, Options{LayerOrder: []string{"a", "b"}}, []Input{b, a}, second...)
	want(t, Options{LayerOrder: []string{"b", "a"}}, []Input{a, b}, first...)
	want(t, Options{Exclude: globs(t, "x")}, []Input{a, b}, "f 0644 0:0 ./y 1")
	want(t, Options{Include: globs(t, "y")}, []Input{a, b}, "f 0644 0:0 ./y 1")
	named := b
	named.Name = "other"
	want(t, Options{LayerOrder: []string{"a", "other"}}, []Input{named, a}, second...)

	for order, text := range map[string]string{"a,typo": `"typo", which is not an input`, "a,a": `"a" twice`} {
		_, err := merge(t, Options{LayerOrder: strings.Split(order, ",")}, a, b)
		testutil.WantError(t, err, text)
	}
	_, err := merge(t, Options{AllowOverwrite: globs(t, "y")}, a, b)
	testutil.WantError(t, err, "/x: a and b")
	_, err = merge(t, Options{LayerOrder: []string{"a"}}, a, b)
	testutil.WantError(t, err, "/x: a and b")

	// A directory and a file cannot both be there.
	dir, plain := tarball(t, "dir.tar", file{Name: "x/"}, file{Name: "x/y", Body: "1"}), tarball(t, "plain.tar", file{Name: "x", Body: "2"})
	want(t, Options{LastWins: true}, []Input{dir, plain}, "f 0644 0:0 ./x 2")
	want(t, Options{LastWins: true}, []Input{plain, dir}, "d 0755 0:0 ./x/", "f 0644 0:0 ./x/y 1")
	noEntry := tarball(t, "no-entry.tar", file{Name: "x/y", Body: "1"})
	want(t, Options{LastWins: true}, []Input{plain, noEntry}, "f 0644 0:0 ./x/y 1")
	want(t, Options{LastWins: true}, []Input{noEntry, plain}, "f 0644 0:0 ./x 2")
}

func TestReplaces(t *testing.T) {
	a := deb(t, "a", nil, file{Name: "x", Body: "1"})
	b := deb(t, "b", []string{"Replaces: a (<< 2)"}, file{Name: "x", Body: "2"})
	for _, inputs := range [][]Input{{a, b}, {b, a}} {
		want(t, Options{}, inputs, "f 0644 0:0 ./x 2")
	}
	_, err := merge(t, Options{}, a, deb(t, "b", []string{"Replaces: a (<< 1)"}, file{Name: "x", Body: "2"}))
	testutil.WantError(t, err, "/x: a and b")
}

func TestFilters(t *testing.T) {
	a := tarball(t, "a.tar", file{Name: "usr/"}, file{Name: "usr/bin/"}, file{Name: "usr/bin/a", Body: "a"}, file{Name: "usr/share/"}, file{Name: "usr/share/doc/"}, file{Name: "usr/share/doc/a", Body: "doc"}, file{Name: "etc/"})
	want(t, Options{Exclude: globs(t, "usr/share/doc", "etc")}, []Input{a}, "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/bin/", "f 0644 0:0 ./usr/bin/a a", "d 0755 0:0 ./usr/share/")
	want(t, Options{Include: globs(t, "usr/bin/*")}, []Input{a}, "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/bin/", "f 0644 0:0 ./usr/bin/a a")
	want(t, Options{Include: globs(t, "usr/**"), Exclude: globs(t, "**/share")}, []Input{a}, "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/bin/", "f 0644 0:0 ./usr/bin/a a")
	want(t, Options{StripPrefix: "/usr/bin"}, []Input{a}, "f 0644 0:0 ./a a")
	stripped := a
	stripped.StripPrefix = "usr/share/doc/"
	want(t, Options{StripPrefix: "usr/bin"}, []Input{stripped}, "f 0644 0:0 ./a doc")
	_, err := merge(t, Options{StripPrefix: "opt"}, a)
	testutil.WantError(t, err, `nothing below the prefix "opt"`)
}

func TestStatus(t *testing.T) {
	b := deb(t, "b", []string{"Status: x", "Description: text", " more"})
	a := deb(t, "a", nil)
	store := layer.NewStore()
	defer store.Close()
	tree, err := Merge(store, []Input{b, a, a, tarball(t, "other.tar")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.AddControl(testutil.Write(t, "control.tar.gz", testutil.Compress(t, testutil.ControlTar(t, testutil.Control("c", "2", "all")), ".gz"))); err != nil {
		t.Fatal(err)
	}
	status := func(format StatusFormat) []string {
		entries, err := tree.Status(format)
		if err != nil {
			t.Fatal(err)
		}
		return render(t, &Tree{Entries: entries})
	}
	testutil.WantLines(t, status(StatusFile), `f 0644 0:0 ./var/lib/dpkg/status Package: a
Status: install ok installed
Version: 1
Architecture: amd64

Package: b
Status: install ok installed
Version: 1
Architecture: amd64
Description: text
 more

Package: c
Status: install ok installed
Version: 2
Architecture: all

`)
	testutil.WantLines(t, status(StatusDir),
		"f 0644 0:0 ./var/lib/dpkg/status.d/a Package: a\nVersion: 1\nArchitecture: amd64\n",
		"f 0644 0:0 ./var/lib/dpkg/status.d/a.md5sums 0  usr/file\n",
		"f 0644 0:0 ./var/lib/dpkg/status.d/b Package: b\nVersion: 1\nArchitecture: amd64\nStatus: x\nDescription: text\n more\n",
		"f 0644 0:0 ./var/lib/dpkg/status.d/b.md5sums 0  usr/file\n",
		"f 0644 0:0 ./var/lib/dpkg/status.d/c Package: c\nVersion: 2\nArchitecture: all\n",
		"f 0644 0:0 ./var/lib/dpkg/status.d/c.md5sums 0  usr/file\n",
	)
	if _, err := tree.Status("x"); err == nil {
		t.Error("the format x is valid")
	}
	if err := tree.AddStatus(StatusFile); err != nil || len(tree.Entries) != 1 {
		t.Errorf("got %v, %v", tree.Entries, err)
	}
	testutil.WantError(t, tree.AddStatus(StatusFile), "already has /var/lib/dpkg/status")

	if err := tree.AddControl(testutil.Write(t, "control.tar", testutil.ControlTar(t, testutil.Control("a", "2", "amd64")))); err != nil {
		t.Fatal(err)
	}
	_, err = tree.Status(StatusFile)
	testutil.WantError(t, err, "package a is installed twice")
}

func TestLock(t *testing.T) {
	a := deb(t, "a", nil, file{Name: "x"})
	data := testutil.Deb(t, testutil.Control("a", "1", "amd64"), ".gz", file{Name: "x"})
	lookup := func(sum string, err error) LockLookup {
		return func(id, name, version, arch string) (string, string, error) {
			if id == "main/z:amd64=3" {
				return testutil.Control("z", "3", "amd64"), "", err
			}
			if name != "a" || version != "1" || arch != "amd64" {
				t.Errorf("got %q, %q, %q, %q", id, name, version, arch)
			}
			return "", sum, err
		}
	}
	if _, err := merge(t, Options{Lock: lookup(fmt.Sprintf("%x", sha256.Sum256(data)), nil)}, a); err != nil {
		t.Error(err)
	}
	_, err := merge(t, Options{Lock: lookup("0123", nil)}, a)
	testutil.WantError(t, err, "but the lockfile has 0123")
	_, err = merge(t, Options{Lock: lookup("", errors.New("not in the lockfile"))}, a)
	testutil.WantError(t, err, "a.deb: not in the lockfile")

	// A data archive has its control file in the lockfile.
	in := tarball(t, "data.tar", file{Name: "x"})
	in.Package = "main/z:amd64=3"
	store := layer.NewStore()
	defer store.Close()
	tree, err := Merge(store, []Input{in}, Options{Lock: lookup("", nil)})
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := tree.Status(StatusDir); err != nil || len(entries) != 1 || entries[0].Path != "var/lib/dpkg/status.d/z" {
		t.Errorf("got %v, %v", entries, err)
	}
}

func TestInvalidInputs(t *testing.T) {
	for name, c := range map[string]struct {
		input Input
		want  string
	}{
		"hard link":    {tarball(t, "a.tar", file{Name: "a", Hard: "b"}), "a is a hard link to b, which is not in the archive"},
		"missing":      {Input{Path: "does-not-exist"}, "does-not-exist"},
		"package name": {Input{Path: testutil.Write(t, "a.deb", testutil.Deb(t, testutil.Control("../a", "1", "all"), ""))}, "invalid package name"},
		"no version":   {Input{Path: testutil.Write(t, "a.deb", testutil.Deb(t, "Package: a\n", ""))}, "no Package, Version or Architecture"},
		"type":         {tarball(t, "a.tar", file{Name: "a", Type: '7'}), "unsupported type"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := merge(t, Options{}, c.input)
			testutil.WantError(t, err, c.want)
		})
	}
	// Paths cannot lead out of the root.
	want(t, Options{}, []Input{tarball(t, "a.tar", file{Name: "../../etc/x"})}, "f 0644 0:0 ./etc/x")
}
