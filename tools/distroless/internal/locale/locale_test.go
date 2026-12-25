package locale

import (
	"bytes"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

type file = testutil.File

func extract(t *testing.T, name string, data []byte, locales ...string) ([]string, error) {
	t.Helper()
	store := layer.NewStore()
	defer store.Close()
	entries, err := Extract(store, testutil.Write(t, name, data), locales)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := layer.Write(&b, entries, layer.Options{Compression: archive.None}); err != nil {
		t.Fatal(err)
	}
	return testutil.ReadTar(t, &b), nil
}

var files = []file{
	{Name: "./usr/"}, {Name: "./usr/lib/locale/", Mode: 0o711},
	{Name: "./usr/lib/locale/C.utf8/"}, {Name: "./usr/lib/locale/C.utf8/empty/"}, {Name: "./usr/lib/locale/C.utf8/LC_CTYPE", Body: "c"},
	{Name: "./usr/lib/locale/de_DE.utf8/LC_CTYPE", Hard: "./usr/lib/locale/C.utf8/LC_CTYPE"},
	{Name: "./usr/lib/locale/de_DE.utf8/LC_TIME", Link: "../C.utf8/x"},
	{Name: "./usr/lib/locale/de_DE@euro/LC_TIME", Body: "euro"},
	{Name: "./usr/share/doc/libc-bin/copyright", Body: "copyright"}, {Name: "./usr/share/doc/libc-bin/changelog"}, {Name: "./bin/x"},
}

func TestExtract(t *testing.T) {
	doc := []string{"d 0755 0:0 ./usr/share/", "d 0755 0:0 ./usr/share/doc/", "d 0755 0:0 ./usr/share/doc/libc-bin/", "f 0644 0:0 ./usr/share/doc/libc-bin/copyright copyright"}
	head := []string{"d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/lib/", "d 0711 0:0 ./usr/lib/locale/"}
	want := func(lines ...string) []string { return append(append(head[:3:3], lines...), doc...) }
	c := want("d 0755 0:0 ./usr/lib/locale/C.utf8/", "f 0644 0:0 ./usr/lib/locale/C.utf8/LC_CTYPE c", "d 0755 0:0 ./usr/lib/locale/C.utf8/empty/")
	inputs := map[string][]byte{"a.deb": testutil.Deb(t, testutil.Control("libc-bin", "1", "amd64"), ".zst", files...)}
	for _, ext := range []string{".gz", ".xz", ".zst"} {
		inputs["a.tar"+ext] = testutil.Compress(t, testutil.Tar(t, files...), ext)
	}
	for name, data := range inputs {
		for _, l := range []string{"C.UTF-8", "C.utf8"} {
			got, err := extract(t, name, data, l)
			if err != nil {
				t.Fatal(err)
			}
			testutil.WantLines(t, got, c...)
		}
	}
	// The file is a hard link to one of another locale.
	got, err := extract(t, "a.deb", inputs["a.deb"], "de_DE.UTF-8", "de_DE@euro")
	if err != nil {
		t.Fatal(err)
	}
	testutil.WantLines(t, got, want(
		"d 0755 0:0 ./usr/lib/locale/de_DE.utf8/", "f 0644 0:0 ./usr/lib/locale/de_DE.utf8/LC_CTYPE c", "l 0777 0:0 ./usr/lib/locale/de_DE.utf8/LC_TIME -> ../C.utf8/x",
		"d 0755 0:0 ./usr/lib/locale/de_DE@euro/", "f 0644 0:0 ./usr/lib/locale/de_DE@euro/LC_TIME euro")...)
}

func TestErrors(t *testing.T) {
	data := testutil.Tar(t, files...)
	for l, want := range map[string]string{"fr_FR.UTF-8": "it has C.utf8, de_DE.utf8, de_DE@euro", "": "invalid locale", "../x": "invalid locale", "..": "invalid locale"} {
		_, err := extract(t, "a.tar", data, l)
		testutil.WantError(t, err, want)
	}
	_, err := extract(t, "a.tar", data)
	testutil.WantError(t, err, "no locales")
	_, err = extract(t, "a.tar", testutil.Tar(t), "C")
	testutil.WantError(t, err, "it has none")
	_, err = extract(t, "a.tar", testutil.Tar(t, file{Name: "usr/lib/locale/C/a", Hard: "b"}), "C")
	testutil.WantError(t, err, "hard link to b")
}
