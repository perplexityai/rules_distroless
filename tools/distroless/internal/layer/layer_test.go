package layer

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

func write(t *testing.T, entries []*Entry, opts Options) []byte {
	t.Helper()
	if opts.Compression == "" {
		opts.Compression = archive.None
	}
	var b bytes.Buffer
	if err := Write(&b, entries, opts); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestWrite(t *testing.T) {
	file := File("/usr/bin/b", 0o4755, []byte("body"))
	hard := &Entry{Path: "usr/bin/a", Inode: file.Inode}
	fifo := &Entry{Path: "run/fifo", Inode: &Inode{Type: tar.TypeFifo, Mode: 0o600, UID: 1, GID: 2}}
	entries := WithParents([]*Entry{file, hard, Symlink("usr/bin/c", "a"), fifo, Dir("usr/bin", 0o700), Dir("", 0o755)})
	out := write(t, entries, Options{})
	testutil.WantLines(t, testutil.ReadTar(t, bytes.NewReader(out)),
		"d 0755 0:0 ./run/",
		"p 0600 1:2 ./run/fifo",
		"d 0755 0:0 ./usr/",
		"d 0700 0:0 ./usr/bin/",
		"f 4755 0:0 ./usr/bin/a body",
		"h 4755 0:0 ./usr/bin/b -> ./usr/bin/a",
		"l 0777 0:0 ./usr/bin/c -> a",
	)

	// The order of the entries does not matter.
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}
	for _, c := range []archive.Compression{archive.None, archive.Gzip, archive.Zstd} {
		if a, b := write(t, entries, Options{Compression: c}), write(t, entries, Options{Compression: c}); !bytes.Equal(a, b) {
			t.Errorf("%s: the output is not deterministic", c)
		}
	}
	if !bytes.Equal(out, write(t, entries, Options{})) {
		t.Error("the output depends on the order of the entries")
	}

	err := Write(io.Discard, []*Entry{Dir("a", 0), Dir("a", 0)}, Options{Compression: archive.None})
	testutil.WantError(t, err, "duplicate path a")
}

func TestWriteMetadata(t *testing.T) {
	long := strings.Repeat("d/", 150) + "file"
	e := File(long, 0o644, nil)
	e.ModTime = time.Unix(5, 0)
	e.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": "\x01\x00"}
	e.UID = 3000000 // Does not fit in the octal field.
	for _, mtime := range []*time.Time{nil, new(time.Time)} {
		want := int64(5)
		if mtime != nil {
			*mtime = time.Unix(7, 0)
			want = 7
		}
		h, err := tar.NewReader(bytes.NewReader(write(t, []*Entry{e}, Options{ModTime: mtime}))).Next()
		if err != nil {
			t.Fatal(err)
		}
		if h.Name != "./"+long || h.ModTime.Unix() != want || h.Uid != 3000000 || h.PAXRecords["SCHILY.xattr.security.capability"] != "\x01\x00" {
			t.Errorf("got %+v", h)
		}
	}
}

func TestStore(t *testing.T) {
	s := NewStore()
	s.limit = 4
	var blobs []*Blob
	texts := []string{"abc", "too long for memory", "d", "", "in the file"}
	for _, text := range texts {
		b, err := s.Put(strings.NewReader(text+"rest"), int64(len(text)))
		if err != nil {
			t.Fatal(err)
		}
		blobs = append(blobs, b)
	}
	for i, text := range texts {
		for range 2 {
			if got, err := io.ReadAll(blobs[i].Open()); err != nil || string(got) != text {
				t.Errorf("got %q, %v", got, err)
			}
		}
		if blobs[i].SHA256 != sha256.Sum256([]byte(text)) {
			t.Errorf("the hash of %q is wrong", text)
		}
	}
	for _, size := range []int64{3, 1000} { // In memory, and in the file.
		s.used = 0
		if _, err := s.Put(strings.NewReader("a"), size); err == nil {
			t.Error("a truncated blob is valid")
		}
	}
	temp := s.file.Name()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(temp); !os.IsNotExist(err) {
		t.Errorf("the temporary file is still there: %v", err)
	}
	if _, err := s.Put(strings.NewReader(""), 0); err == nil {
		t.Error("a closed store accepts blobs")
	}
	if err := NewStore().Close(); err != nil {
		t.Error(err)
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{"./a/": "a", "/a//b/./c": "a/b/c", ".": "", "/": "", "../../a": "a", "a/../../b": "b"} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseTime(t *testing.T) {
	for in, want := range map[string]int64{"0": 0, "1700000000": 1700000000, "0.0": 0, "12.75": 12} {
		if got, err := ParseTime(in); err != nil || got.Unix() != want {
			t.Errorf("%s is %v, %v", in, got, err)
		}
	}
	if got, err := ParseTime("preserve"); got != nil || err != nil {
		t.Errorf("got %v, %v", got, err)
	}
	for _, in := range []string{"", "-1", "now", "1.x"} {
		if _, err := ParseTime(in); err == nil {
			t.Errorf("%q is valid", in)
		}
	}
}

func TestCreateFile(t *testing.T) {
	name := filepath.Join(t.TempDir(), "out")
	put := func(text string, result error) error {
		return CreateFile(name, func(w io.Writer) error {
			_, err := io.WriteString(w, text)
			return errors.Join(err, result)
		})
	}
	if err := put("old", nil); err != nil {
		t.Fatal(err)
	}
	if err := put("broken", errors.New("failed")); err == nil {
		t.Error("the error is gone")
	}
	if got, _ := os.ReadFile(name); string(got) != "old" {
		t.Errorf("a failure changes the file to %q", got)
	}
	if err := put("new", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(name); string(got) != "new" {
		t.Errorf("got %q", got)
	}
	if files, _ := os.ReadDir(filepath.Dir(name)); len(files) != 1 {
		t.Errorf("there are temporary files: %v", files)
	}
	if err := WriteFile(filepath.Join(name, "missing"), nil, Options{}); err == nil {
		t.Error("a missing directory is fine")
	}
}
