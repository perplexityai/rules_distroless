package lock

import (
	"bytes"
	"os"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

func TestRoundTrip(t *testing.T) {
	l := &Lockfile{Version: Version, Kind: Kind, Packages: map[string]*Package{
		"s/b:amd64=1": {Name: "b", Version: "1", Architecture: "amd64", Control: "Depends: a (<< 2)\n"},
		"s/a:amd64=1": {Name: "a", Version: "1", Architecture: "amd64"},
	}}
	data, err := l.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("(<< 2)")) || bytes.Index(data, []byte("s/a:")) > bytes.Index(data, []byte("s/b:")) {
		t.Errorf("the lockfile is not canonical: %s", data)
	}
	l, err = Load(testutil.Write(t, "lock.json", data))
	if err != nil {
		t.Fatal(err)
	}
	if again, err := l.Marshal(); err != nil || !bytes.Equal(again, data) {
		t.Errorf("got %s, %v", again, err)
	}
}

func TestLoadErrors(t *testing.T) {
	// The Starlark extension also writes version 2.
	for data, want := range map[string]string{`{"version": 2, "packages": {}}`: "create it again", `{"version": 1, "kind": "distroless-lock"}`: "create it again", `[]`: "lock.json"} {
		_, err := Load(testutil.Write(t, "lock.json", []byte(data)))
		testutil.WantError(t, err, want)
	}
	if _, err := Load("does-not-exist"); !os.IsNotExist(err) {
		t.Errorf("got %v", err)
	}
}

func TestLookup(t *testing.T) {
	l := &Lockfile{Packages: map[string]*Package{
		"one/a:amd64=1": {Name: "a", Version: "1", Architecture: "amd64", SHA256: "1", Control: "c"},
		"two/a:amd64=1": {Name: "a", Version: "1", Architecture: "amd64", SHA256: "2"},
		"one/b:amd64=1": {Name: "b", Version: "1", Architecture: "amd64", SHA256: "3"},
		"one/b:arm64=1": {Name: "b", Version: "1", Architecture: "arm64", SHA256: "3"},
	}}
	for _, c := range []struct{ id, name, version, arch, sum, err string }{
		{"one/a:amd64=1", "a", "1", "amd64", "1", ""},
		{"two/a:amd64=1", "", "", "", "2", ""},
		{"", "b", "1", "all", "3", ""},
		{"", "b", "1", "arm64", "3", ""},
		{"", "a", "1", "amd64", "", "different files"},
		{"", "b", "2", "amd64", "", "no package b 2 for amd64"},
		{"", "b", "1", "s390x", "", "no package"},
		{"", "", "", "", "", "no name"},
		{"x", "", "", "", "", `no package "x"`},
		{"one/a:amd64=1", "b", "1", "amd64", "", "it should be"},
	} {
		_, sum, err := l.Lookup(c.id, c.name, c.version, c.arch)
		if c.err != "" {
			testutil.WantError(t, err, c.err)
		} else if err != nil || sum != c.sum {
			t.Errorf("%v: got %q, %v", c, sum, err)
		}
	}
}
