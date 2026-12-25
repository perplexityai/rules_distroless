package apt

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/lock"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

var now = time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)

func signingKey(t testing.TB) (*openpgp.Entity, []byte) {
	t.Helper()
	e, err := openpgp.NewEntity("Test", "", "test@example.com", &packet.Config{Time: func() time.Time { return now.Add(-time.Hour) }, Algorithm: packet.PubKeyAlgoEdDSA})
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := e.Serialize(&b); err != nil {
		t.Fatal(err)
	}
	return e, b.Bytes()
}

// repository has the files of a server by their path.
type repository map[string][]byte

// add adds a Packages file with the given compressions.
func (r repository) add(t testing.TB, suite, dir, packages string, extensions ...string) {
	for _, ext := range extensions {
		r["/dists/"+suite+"/"+dir+"/Packages"+ext] = testutil.Compress(t, []byte(packages), ext)
	}
}

// release makes the Release file of a suite, with the hashes of its files.
func (r repository) release(suite string, fields ...string) []byte {
	var b strings.Builder
	b.WriteString("Suite: " + suite + "\n" + testutil.Lines(fields...) + "SHA256:\n")
	for p, data := range r {
		if name, ok := strings.CutPrefix(p, "/dists/"+suite+"/"); ok && strings.Contains(name, "Packages") {
			fmt.Fprintf(&b, " %x %d %s\n", sha256.Sum256(data), len(data), name)
		}
	}
	return []byte(b.String())
}

func clearSign(t testing.TB, text []byte, key *openpgp.Entity) []byte {
	t.Helper()
	var b bytes.Buffer
	w, err := clearsign.Encode(&b, key.PrivateKey, &packet.Config{Time: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(text); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// server serves a repository, and records the requests.
type server struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
}

func serve(t testing.TB, files repository) *server {
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.URL.Path)
		s.mu.Unlock()
		if data, ok := files[r.URL.Path]; ok {
			_, _ = w.Write(data)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) requested(part string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Contains(strings.Join(s.requests, "\n"), part)
}

type fixture struct {
	key    *openpgp.Entity
	dir    string // Has the file key.gpg.
	source string // More fields of the source, in YAML.
	now    time.Time
}

func newFixture(t testing.TB) *fixture {
	key, public := signingKey(t)
	return &fixture{key: key, dir: filepath.Dir(testutil.Write(t, "key.gpg", public)), source: "gpg_keys: [key.gpg]", now: now}
}

func (f *fixture) lock(t testing.TB, urls ...string) (*lock.Lockfile, []string, error) {
	t.Helper()
	m, err := ParseManifest([]byte(fmt.Sprintf("sources: [{urls: ['%s'], suites: [stable], components: [main], architectures: [amd64], %s}]\npackages: [a]", strings.Join(urls, "', '"), f.source)))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var warnings []string
	r := &Resolver{Fetcher: &Fetcher{Client: http.DefaultClient, Backoff: time.Millisecond}, Now: f.now, Dir: f.dir, Warn: func(w string) {
		mu.Lock()
		defer mu.Unlock()
		warnings = append(warnings, w)
	}}
	l, err := r.Lock(context.Background(), m, []byte("manifest"))
	return l, warnings, err
}

func simple(t testing.TB, f *fixture) repository {
	r := repository{}
	r.add(t, "stable", "main/binary-amd64", pkg("a", "1"), ".xz", ".gz")
	r["/dists/stable/InRelease"] = clearSign(t, r.release("stable"), f.key)
	return r
}

func TestLoad(t *testing.T) {
	f := newFixture(t)
	r := simple(t, f)
	s := serve(t, r)
	l, warnings, err := f.lock(t, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WantLines(t, warnings)
	p := l.Packages["stable/a:amd64=1"]
	if p == nil || p.URLs[0] != s.URL+"/pool/a_1.deb" {
		t.Fatalf("got %+v", l.Packages)
	}
	if l.ManifestSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte("manifest"))) {
		t.Errorf("the hash of the manifest is %s", l.ManifestSHA256)
	}
	if len(l.Sources) != 1 || l.Sources[0].Suite != "stable" || l.Sources[0].Indices != nil {
		t.Errorf("got %+v", l.Sources)
	}
	if !s.requested("Packages.xz") || s.requested("Packages.gz") {
		t.Errorf("the requests are %q", s.requests)
	}

	f.source += ", reproducible: true"
	l, _, err = f.lock(t, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if i := l.Sources[0].Indices; len(i) != 1 || i[0].Path != "dists/stable/main/binary-amd64/Packages.xz" || i[0].Size != int64(len(r["/"+i[0].Path])) {
		t.Errorf("the indices are %+v", i)
	}
}

func TestCompressions(t *testing.T) {
	f := newFixture(t)
	for _, extensions := range [][]string{{".zst", ".xz", ".gz", ""}, {".xz", ".gz", ""}, {".gz", ""}, {""}} {
		r := repository{}
		r.add(t, "stable", "main/binary-amd64", pkg("a", "1"), extensions...)
		r["/dists/stable/InRelease"] = clearSign(t, r.release("stable"), f.key)
		s := serve(t, r)
		if _, _, err := f.lock(t, s.URL); err != nil {
			t.Fatal(err)
		}
		if got := s.requests[len(s.requests)-1]; got != "/dists/stable/main/binary-amd64/Packages"+extensions[0] {
			t.Errorf("%q uses %s", extensions, got)
		}
	}

	// A server does not have to have all files of the Release file.
	r := simple(t, f)
	delete(r, "/dists/stable/main/binary-amd64/Packages.xz")
	if _, _, err := f.lock(t, serve(t, r).URL); err != nil {
		t.Error(err)
	}
}

func TestByHash(t *testing.T) {
	f := newFixture(t)
	r := repository{}
	r.add(t, "stable", "main/binary-amd64", pkg("a", "1"), ".gz")
	r["/dists/stable/InRelease"] = clearSign(t, r.release("stable", "Acquire-By-Hash: yes"), f.key)
	const name = "/dists/stable/main/binary-amd64/Packages.gz"
	data := r[name]
	r[name] = []byte("a newer version")
	r[fmt.Sprintf("/dists/stable/main/binary-amd64/by-hash/SHA256/%x", sha256.Sum256(data))] = data
	if _, _, err := f.lock(t, serve(t, r).URL); err != nil {
		t.Error(err)
	}
}

func TestMirrors(t *testing.T) {
	f := newFixture(t)
	good := serve(t, simple(t, f))

	otherKey, _ := signingKey(t)
	broken := simple(t, f)
	broken["/dists/stable/InRelease"] = clearSign(t, []byte("Suite: stable\n"), otherKey)
	tampered := simple(t, f)
	for p := range tampered {
		if strings.Contains(p, "Packages") {
			tampered[p] = testutil.Compress(t, []byte(pkg("a", "666")), filepath.Ext(p))
		}
	}
	for name, bad := range map[string]string{
		"empty":     serve(t, repository{}).URL,
		"wrong key": serve(t, broken).URL,
		"tampered":  serve(t, tampered).URL,
		"closed":    "http://127.0.0.1:1",
	} {
		t.Run(name, func(t *testing.T) {
			l, _, err := f.lock(t, bad, good.URL)
			if err != nil {
				t.Fatal(err)
			}
			p := l.Packages["stable/a:amd64=1"]
			if p == nil {
				t.Fatalf("got %v", l.Packages)
			}
			testutil.WantLines(t, p.URLs, bad+"/pool/a_1.deb", good.URL+"/pool/a_1.deb")
		})
	}

	_, _, err := f.lock(t, serve(t, tampered).URL)
	testutil.WantError(t, err, "Packages.xz")
	sameSize := simple(t, f)
	for p, data := range sameSize {
		if strings.Contains(p, "Packages") {
			sameSize[p] = make([]byte, len(data))
		}
	}
	_, _, err = f.lock(t, serve(t, sameSize).URL)
	testutil.WantError(t, err, "SHA256 is", "but Release has")
	_, _, err = f.lock(t, serve(t, broken).URL, serve(t, repository{}).URL)
	testutil.WantError(t, err, "suite stable", "GPG verification failed", "not found")
}

func TestSignatures(t *testing.T) {
	f := newFixture(t)
	otherKey, _ := signingKey(t)
	detached := func(key *openpgp.Entity, armored bool) func(r repository) {
		return func(r repository) {
			delete(r, "/dists/stable/InRelease")
			text := r.release("stable")
			sign := openpgp.DetachSign
			if armored {
				sign = openpgp.ArmoredDetachSign
			}
			var b bytes.Buffer
			if err := sign(&b, key, bytes.NewReader(text), &packet.Config{Time: func() time.Time { return now }}); err != nil {
				t.Fatal(err)
			}
			r["/dists/stable/Release"], r["/dists/stable/Release.gpg"] = text, b.Bytes()
		}
	}
	for _, c := range []struct {
		name   string
		change func(r repository)
		want   string
	}{
		{"detached", detached(f.key, false), ""},
		{"armored", detached(f.key, true), ""},
		{"detached with another key", detached(otherKey, true), "is not in the keyring"},
		{"detached and tampered", func(r repository) {
			detached(f.key, true)(r)
			r["/dists/stable/Release"] = append([]byte("Origin: x\n"), r["/dists/stable/Release"]...)
		}, "the signature is invalid"},
		{"no signature", func(r repository) {
			detached(f.key, true)(r)
			delete(r, "/dists/stable/Release.gpg")
		}, "there is no signature"},
		{"another key", func(r repository) {
			r["/dists/stable/InRelease"] = clearSign(t, r.release("stable"), otherKey)
		}, "is not in the keyring"},
		{"tampered", func(r repository) {
			r["/dists/stable/InRelease"] = bytes.Replace(r["/dists/stable/InRelease"], []byte("Suite: stable"), []byte("Suite: staple"), 1)
		}, "the signature is invalid"},
		// The unsigned file must not replace the one with the bad signature.
		{"tampered with a good Release", func(r repository) {
			bad := bytes.Replace(r["/dists/stable/InRelease"], []byte("Suite: stable"), []byte("Suite: staple"), 1)
			detached(f.key, true)(r)
			r["/dists/stable/InRelease"] = bad
		}, "the signature is invalid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := simple(t, f)
			c.change(r)
			_, _, err := f.lock(t, serve(t, r).URL)
			if c.want == "" {
				if err != nil {
					t.Error(err)
				}
				return
			}
			testutil.WantError(t, err, "GPG verification failed", c.want)
		})
	}

	s := serve(t, simple(t, f))
	f.source = "gpg_keys: [missing.gpg]"
	_, _, err := f.lock(t, s.URL)
	testutil.WantError(t, err, "GPG verification failed", "missing.gpg")
	if len(s.requests) > 0 {
		t.Errorf("it downloads %q without a key", s.requests)
	}
}

func TestUnsigned(t *testing.T) {
	f := newFixture(t)
	f.source = "allow_unsigned: true"
	r := simple(t, f)
	delete(r, "/dists/stable/InRelease")

	l, warnings, err := f.lock(t, serve(t, r).URL)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WantLines(t, warnings, "suite stable has no Release file: not found; its packages cannot be checked")
	if len(l.Packages) != 1 {
		t.Errorf("got %v", l.Packages)
	}

	// With a Release file, the hashes have to match.
	r["/dists/stable/Release"] = r.release("stable")
	if _, warnings, err = f.lock(t, serve(t, r).URL); err != nil || len(warnings) > 0 {
		t.Errorf("got %v, %v", warnings, err)
	}
	for p := range r {
		if strings.Contains(p, "Packages") {
			r[p] = []byte("Package: b\n")
		}
	}
	_, _, err = f.lock(t, serve(t, r).URL)
	testutil.WantError(t, err, "but Release has")
}

func TestReleaseFile(t *testing.T) {
	f := newFixture(t)
	for _, c := range []struct {
		text, err, warning string
	}{
		{"Suite: stable\n", "no SHA256 hashes", ""},
		{"Suite: stable\nSHA256:\n abc 1 main/x\n", "invalid line", ""},
		{"Suite: stable\nSHA256:\n " + sum + " -1 main/x\n", "invalid line", ""},
		{"Suite: stable\nSHA256:\n " + sum + " 1 main/x\n", "no index for the component main and the architecture amd64", ""},
		{"Suite: oldstable\nCodename: old\nSHA256:\n " + sum + " 1 main/x\n", "no index", "says that it is oldstable (old)"},
		{"Suite: x\nCodename: stable\nValid-Until: Sat, 01 Jun 2024 00:00:00 UTC\nSHA256:\n " + sum + " 1 main/x\n", "no index", "outdated"},
		{"garbage\n", "invalid Release file", ""},
	} {
		_, warnings, err := f.lock(t, serve(t, repository{"/dists/stable/InRelease": clearSign(t, []byte(c.text), f.key)}).URL)
		testutil.WantError(t, err, c.err)
		if got := strings.Join(warnings, "\n"); c.warning == "" && got != "" || !strings.Contains(got, c.warning) {
			t.Errorf("the warning is %q, want %q", got, c.warning)
		}
	}
}

func TestArchitectureAll(t *testing.T) {
	f := newFixture(t)
	all := strings.Replace(pkg("a", "1"), "amd64", "all", 1)
	r := repository{}
	r.add(t, "stable", "main/binary-amd64", pkg("b", "1"), ".gz")
	r.add(t, "stable", "main/binary-all", all, ".gz")
	r["/dists/stable/InRelease"] = clearSign(t, r.release("stable", "Architectures: all amd64"), f.key)
	l, _, err := f.lock(t, serve(t, r).URL)
	if err != nil {
		t.Fatal(err)
	}
	if l.Packages["stable/a:amd64=1"] == nil {
		t.Errorf("got %v", l.Packages)
	}
	// Debian has these packages in both files, and says so.
	r.add(t, "stable", "main/binary-amd64", all, ".gz")
	r["/dists/stable/InRelease"] = clearSign(t, r.release("stable", "Architectures: all amd64", "No-Support-for-Architecture-all: Packages"), f.key)
	s := serve(t, r)
	if _, _, err := f.lock(t, s.URL); err != nil {
		t.Fatal(err)
	}
	if s.requested("binary-all") {
		t.Error("it downloads the index for all architectures")
	}
}

func TestLocalRepository(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(t.TempDir(), "with space")
	for p, data := range simple(t, f) {
		p = filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	url := "file:///" + strings.TrimPrefix(strings.ReplaceAll(filepath.ToSlash(dir), " ", "%20"), "/")
	l, _, err := f.lock(t, url)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.Packages["stable/a:amd64=1"].URLs[0]; got != url+"/pool/a_1.deb" {
		t.Errorf("got %s", got)
	}
}

func TestFetcher(t *testing.T) {
	var mu sync.Mutex
	counts := map[string]int{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		n := counts[r.URL.Path]
		mu.Unlock()
		switch r.URL.Path {
		case "/flaky":
			if n < 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok"))
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/truncated":
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("ok"))
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/login":
			user, password, _ := r.BasicAuth()
			_, _ = w.Write([]byte(user + ":" + password))
		case "/large":
			_, _ = w.Write(make([]byte, 100))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	f := &Fetcher{Client: s.Client(), Backoff: time.Millisecond, Netrc: map[string]Login{"127.0.0.1": {"me", "secret"}}}
	ctx := context.Background()
	for _, c := range []struct {
		path, want string
		requests   int
	}{{"/flaky", "ok", 3}, {"/login", "me:secret", 1}} {
		if got, err := f.Get(ctx, s.URL+c.path, -1); err != nil || string(got) != c.want || counts[c.path] != c.requests {
			t.Errorf("%s: %q, %v after %d requests", c.path, got, err, counts[c.path])
		}
	}
	for _, c := range []struct {
		path, want string
		requests   int
	}{{"/broken", "500", 4}, {"/truncated", "unexpected EOF", 4}, {"/forbidden", "403", 1}, {"/missing", "not found", 1}, {"/large", "larger than 10 bytes", 1}} {
		_, err := f.Get(ctx, s.URL+c.path, 10)
		testutil.WantError(t, err, c.want)
		if counts[c.path] != c.requests {
			t.Errorf("%s: %d requests", c.path, counts[c.path])
		}
	}

	_, err := f.Get(ctx, strings.Replace(s.URL, "://", "://user:hunter2@", 1)+"/missing", -1)
	testutil.WantError(t, err, "not found")
	if strings.Contains(err.Error(), "hunter2") {
		t.Errorf("the error shows the password: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.Get(canceled, s.URL+"/flaky", -1); err == nil {
		t.Error("a canceled download succeeds")
	}
}

func TestNetrc(t *testing.T) {
	got, err := parseNetrc(strings.NewReader("# comment\nmachine one login a password b\nmachine two\n  login c\n  password d # e\nmacdef init\nmachine three login x password y\n\nmachine four account z login e password f\ndefault login anonymous password g\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]Login{"one": {"a", "b"}, "two": {"c", "d"}, "four": {"e", "f"}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}

	t.Setenv("NETRC", testutil.Write(t, "netrc", []byte("machine a login b password c\n")))
	f, err := NewFetcher()
	if err != nil || f.Netrc["a"] != (Login{"b", "c"}) {
		t.Errorf("got %+v, %v", f, err)
	}
	t.Setenv("NETRC", filepath.Join(t.TempDir(), "missing"))
	if _, err := NewFetcher(); err != nil {
		t.Error(err)
	}
}
