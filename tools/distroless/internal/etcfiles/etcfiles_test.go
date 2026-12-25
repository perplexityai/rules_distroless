package etcfiles

import (
	"bytes"
	"testing"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

type fileTest struct{ spec, want, err string }

func check(t *testing.T, fn func([]byte) ([]byte, error), tests []fileTest) {
	t.Helper()
	for _, c := range tests {
		got, err := fn([]byte(c.spec))
		if c.err != "" {
			testutil.WantError(t, err, c.err)
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %q, %v, want %q", c.spec, got, err, c.want)
		}
	}
}

func TestPasswd(t *testing.T) {
	check(t, Passwd, []fileTest{
		{spec: `[]`},
		{
			spec: `[{"username": "root", "uid": 0, "gid": 0, "home": "/root", "shell": "/bin/bash", "gecos": ["root", "", "1"], "password": "x"}, {"username": "nobody", "uid": "65534", "gid": "65534", "home": "/home", "shell": "/sbin/nologin"}]`,
			want: "root:x:0:0:root,,1:/root:/bin/bash\nnobody:!:65534:65534::/home:/sbin/nologin\n",
		},
		{spec: `[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/", "password": ""}]`, want: "a::1:1::/:/\n"},
		{spec: `[{"uid": 1, "gid": 1, "home": "/", "shell": "/"}]`, err: "user 1: username is missing"},
		{spec: `[{"username": "a", "gid": 1, "home": "/", "shell": "/"}]`, err: `invalid uid ""`},
		{spec: `[{"username": "a", "uid": -1, "gid": 1, "home": "/", "shell": "/"}]`, err: `invalid uid "-1"`},
		{spec: `[{"username": "a:b", "uid": 1, "gid": 1, "home": "/", "shell": "/"}]`, err: "colon"},
		{spec: `[{"username": "a", "uid": 1, "gid": 1, "home": "/\n", "shell": "/"}]`, err: "line break"},
		{spec: `[{"username": "a", "uid": 1, "gid": 1, "home": "/", "shell": "/"}, {"username": "a", "uid": 2, "gid": 1, "home": "/", "shell": "/"}]`, err: "two users"},
		{spec: `[{"name": "a"}]`, err: `unknown field "name"`},
		{spec: `[] []`, err: "text after"},
	})
}

func TestGroup(t *testing.T) {
	check(t, Group, []fileTest{
		{spec: `[{"name": "root", "gid": 0}, {"name": "www", "gid": "33", "password": "x", "users": ["a", "b"]}]`, want: "root:!:0:\nwww:x:33:a,b\n"},
		{spec: `[{"gid": 0}]`, err: "group 1: name is missing"},
		{spec: `[{"name": "a", "gid": "x"}]`, err: `invalid gid "x"`},
		{spec: `[{"name": "a", "gid": 1, "users": ["b:c"]}]`, err: "colon"},
		{spec: `[{"name": "a", "gid": 1}, {"name": "a", "gid": 2}]`, err: "two groups"},
		{spec: `{}`, err: "cannot unmarshal"},
	})
}

func TestOSRelease(t *testing.T) {
	check(t, OSRelease, []fileTest{
		{
			spec: `{"NAME": "Debian GNU/Linux", "ID": "debian", "VERSION_ID": 12, "QUOTED": "\"a b\"", "SHELL": "$x \"y\" ` + "`z`" + ` \\", "EMPTY": "", "URL": "https://example.com/?a"}`,
			want: "NAME=\"Debian GNU/Linux\"\nID=debian\nVERSION_ID=12\nQUOTED=\"a b\"\nSHELL=\"\\$x \\\"y\\\" \\`z\\` \\\\\"\nEMPTY=\nURL=\"https://example.com/?a\"\n",
		},
		{spec: `{"A B": "x"}`, err: `invalid key "A B"`},
		{spec: `{"1A": "x"}`, err: "invalid key"},
		{spec: `{"A": "x", "A": "y"}`, err: "there twice"},
		{spec: `{"A": "x\ny"}`, err: "line breaks"},
		{spec: `{"A": []}`, err: "expected a string or a number"},
		{spec: `[]`, err: "expected a JSON object"},
		{spec: `{"A": "x"} 1`, err: "text after"},
		{spec: `{"A": "x"`, err: "unexpected end"},
	})
}

func render(t *testing.T, entries []*layer.Entry) []string {
	t.Helper()
	var b bytes.Buffer
	if err := layer.Write(&b, entries, layer.Options{Compression: archive.None}); err != nil {
		t.Fatal(err)
	}
	return testutil.ReadTar(t, &b)
}

func TestOSReleaseEntries(t *testing.T) {
	for _, c := range []struct {
		path string
		link bool
		want []string
	}{
		{"/usr/lib/os-release", true, []string{"d 0755 0:0 ./etc/", "l 0777 0:0 ./etc/os-release -> ../usr/lib/os-release", "d 0755 0:0 ./usr/", "d 0755 0:0 ./usr/lib/", "f 0600 0:0 ./usr/lib/os-release A=x"}},
		{"/usr/os-release", false, []string{"d 0755 0:0 ./usr/", "f 0600 0:0 ./usr/os-release A=x"}},
		{"/etc/os-release", true, []string{"d 0755 0:0 ./etc/", "f 0600 0:0 ./etc/os-release A=x"}},
	} {
		entries, err := OSReleaseEntries(c.path, 0o600, []byte("A=x"), c.link)
		if err != nil {
			t.Fatal(err)
		}
		testutil.WantLines(t, render(t, entries), c.want...)
	}
	if _, err := OSReleaseEntries("/", 0, nil, true); err == nil {
		t.Error("the root is a valid path")
	}
}

func TestHome(t *testing.T) {
	mtime := time.Unix(3, 0)
	entries, err := Home([]byte(`[{"home": "/home/a", "uid": 1, "gid": 2}, {"home": "b", "uid": "3", "gid": "4", "mode": "0755", "time": "9.0"}]`), &mtime)
	if err != nil {
		t.Fatal(err)
	}
	testutil.WantLines(t, render(t, entries), "d 0755 3:4 ./b/", "d 0700 1:2 ./home/a/")
	if entries[0].ModTime.Unix() != 3 || entries[1].ModTime.Unix() != 9 {
		t.Errorf("the times are %v and %v", entries[0].ModTime, entries[1].ModTime)
	}
	for spec, want := range map[string]string{
		`[{"uid": 1, "gid": 1}]`:                                                   "home is missing",
		`[{"home": "/", "uid": 1, "gid": 1}]`:                                      "is the root",
		`[{"home": "/a", "uid": 1, "gid": 1, "mode": "9"}]`:                        "invalid mode",
		`[{"home": "/a", "uid": 1, "gid": 1, "time": "x"}]`:                        "invalid time",
		`[{"home": "/a", "uid": 1, "gid": 1}, {"home": "a/", "uid": 1, "gid": 1}]`: "there twice",
	} {
		_, err := Home([]byte(spec), nil)
		testutil.WantError(t, err, want)
	}
}

func TestParseMode(t *testing.T) {
	for s, want := range map[string]int64{"0644": 0o644, "755": 0o755, "4755": 0o4755} {
		if got, err := ParseMode(s); err != nil || got != want {
			t.Errorf("%s is %o, %v", s, got, err)
		}
	}
	for _, s := range []string{"", "8", "-1", "10000", "rw"} {
		if _, err := ParseMode(s); err == nil {
			t.Errorf("%q is valid", s)
		}
	}
}
