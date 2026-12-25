package control

import (
	"slices"
	"strings"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

func TestStanza(t *testing.T) {
	const text = "Package: bash\nDescription: shell\n Bourne\n .\n Again: yes\nEmpty:\nVersion:  5.2 \n"
	s, err := ParseStanza(text)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"package": "bash", "VERSION": "5.2", "Empty": "", "Missing": "", "Description": "shell\n Bourne\n .\n Again: yes"} {
		if got := s.Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
	const want = "Package: bash\nDescription: shell\n Bourne\n .\n Again: yes\nEmpty:\nVersion: 5.2\n"
	if got := s.String(); got != want {
		t.Errorf("String() is %q, want %q", got, want)
	}
	for _, bad := range []string{"no colon", " continued\nA: b", ": value"} {
		if _, err := ParseStanza(bad); err == nil {
			t.Errorf("%q is valid", bad)
		}
	}
}

func TestEach(t *testing.T) {
	for _, text := range []string{
		"A: 1\n\nA: 2\nB: 3\n",
		"\n\n\nA: 1\n\n\n\nA: 2\nB: 3",
		"A: 1\r\n\r\nA: 2\r\nB: 3\r\n",
		"A: 1\n \t\nA: 2\nB: 3\n\n",
	} {
		var got []string
		if err := Each(text, func(stanza string) error {
			s, err := ParseStanza(stanza)
			if err == nil {
				got = append(got, s.Get("A")+s.Get("B"))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, []string{"1", "23"}) {
			t.Errorf("%q has the stanzas %q", text, got)
		}
	}
}

func TestRelations(t *testing.T) {
	clauses, err := ParseClauses("libc6 (>= 2.36), debconf(>=0.5) | debconf-2.0,\n python3:any [amd64 !arm64] <!nocheck>, a (= 1:2-3~x),")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range clauses {
		got = append(got, c.String())
	}
	testutil.WantLines(t, got[:2], "libc6 (>= 2.36)", "debconf (>= 0.5) | debconf-2.0")
	if r := clauses[2][0]; r.Name != "python3" || r.Qualifier != "any" || !slices.Equal(r.Archs, []string{"amd64", "!arm64"}) {
		t.Errorf("got %+v", r)
	}
	if c := clauses[3][0].Constraint; c != (Constraint{"=", "1:2-3~x"}) || !c.Allows("1:2-3~x") || c.Allows("1:2-3") {
		t.Errorf("got %+v", c)
	}
	if !(Constraint{}).Allows("1") {
		t.Error("the empty constraint does not allow a version")
	}
	// The old spellings mean "or equal".
	for old, want := range map[string]string{"<": "<=", ">": ">="} {
		r, err := ParseRelation("a (" + old + " 1)")
		if err != nil || r.Constraint.Op != want {
			t.Errorf("%s is %+v, %v", old, r, err)
		}
	}
	for _, bad := range []string{"a (1)", "a (>= )", "a (>= 1", "a (== 1)", "a b", "(>= 1)", "a (>= 1) x", "a (>= x y)"} {
		if _, err := ParseClauses(bad); err == nil {
			t.Errorf("%q is valid", bad)
		}
	}
	if c, err := ParseClauses(" "); err != nil || len(c) != 0 {
		t.Errorf("an empty field has %v, %v", c, err)
	}
}

func TestAppliesTo(t *testing.T) {
	for raw, want := range map[string]bool{"a": true, "a [amd64]": true, "a [arm64 amd64]": true, "a [arm64]": false, "a [!amd64]": false, "a [!arm64]": true, "a [linux-any]": true, "a [any]": true} {
		r, err := ParseRelation(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.AppliesTo("amd64"); got != want {
			t.Errorf("%s applies: %t", raw, got)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add("Package: a\nDepends: b (>= 1) | c:any [amd64]\n")
	f.Fuzz(func(t *testing.T, text string) {
		_ = Each(text, func(stanza string) error {
			s, err := ParseStanza(stanza)
			if err != nil {
				return err
			}
			again, err := ParseStanza(strings.TrimSuffix(s.String(), "\n"))
			if err != nil || again.String() != s.String() {
				t.Errorf("%q changes to %q, %v", s, again, err)
			}
			_, _ = ParseClauses(s.Get("Depends"))
			return nil
		})
	})
}
