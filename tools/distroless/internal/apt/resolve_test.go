package apt

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/lock"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/testutil"
)

const sum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// pkg makes a stanza of a Packages file. The fields are like "Depends: b".
func pkg(name, version string, fields ...string) string {
	return "Package: " + name + "\nVersion: " + version + "\nArchitecture: amd64\n" + testutil.Lines(fields...) +
		"Filename: pool/" + name + "_" + version + ".deb\nSize: 5\nSHA256: " + sum + "\n\n"
}

type suites []struct{ name, packages string }

func newIndex(t testing.TB, s suites) *Index {
	t.Helper()
	ix := NewIndex()
	for _, suite := range s {
		src := &Source{URLs: []string{"https://" + suite.name + ".example.com/debian", "https://mirror.example.com"}}
		if err := ix.Add(src, suite.name, "amd64", suite.packages); err != nil {
			t.Fatal(err)
		}
	}
	return ix
}

// manifest parses a manifest without its sources.
func manifest(t testing.TB, text string) *Manifest {
	t.Helper()
	m, err := ParseManifest([]byte("sources: [{urls: [https://example.com], suites: [main], components: [main], architectures: [amd64], allow_unsigned: true}]\n" + text))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func resolve(t testing.TB, s suites, text string) (*lock.Lockfile, []string, error) {
	t.Helper()
	var warnings []string
	l, err := Resolve(newIndex(t, s), manifest(t, text), func(w string) { warnings = append(warnings, w) })
	return l, warnings, err
}

func installed(l *lock.Lockfile) string {
	var ids []string
	for id := range l.Packages {
		ids = append(ids, strings.Replace(id, ":amd64", "", 1))
	}
	slices.Sort(ids)
	return strings.Join(ids, " ")
}

func TestResolve(t *testing.T) {
	one := func(packages ...string) suites { return suites{{"main", strings.Join(packages, "")}} }
	for _, c := range []struct {
		name, manifest, want string
		suites               suites
		warnings             []string
	}{
		{
			name: "dependencies", manifest: "packages: [a]", want: "main/a=1 main/b=1 main/c=1 main/d=1",
			suites: one(pkg("a", "1", "Depends: b", "Pre-Depends: d"), pkg("b", "1", "Depends: c"), pkg("c", "1", "Depends: a"), pkg("d", "1"), pkg("other", "1")),
		},
		{
			name: "newest version", manifest: "packages: [a]", want: "main/a=1:0.1",
			suites: one(pkg("a", "9"), pkg("a", "1:0.1"), pkg("a", "10")),
		},
		{
			name: "requested version", manifest: "packages: ['a (<< 2)', 'b (= 1)']", want: "main/a=2~rc1 main/b=1",
			suites: one(pkg("a", "1"), pkg("a", "2~rc1"), pkg("a", "2"), pkg("b", "1"), pkg("b", "2")),
		},
		{
			name: "versioned dependencies", manifest: "packages: [a, b, c, d, e]", want: "main/a=1 main/b=1 main/c=1 main/d=1 main/e=1 main/x=2",
			suites: one(pkg("a", "1", "Depends: x (>= 1), x (<= 3)"), pkg("b", "1", "Depends: x (<< 3)"), pkg("c", "1", "Depends: x (>> 1)"),
				pkg("d", "1", "Depends: x (= 2)"), pkg("e", "1", "Depends: x"), pkg("x", "1"), pkg("x", "2"), pkg("x", "3"), pkg("x", "4")),
		},
		{
			name: "older version of the dependent", manifest: "packages: [a]", want: "main/a=1 main/b=1",
			suites:   one(pkg("a", "1", "Depends: b (= 1)"), pkg("a", "2", "Depends: b (= 2)"), pkg("b", "1")),
			warnings: []string{"a uses a 1 (main), because the dependencies of a 2 (main) cannot be met"},
		},
		{
			name: "first alternative", manifest: "packages: [a]", want: "main/a=1 main/b=1",
			suites: one(pkg("a", "1", "Depends: b | c"), pkg("b", "1"), pkg("c", "1")),
		},
		{
			name: "second alternative", manifest: "packages: [a]", want: "main/a=1 main/c=1",
			suites: one(pkg("a", "1", "Depends: missing | b (>= 2) | c"), pkg("b", "1"), pkg("c", "1")),
		},
		{
			name: "alternative that is there already", manifest: "packages: [a, c]", want: "main/a=1 main/c=1",
			suites: one(pkg("a", "1", "Depends: b | c"), pkg("b", "1"), pkg("c", "1")),
		},
		{
			name: "alternative that has its own dependencies", manifest: "packages: [a]", want: "main/a=1 main/c=1",
			suites: one(pkg("a", "1", "Depends: b | c"), pkg("b", "1", "Depends: missing"), pkg("c", "1")),
		},
		{
			name: "virtual package", manifest: "packages: [a]", want: "main/a=1 main/new=2",
			suites: one(pkg("a", "1", "Depends: virtual"), pkg("old", "1", "Provides: virtual"), pkg("new", "2", "Provides: virtual, other")),
		},
		{
			name: "real package before a provider", manifest: "packages: [a]", want: "main/a=1 main/x=1",
			suites: one(pkg("a", "1", "Depends: x"), pkg("p", "9", "Provides: x"), pkg("x", "1")),
		},
		{
			name: "required provider", manifest: "packages: [a]", want: "main/a=1 main/mawk=1",
			suites: one(pkg("a", "1", "Depends: awk"), pkg("gawk", "5", "Priority: optional", "Provides: awk"), pkg("mawk", "1", "Priority: required", "Provides: awk")),
		},
		{
			name: "versioned provider", manifest: "packages: [a]", want: "main/a=1 main/right=1",
			suites: one(pkg("a", "1", "Depends: v (>= 2)"), pkg("none", "9", "Provides: v"), pkg("old", "9", "Provides: v (= 1)"), pkg("right", "1", "Provides: v (= 2)")),
		},
		{
			name: "requested virtual package", manifest: "packages: [v]", want: "main/a=1",
			suites: one(pkg("a", "1", "Provides: v")),
		},
		{
			name: "conflict with a virtual package that it provides", manifest: "packages: [a]", want: "main/a=1",
			suites: one(pkg("a", "1", "Provides: v", "Conflicts: v")),
		},
		{
			name: "conflict between alternatives", manifest: "packages: [a, z]", want: "main/a=1 main/c=1 main/z=1",
			suites: one(pkg("a", "1", "Depends: b | c"), pkg("b", "1"), pkg("c", "1"), pkg("z", "1", "Conflicts: b")),
		},
		{
			name: "conflict with an old version", manifest: "packages: [a, b]", want: "main/a=1 main/b=2",
			suites: one(pkg("a", "1", "Breaks: b (<< 2)"), pkg("b", "1"), pkg("b", "2")),
		},
		{
			name: "allowed conflict", manifest: "packages: [a, b]\nallow_conflicts: true", want: "main/a=1 main/b=1",
			suites:   one(pkg("a", "1", "Conflicts: b"), pkg("b", "1")),
			warnings: []string{"a 1 (main) conflicts with b, which b 1 (main) is"},
		},
		{
			name: "allowed unmet dependency", manifest: "packages: [a]\nstrict_dependencies: false", want: "main/a=1 main/b=1",
			suites:   one(pkg("a", "1", "Depends: missing (>= 2), b"), pkg("b", "1")),
			warnings: []string{"a 1 (main) depends on missing (>= 2), but no suite has it"},
		},
		{
			name: "no dependencies", manifest: "packages: [{name: a, include_transitive: false}]", want: "main/a=1",
			suites: one(pkg("a", "1", "Depends: missing"), pkg("b", "1")),
		},
		{
			name: "architecture qualifiers", manifest: "packages: ['a:amd64']", want: "main/a=1 main/b=1 main/c=1",
			suites: one(pkg("a", "1", "Depends: b:any, c:amd64, d [arm64]"), pkg("b", "1"), pkg("c", "1")),
		},
		{
			name: "restricted suites", manifest: "packages: [{name: a, suites: [old]}]", want: "old/a=1 old/b=1",
			suites: suites{{"new", pkg("a", "2", "Depends: b") + pkg("b", "2")}, {"old", pkg("a", "1", "Depends: b") + pkg("b", "1")}},
		},
		{
			name: "restricted and unrestricted", manifest: "packages: [{name: b, suites: [old]}, a]", want: "new/a=2 old/b=1",
			suites: suites{{"new", pkg("a", "2", "Depends: b") + pkg("b", "2")}, {"old", pkg("a", "1", "Depends: b") + pkg("b", "1")}},
		},
		{
			name: "dependency in the suite of another request", manifest: "packages: [{name: a, suites: [one]}, {name: b, suites: [two]}]", want: "one/a=1 two/b=2",
			suites: suites{{"one", pkg("a", "1", "Depends: b (>= 2)") + pkg("b", "1")}, {"two", pkg("b", "2")}},
		},
		{
			name: "same version in two suites", manifest: "packages: [a, {name: b, suites: [two]}]", want: "one/a=1 two/b=1",
			suites: suites{{"one", pkg("a", "1") + pkg("b", "1")}, {"two", pkg("a", "1") + pkg("b", "1")}},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			l, warnings, err := resolve(t, c.suites, c.manifest)
			if err != nil {
				t.Fatal(err)
			}
			if got := installed(l); got != c.want {
				t.Errorf("got  %s\nwant %s", got, c.want)
			}
			for i := range c.warnings {
				c.warnings[i] = "amd64: " + c.warnings[i]
			}
			testutil.WantLines(t, warnings, c.warnings...)
		})
	}
}

func TestResolveErrors(t *testing.T) {
	for _, c := range []struct {
		name, packages, manifest string
		want                     []string
	}{
		{"missing package", "", "packages: [a]", []string{"unable to locate package a in any suite"}},
		{"missing version", pkg("a", "1"), "packages: ['a (>= 2)']", []string{"a (>= 2)", "available: a 1 (main)"}},
		{"unknown suite", pkg("a", "1"), "packages: [{name: a, suites: [typo]}]", []string{`unknown suite "typo"`, "main"}},
		{"unknown architecture", pkg("a", "1"), "packages: [{name: a, architectures: [riscv64]}]", []string{"no source has the architecture riscv64"}},
		{"unmet dependency", pkg("a", "1", "Depends: b") + pkg("b", "1", "Depends: gone"), "packages: [a]", []string{"b 1 (main) depends on gone, but no suite has it", "a 1 (main) depends on b"}},
		{"unmet version", pkg("a", "1", "Depends: b (>= 2)") + pkg("b", "1"), "packages: [a]", []string{"b (>= 2), but no suite has it; available: b 1 (main)"}},
		{"unmet alternatives", pkg("a", "1", "Depends: b | c"), "packages: [a]", []string{"a 1 (main) depends on b | c"}},
		{"provider without a version", pkg("a", "1", "Depends: v (>= 1)") + pkg("b", "1", "Provides: v"), "packages: [a]", []string{"depends on v (>= 1)"}},
		{"conflict", pkg("a", "1", "Conflicts: b") + pkg("b", "1"), "packages: [a, b]", []string{"a 1 (main) conflicts with b, which b 1 (main) is"}},
		{"breaks", pkg("a", "1", "Breaks: b (<< 2)") + pkg("b", "1"), "packages: [a, b]", []string{"a 1 (main) breaks b (<< 2)"}},
		{"conflict with a provider", pkg("a", "1", "Conflicts: v") + pkg("b", "1", "Provides: v"), "packages: [a, b]", []string{"conflicts with v, which b 1 (main) provides"}},
		{"conflict of a dependency", pkg("a", "1", "Depends: c") + pkg("b", "1", "Conflicts: c") + pkg("c", "1"), "packages: [a, b]", []string{"b 1 (main) conflicts with c", "a 1 (main) depends on c"}},
		{"conflict is not an unmet dependency", pkg("a", "1", "Conflicts: b") + pkg("b", "1"), "packages: [a, b]\nstrict_dependencies: false", []string{"conflicts with b"}},
		{"unmet dependency is not a conflict", pkg("a", "1", "Depends: b"), "packages: [a]\nallow_conflicts: true", []string{"depends on b"}},
		{"two versions", pkg("a", "1", "Depends: c (= 1)") + pkg("b", "1", "Depends: c (= 2)") + pkg("c", "1") + pkg("c", "2"), "packages: [a, b]", []string{"only one version of c can be installed"}},
		{"invalid dependency", pkg("a", "1", "Depends: b (1)"), "packages: [a]", []string{"package a 1 (main): Depends"}},
		{"invalid hash", strings.Replace(pkg("a", "1"), sum, "0123", 1), "packages: [a]", []string{"no valid SHA256"}},
		{"invalid file name", strings.Replace(pkg("a", "1"), "pool/", "../../", 1), "packages: [a]", []string{"invalid Filename"}},
		{"invalid size", strings.Replace(pkg("a", "1"), "Size: 5", "Size: x", 1), "packages: [a]", []string{"invalid Size"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, _, err := resolve(t, suites{{"main", c.packages}}, c.manifest)
			testutil.WantError(t, err, c.want...)
		})
	}
}

func TestInvalidIndex(t *testing.T) {
	for packages, want := range map[string]string{
		"Package: a\nArchitecture: all\n":                            "no Package, Version or Architecture",
		"Package: a/../b\nVersion: 1\nArchitecture: all\n":           "invalid package name",
		"Package: a\nVersion: 1 2\nArchitecture: all\n":              "invalid character",
		"Package: a\nVersion: 1\nArchitecture: all\nProvides: b (\n": "Provides",
	} {
		testutil.WantError(t, NewIndex().Add(&Source{}, "main", "amd64", packages), want)
	}
}

func TestSameVersionInTwoSuites(t *testing.T) {
	ix := newIndex(t, suites{{"one", pkg("a", "1", "Depends: b")}, {"two", pkg("a", "1", "Depends: c")}})
	r, err := control.ParseRelation("a")
	if err != nil {
		t.Fatal(err)
	}
	got := ix.candidates("amd64", r)
	if len(got) != 2 || got[0].Suite != "one" || got[1].Suite != "two" || got[0].ID() == got[1].ID() {
		t.Errorf("got %v", got)
	}
}

func TestLockfile(t *testing.T) {
	const packages = "Package: a\nVersion: 1:1.0+b1\nArchitecture: all\nMulti-Arch: foreign\nDepends: b\nDescription: text\n more\nFilename: pool/a_1%3a1.0+b1_all.deb\nSize: 5\nSHA256: " + sum + "\nDescription-md5: 1\n"
	ix := NewIndex()
	src := &Source{URLs: []string{"https://one.example.com/d", "https://two.example.com"}}
	for _, arch := range []string{"amd64", "arm64"} {
		if err := ix.Add(src, "stable/updates", arch, packages+"\n"+strings.ReplaceAll(pkg("b", "1"), "amd64", arch)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := Resolve(ix, manifest(t, "packages: [a, {name: b, architectures: [arm64]}]\nmergedusr: true"), func(w string) { t.Error(w) })
	if err != nil {
		t.Fatal(err)
	}
	if !l.MergedUsr || l.Kind != lock.Kind || len(l.Packages) != 4 {
		t.Errorf("got %+v", l)
	}
	p := l.Packages["stable/updates/a:arm64=1:1.0+b1"]
	if p == nil {
		t.Fatalf("got %v", l.Packages)
	}
	testutil.WantLines(t, p.URLs, "https://one.example.com/d/pool/a_1%253a1.0+b1_all.deb", "https://two.example.com/pool/a_1%253a1.0+b1_all.deb")
	testutil.WantLines(t, p.DependsOn, "stable/updates/b:arm64=1")
	if want := "Package: a\nVersion: 1:1.0+b1\nArchitecture: all\nMulti-Arch: foreign\nDepends: b\nDescription: text\n more\n"; p.Control != want {
		t.Errorf("the control file is %q", p.Control)
	}
	if p.SHA256 != sum || p.Size != 5 || p.Architecture != "arm64" {
		t.Errorf("got %+v", p)
	}
	testutil.WantLines(t, l.Requested["amd64"], "stable/updates/a:amd64=1:1.0+b1")
	testutil.WantLines(t, l.Requested["arm64"], "stable/updates/a:arm64=1:1.0+b1", "stable/updates/b:arm64=1")

	// A package for the other architecture must not get into an index.
	if ix := newIndex(t, suites{{"main", strings.Replace(pkg("a", "1"), "amd64", "i386", 1)}}); len(ix.packages) != 0 {
		t.Errorf("got %v", ix.packages)
	}
}

func TestLayers(t *testing.T) {
	s := suites{{"main", pkg("a", "1", "Depends: shared, x") + pkg("b", "1", "Depends: shared, y") + pkg("shared", "1") + pkg("x", "1") + pkg("y", "1") + pkg("rest", "1")}}
	l, _, err := resolve(t, s, "packages: [a, b, rest]\nlayers: [{name: first, packages: [a]}, {name: second, packages: [b, x]}]")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, layer := range l.Layers {
		got = append(got, layer.Name+": "+strings.Join(layer.Packages["amd64"], " "))
	}
	testutil.WantLines(t, got,
		"first: main/a:amd64=1 main/shared:amd64=1",
		"second: main/b:amd64=1 main/x:amd64=1 main/y:amd64=1",
		"default: main/rest:amd64=1",
	)
	_, _, err = resolve(t, s, "packages: [a]\nlayers: [{name: first, packages: [b]}]")
	testutil.WantError(t, err, "the layer first has the package b, which is not installed")

	l, _, err = resolve(t, s, "packages: [a, rest]\nlayers: [{name: default, packages: [rest]}]")
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Layers) != 1 {
		t.Errorf("got %+v", l.Layers)
	}
}

func TestOverrides(t *testing.T) {
	s := suites{{"main", pkg("a", "1", "Depends: b") + pkg("b", "1")}}
	other := strings.Repeat("f", 64)
	l, _, err := resolve(t, s, "packages: [a]\noverrides: [{package: b, version: '1', urls: ['https://example.com/b.deb'], sha256: "+other+", size: 9}, {package: a, version: '1', architectures: [amd64]}, {package: z, version: '1', optional: true}]")
	if err != nil {
		t.Fatal(err)
	}
	a, b := l.Packages["main/a:amd64=1"], l.Packages["main/b:amd64=1"]
	if !b.Override || b.SHA256 != other || b.Size != 9 || b.URLs[0] != "https://example.com/b.deb" || len(b.URLs) != 1 {
		t.Errorf("got %+v", b)
	}
	if !a.Override || a.SHA256 != sum || len(a.URLs) != 2 {
		t.Errorf("got %+v", a)
	}
	for text, want := range map[string]string{
		"{package: b, version: '2'}":                             "the installed version is 1 (amd64)",
		"{package: z, version: '1'}":                             "the package is not installed",
		"{package: b, version: '1'}, {package: b, version: '1'}": "two overrides of b 1",
		"{package: b, version: '1', architectures: [arm64]}":     "is not used",
	} {
		_, _, err := resolve(t, s, "packages: [a]\noverrides: ["+text+"]")
		testutil.WantError(t, err, want)
	}
}

// TestSolverIsComplete compares the solver with a search through all possibilities.
func TestSolverIsComplete(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	names := []string{"a", "b", "c", "d", "e"}
	solved := 0
	for round := range 1500 {
		type version struct {
			name, version               string
			depends, conflicts, provide string
		}
		var all []version
		var text strings.Builder
		relation := func() string {
			r := append(names, "v")[random.IntN(6)]
			if random.IntN(2) == 0 {
				r += fmt.Sprintf(" (%s %d)", []string{"<<", "<=", "=", ">=", ">>"}[random.IntN(5)], 1+random.IntN(3))
			}
			return r
		}
		for _, name := range names {
			for v := 1; v <= 1+random.IntN(3); v++ {
				p := version{name: name, version: fmt.Sprint(v)}
				var depends []string
				for range random.IntN(3) {
					d := relation()
					if random.IntN(3) == 0 {
						d += " | " + relation()
					}
					depends = append(depends, d)
				}
				p.depends = strings.Join(depends, ", ")
				if random.IntN(3) == 0 {
					p.conflicts = relation()
				}
				if random.IntN(4) == 0 {
					p.provide = fmt.Sprintf("v (= %d)", 1+random.IntN(3))
				}
				all = append(all, p)
				text.WriteString(pkg(name, p.version, "Depends: "+p.depends, "Conflicts: "+p.conflicts, "Provides: "+p.provide))
			}
		}
		meets := func(p version, r control.Relation) bool {
			if p.name == r.Name {
				return r.Constraint.Allows(p.version)
			}
			return r.Name == "v" && p.provide != "" && r.Constraint.Allows(p.provide[5:6])
		}
		problem := func(set []version) string {
			seen := map[string]bool{}
			for _, p := range set {
				if seen[p.name] {
					return "two versions of " + p.name
				}
				seen[p.name] = true
				depends, err := control.ParseClauses(p.depends)
				if err != nil {
					t.Fatal(err)
				}
				for _, clause := range depends {
					if !slices.ContainsFunc(clause, func(r control.Relation) bool {
						return slices.ContainsFunc(set, func(o version) bool { return meets(o, r) })
					}) {
						return p.name + " needs " + clause.String()
					}
				}
				conflicts, _ := control.ParseClauses(p.conflicts)
				for _, clause := range conflicts {
					if slices.ContainsFunc(set, func(o version) bool { return o.name != p.name && meets(o, clause[0]) }) {
						return p.name + " conflicts with " + clause.String()
					}
				}
			}
			for _, name := range names[:2] {
				if !seen[name] {
					return "there is no " + name
				}
			}
			return ""
		}
		possible := false
		for mask := range 1 << len(all) {
			var set []version
			for i, p := range all {
				if mask>>i&1 != 0 {
					set = append(set, p)
				}
			}
			if problem(set) == "" {
				possible = true
				break
			}
		}

		l, warnings, err := resolve(t, suites{{"main", text.String()}}, "packages: [a, b]")
		if (err == nil) != possible {
			t.Fatalf("round %d: a solution is possible: %t, but the solver has %v\n%s", round, possible, err, text.String())
		}
		if err != nil {
			continue
		}
		solved++
		var set []version
		for _, p := range all {
			if l.Packages["main/"+p.name+":amd64="+p.version] != nil {
				set = append(set, p)
			}
		}
		if p := problem(set); p != "" || len(set) != len(l.Packages) {
			t.Fatalf("round %d: %s: %s\n%s", round, installed(l), p, text.String())
		}
		again, _, err := resolve(t, suites{{"main", text.String()}}, "packages: [a, b]")
		if err != nil || installed(again) != installed(l) {
			t.Fatalf("round %d: the result is not deterministic: %v, %v", round, err, warnings)
		}
	}
	if solved < 300 || solved > 1400 {
		t.Errorf("%d of 1500 have a solution, so this test is not useful", solved)
	}
}

func TestManifest(t *testing.T) {
	const yaml = "sources:\n- urls: ['mirror+https://example.com/debian/']\n  suites: [stable]\n  components: [main]\n  architectures: [amd64]\n  gpg_keys: [key.asc]\npackages:\n- bash\n- {name: 'dash (>= 1)', suites: [stable]}\n"
	const json = `{"sources": [{"urls": ["https://example.com/debian"], "suites": ["stable"], "components": ["main"], "architectures": ["amd64"], "gpg_keys": ["key.asc"]}], "packages": ["bash", {"name": "dash (>= 1)", "suites": ["stable"]}]}`
	for _, text := range []string{yaml, json} {
		m, err := ParseManifest([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		if m.Sources[0].URLs[0] != "https://example.com/debian" || m.Packages[0].Name != "bash" || m.Packages[1].relation.String() != "dash (>= 1)" || m.Packages[1].Suites[0] != "stable" {
			t.Errorf("got %+v", m)
		}
	}
	for _, c := range []struct{ old, new, want string }{
		{"gpg_keys: [key.asc]", "", "signature verification is required by default"},
		{"gpg_keys:", "gpg_key:", "gpg_key"},
		{"name: 'dash", "typo: 'dash", "typo"},
		{"https://", "ftp://", "does not start with"},
		{"suites: [stable]", "suites: ['./']", "flat repositories are not supported"},
		{"suites: [stable]", "suites: [../x]", "invalid suite"},
		{"components: [main]", "components: []", "flat repositories are not supported"},
		{"components: [main]", "components: [../x]", "invalid component"},
		{"architectures: [amd64]", "architectures: [all]", "invalid architecture"},
		{"architectures: [amd64]", "architectures: []", "it needs urls, suites and architectures"},
		{"- bash", "- bash (", "bash"},
		{"- bash", "- {name: 'bash:amd64', architectures: [arm64]}", "architecture twice"},
		{"packages:", "layers: [{name: a b}]\npackages:", "invalid layer name"},
		{"packages:", "layers: [{name: a}, {name: a}]\npackages:", "two layers"},
		{"packages:", "layers: [{name: a, packages: [x]}, {name: b, packages: [x]}]\npackages:", `in the layers "a" and "b"`},
		{"packages:", "overrides: [{package: a}]\npackages:", "needs a package and a version"},
		{"packages:", "overrides: [{package: a, version: '1', urls: [x]}]\npackages:", "needs the SHA256"},
		{"packages:", "overrides: [{package: a, version: '1', sha256: x}]\npackages:", "no URLs"},
		{yaml, "packages: [a]", "no sources"},
		{yaml, "", "no sources"},
		{yaml, strings.Split(yaml, "packages:")[0], "no packages"},
		{yaml, strings.Replace(json, `"gpg_keys"`, `"keys"`, 1), "keys"},
	} {
		_, err := ParseManifest([]byte(strings.Replace(yaml, c.old, c.new, 1)))
		testutil.WantError(t, err, c.want)
	}
}

func TestImmutable(t *testing.T) {
	for _, c := range []struct {
		src  Source
		want bool
	}{
		{Source{URLs: []string{"https://snapshot.debian.org/archive/debian/20240210T223313Z"}}, true},
		{Source{URLs: []string{"https://snapshot.ubuntu.com/ubuntu/20240301T030400Z", "https://archive.ubuntu.com/ubuntu"}}, false},
		{Source{URLs: []string{"https://deb.debian.org/debian"}}, false},
		{Source{URLs: []string{"https://deb.debian.org/debian"}, Reproducible: true}, true},
	} {
		if got := c.src.immutable(); got != c.want {
			t.Errorf("%v is immutable: %t", c.src.URLs, got)
		}
	}
}
