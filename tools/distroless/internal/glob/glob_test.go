package glob

import "testing"

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, path string
		match, tree   bool
	}{
		{"usr/bin/bash", "usr/bin/bash", true, true},
		{"/usr/bin/bash", "usr/bin/bash", true, true},
		{"./usr/bin/bash", "usr/bin/bash", true, true},
		{"usr/bin", "usr/bin/bash", false, true},
		{"usr/bin/", "usr/bin/bash", false, true},
		{"usr/bi", "usr/bin/bash", false, false},
		{"usr/*", "usr/bin", true, true},
		{"usr/*", "usr/bin/bash", false, true},
		{"usr/*/bash", "usr/bin/bash", true, true},
		{"usr/**", "usr/bin/bash", true, true},
		{"**/bash", "usr/bin/bash", true, true},
		{"**/bash", "bash", true, true},
		{"usr/**/bash", "usr/bash", true, true},
		{"usr/**/bash", "usr/a/b/bash", true, true},
		{"usr/ba?h", "usr/bash", true, true},
		{"usr/ba?h", "usr/ba/h", false, false},
		{"usr/ba[rs]h", "usr/bash", true, true},
		{"usr/ba[!rs]h", "usr/bash", false, false},
		{"*.so", "libc.so", true, true},
		{"*.so", "libcxso", false, false},
		{"lib+(x)", "lib+(x)", true, true},
	} {
		s, err := Compile([]string{"does/not/match", c.pattern})
		if err != nil {
			t.Errorf("%s: %v", c.pattern, err)
			continue
		}
		if got := s.Match(c.path); got != c.match {
			t.Errorf("%s matches %s: %t", c.pattern, c.path, got)
		}
		if got := s.MatchTree(c.path); got != c.tree {
			t.Errorf("%s matches the tree of %s: %t", c.pattern, c.path, got)
		}
	}
	if Set(nil).Match("a") || Set(nil).MatchTree("a") {
		t.Error("an empty set matches")
	}
}

func TestInvalid(t *testing.T) {
	for _, p := range []string{"", "/", "a[b", "a[]"} {
		if _, err := Compile([]string{p}); err == nil {
			t.Errorf("%q is valid", p)
		}
	}
}
