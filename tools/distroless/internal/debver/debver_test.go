package debver

import (
	"os/exec"
	"testing"
)

func TestCompare(t *testing.T) {
	// Every version sorts before the next one.
	for _, sorted := range [][]string{
		{"~~", "~~a", "~", "", "a"}, // From deb-version(7).
		{"1.0~~", "1.0~~a", "1.0~", "1.0~beta1~svn1245", "1.0~beta1", "1.0", "1.0a", "1.0+b", "1.0.1"},
		{"1.0~rc1-1", "1.0-1~bpo1", "1.0-1", "1.0-1+b1", "1.0-1+deb12u1", "1.0-1.1", "1.0-2", "1.0-10"},
		{"999", "1:0.1", "1:1", "2:0", "10:0"},
		{"1.2", "1.10", "1.100"},
		{"1.a", "1.b", "1.+", "1.."}, // Letters sort before others.
		{"1.0A", "1.0Z", "1.0a", "1.0z"},
		{"9", "99999999999999999999998", "99999999999999999999999", "100000000000000000000000"},
		{"2.36-9+deb12u3", "2.36-9+deb12u10", "2.37-1"},
		{"1-1", "1-1-1", "1-2-1"},
		{"7.88.1-10+deb12u4", "7.88.1-10+deb12u5~a", "7.88.1-10+deb12u5"},
	} {
		for i, a := range sorted {
			for j, b := range sorted {
				want := 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got := Compare(a, b); got != want {
					t.Errorf("Compare(%q, %q) = %d, want %d", a, b, got, want)
				}
			}
		}
	}
	for _, same := range [][2]string{{"0:1", "1"}, {"1.0", "1.00"}, {"01", "1"}, {"1", "1-0"}, {"1.0-", "1.0"}, {"00:1", "1"}, {"1.", "1.0"}} {
		if got := Compare(same[0], same[1]); got != 0 {
			t.Errorf("Compare(%q, %q) = %d, want 0", same[0], same[1], got)
		}
	}
}

func TestCompareLikeDpkg(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg is not installed")
	}
	versions := []string{"1", "1~", "1~~", "1-1", "1-1~a", "1:0", "0:1", "1.0", "1.00", "1.a", "1.+", "1+b", "1a1", "1a01", "1.-1", "01", "1-0", "1.0-0~"}
	for _, a := range versions {
		for _, b := range versions {
			for _, op := range []string{"<<", "="} {
				want := exec.Command("dpkg", "--compare-versions", a, op, b).Run() == nil
				if got := Satisfies(a, op, b); got != want {
					t.Errorf("%s %s %s is %t, but dpkg says %t", a, op, b, got, want)
				}
			}
		}
	}
}

func TestSatisfies(t *testing.T) {
	for _, op := range []struct {
		op                  string
		less, same, greater bool
	}{
		{"<<", true, false, false}, {"<=", true, true, false}, {"=", false, true, false},
		{">=", false, true, true}, {">>", false, false, true}, {"?", false, false, false},
	} {
		for have, want := range map[string]bool{"1~": op.less, "1": op.same, "1+": op.greater} {
			if got := Satisfies(have, op.op, "1"); got != want {
				t.Errorf("%s %s 1 is %t", have, op.op, got)
			}
		}
	}
}

func TestValidate(t *testing.T) {
	for _, v := range []string{"1", "1:1.0-1", "1.0~rc1+dfsg-1-2", "1:2:3", "a"} {
		if err := Validate(v); err != nil {
			t.Error(err)
		}
	}
	for _, v := range []string{"", ":1", "a:1", "-1:1", "1:", "1-", "1 2", "1/2", "1_2", "é"} {
		if Validate(v) == nil {
			t.Errorf("%q is valid", v)
		}
	}
}

func FuzzCompare(f *testing.F) {
	f.Add("1.0~a-1", "1:1.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		if Compare(a, b) != -Compare(b, a) || Compare(a, a) != 0 {
			t.Errorf("the order of %q and %q is not consistent", a, b)
		}
	})
}
