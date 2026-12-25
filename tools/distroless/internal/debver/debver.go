// Package debver compares Debian package versions as described in deb-version(7).
package debver

import (
	"fmt"
	"strings"
)

// Compare returns -1, 0 or 1 if a sorts before, the same as, or after b.
func Compare(a, b string) int {
	epochA, upstreamA, revisionA := split(a)
	epochB, upstreamB, revisionB := split(b)
	// An absent epoch is 0, and part of a run of digits has no other rules.
	if c := comparePart(epochA, epochB); c != 0 {
		return c
	}
	if c := comparePart(upstreamA, upstreamB); c != 0 {
		return c
	}
	return comparePart(revisionA, revisionB)
}

func split(v string) (epoch, upstream, revision string) {
	if before, after, ok := strings.Cut(v, ":"); ok {
		epoch, v = before, after
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// order is the sort weight of a character outside of a run of digits. The end of
// the string and digits both weigh 0, so that only `~` sorts before them.
func order(s string, i int) int {
	if i >= len(s) || isDigit(s[i]) {
		return 0
	}
	switch c := s[i]; {
	case c == '~':
		return -1
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		return int(c)
	default:
		return int(c) + 256
	}
}

// comparePart is the algorithm of dpkg's verrevcmp. It alternates between runs of
// non-digits, compared by weight, and runs of digits, compared as numbers of any size.
func comparePart(a, b string) int {
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for (i < len(a) && !isDigit(a[i])) || (j < len(b) && !isDigit(b[j])) {
			if oa, ob := order(a, i), order(b, j); oa != ob {
				if oa < ob {
					return -1
				}
				return 1
			}
			i++
			j++
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		startA, startB := i, j
		for i < len(a) && isDigit(a[i]) {
			i++
		}
		for j < len(b) && isDigit(b[j]) {
			j++
		}
		digitsA, digitsB := a[startA:i], b[startB:j]
		if len(digitsA) != len(digitsB) {
			if len(digitsA) < len(digitsB) {
				return -1
			}
			return 1
		}
		if c := strings.Compare(digitsA, digitsB); c != 0 {
			return c
		}
	}
	return 0
}

// Satisfies returns whether version `have` meets the constraint `op want`.
func Satisfies(have, op, want string) bool {
	c := Compare(have, want)
	switch op {
	case "<<":
		return c < 0
	case "<=":
		return c <= 0
	case "=":
		return c == 0
	case ">=":
		return c >= 0
	case ">>":
		return c > 0
	}
	return false
}

// Validate checks the syntax of a version.
func Validate(v string) error {
	epoch, upstream, revision := split(v)
	if strings.Contains(v, ":") {
		if epoch == "" || strings.Trim(epoch, "0123456789") != "" {
			return fmt.Errorf("version %q: the epoch must be a number", v)
		}
	}
	if upstream == "" {
		return fmt.Errorf("version %q: the upstream version is empty", v)
	}
	if strings.HasSuffix(v, "-") {
		return fmt.Errorf("version %q: the revision is empty", v)
	}
	for _, c := range upstream + revision {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || strings.ContainsRune(".+-~:", c)) {
			return fmt.Errorf("version %q: invalid character %q", v, c)
		}
	}
	return nil
}
