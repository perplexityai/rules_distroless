// Package glob matches slash-separated paths.
package glob

import (
	"fmt"
	"regexp"
	"strings"
)

// Set is a list of patterns. In a pattern, `*` and `?` do not match a slash, `**`
// matches any number of path components, and `[a-z]` is a character class.
type Set []*regexp.Regexp

// Compile parses patterns. A leading `/` or `./` has no effect.
func Compile(patterns []string) (Set, error) {
	var set Set
	for _, p := range patterns {
		clean := strings.Trim(strings.TrimPrefix(p, "./"), "/")
		if clean == "" {
			return nil, fmt.Errorf("the glob %q is empty", p)
		}
		var b strings.Builder
		for i := 0; i < len(clean); i++ {
			switch c := clean[i]; c {
			case '*':
				if !strings.HasPrefix(clean[i:], "**") {
					b.WriteString("[^/]*")
				} else if strings.HasPrefix(clean[i:], "**/") && (i == 0 || clean[i-1] == '/') {
					b.WriteString("(?:.*/)?")
					i += 2
				} else {
					b.WriteString(".*")
					i++
				}
			case '?':
				b.WriteString("[^/]")
			case '[':
				end := strings.IndexByte(clean[i:], ']')
				if end < 0 {
					return nil, fmt.Errorf("the glob %q has an open bracket", p)
				}
				class := strings.ReplaceAll(clean[i+1:i+end], `\`, `\\`)
				if strings.HasPrefix(class, "!") {
					class = "^/" + class[1:]
				}
				b.WriteString("[" + class + "]")
				i += end
			case '\\':
				if i+1 < len(clean) {
					i++
				}
				b.WriteString(regexp.QuoteMeta(clean[i : i+1]))
			default:
				// Bytes above 0x7f are parts of a character.
				j := i + 1
				for j < len(clean) && !strings.ContainsRune(`*?[\`, rune(clean[j])) {
					j++
				}
				b.WriteString(regexp.QuoteMeta(clean[i:j]))
				i = j - 1
			}
		}
		re, err := regexp.Compile("^(?s:" + b.String() + ")$")
		if err != nil {
			return nil, fmt.Errorf("the glob %q is invalid: %w", p, err)
		}
		set = append(set, re)
	}
	return set, nil
}

// Match returns whether a pattern matches the path itself.
func (s Set) Match(path string) bool {
	for _, re := range s {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

// MatchTree returns whether a pattern matches the path or one of its parents.
func (s Set) MatchTree(path string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(path); i++ {
		if path[i] == '/' && s.Match(path[:i]) {
			return true
		}
	}
	return s.Match(path)
}
