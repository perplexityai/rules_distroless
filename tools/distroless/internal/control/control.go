// Package control parses Debian control files (deb822) and relationship fields.
package control

import (
	"fmt"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/debver"
)

// Field is one field of a stanza. Value keeps the continuation lines as they are.
type Field struct{ Name, Value string }

// Stanza is a paragraph of a control file, with its fields in their original order.
type Stanza []Field

// Get returns the value of a field, or "". Names are case-insensitive.
func (s Stanza) Get(name string) string {
	for _, f := range s {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// String formats the stanza as a control file, with a newline at the end.
func (s Stanza) String() string {
	var b strings.Builder
	for _, f := range s {
		b.WriteString(f.Name)
		b.WriteByte(':')
		if f.Value != "" && f.Value[0] != '\n' {
			b.WriteByte(' ')
		}
		b.WriteString(f.Value)
		b.WriteByte('\n')
	}
	return b.String()
}

// Each calls fn with the text of every stanza in content. The text has no blank
// lines and shares its memory with content.
func Each(content string, fn func(text string) error) error {
	start, pos := -1, 0
	for pos < len(content) {
		end := strings.IndexByte(content[pos:], '\n')
		if end < 0 {
			end = len(content)
		} else {
			end += pos
		}
		if strings.TrimSpace(content[pos:end]) == "" {
			if start >= 0 {
				if err := fn(content[start:pos]); err != nil {
					return err
				}
				start = -1
			}
		} else if start < 0 {
			start = pos
		}
		pos = end + 1
	}
	if start >= 0 {
		return fn(content[start:])
	}
	return nil
}

// ParseStanza parses the text of a single stanza.
func ParseStanza(text string) (Stanza, error) {
	var s Stanza
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || line[0] == '#' {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(s) == 0 {
				return nil, fmt.Errorf("control file starts with a continuation line: %q", line)
			}
			s[len(s)-1].Value += "\n" + line
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" {
			return nil, fmt.Errorf("control file has a line without a field name: %q", line)
		}
		s = append(s, Field{name, strings.TrimSpace(value)})
	}
	return s, nil
}

// Constraint is a version constraint. The zero value accepts every version.
type Constraint struct{ Op, Version string }

func (c Constraint) String() string {
	if c.Op == "" {
		return ""
	}
	return "(" + c.Op + " " + c.Version + ")"
}

// Allows returns whether a version meets the constraint.
func (c Constraint) Allows(version string) bool {
	return c.Op == "" || debver.Satisfies(version, c.Op, c.Version)
}

// Relation names a package, e.g. `libc6:any (>= 2.36) [amd64]`.
type Relation struct {
	Name       string
	Qualifier  string // The part after the colon: any, native or an architecture.
	Constraint Constraint
	Archs      []string // The list in brackets.
}

func (r Relation) String() string {
	s := r.Name
	if r.Qualifier != "" {
		s += ":" + r.Qualifier
	}
	if r.Constraint.Op != "" {
		s += " " + r.Constraint.String()
	}
	return s
}

// AppliesTo returns whether the list in brackets includes an architecture.
func (r Relation) AppliesTo(arch string) bool {
	if len(r.Archs) == 0 {
		return true
	}
	negated := false
	for _, a := range r.Archs {
		if name, ok := strings.CutPrefix(a, "!"); ok {
			negated = true
			if name == arch {
				return false
			}
		} else if a == arch || a == "any" || a == "linux-any" {
			return true
		}
	}
	return negated
}

// Clause is a list of alternatives, of which one has to be met.
type Clause []Relation

func (c Clause) String() string {
	parts := make([]string, len(c))
	for i, r := range c {
		parts[i] = r.String()
	}
	return strings.Join(parts, " | ")
}

// ParseClauses parses a field such as Depends or Conflicts.
func ParseClauses(value string) ([]Clause, error) {
	var clauses []Clause
	for part := range strings.SplitSeq(value, ",") {
		if strings.TrimSpace(part) == "" {
			continue // The field can be empty, or end with a comma.
		}
		var clause Clause
		for alternative := range strings.SplitSeq(part, "|") {
			r, err := ParseRelation(alternative)
			if err != nil {
				return nil, err
			}
			clause = append(clause, r)
		}
		clauses = append(clauses, clause)
	}
	return clauses, nil
}

// ParseRelation parses a single relation.
func ParseRelation(raw string) (Relation, error) {
	var r Relation
	rest := strings.TrimSpace(raw)
	cut := func(open, closing byte) (string, bool, error) {
		i := strings.IndexByte(rest, open)
		if i < 0 {
			return "", false, nil
		}
		j := strings.IndexByte(rest[i:], closing)
		if j < 0 {
			return "", false, fmt.Errorf("relation %q: missing %q", strings.TrimSpace(raw), closing)
		}
		inner := rest[i+1 : i+j]
		rest = rest[:i] + " " + rest[i+j+1:]
		return strings.TrimSpace(inner), true, nil
	}

	version, ok, err := cut('(', ')')
	if err != nil {
		return r, err
	}
	if ok {
		if r.Constraint, err = parseConstraint(version); err != nil {
			return r, fmt.Errorf("relation %q: %w", strings.TrimSpace(raw), err)
		}
	}
	archs, ok, err := cut('[', ']')
	if err != nil {
		return r, err
	}
	if ok {
		r.Archs = strings.Fields(archs)
	}
	// Build profiles have no meaning in binary packages.
	if _, _, err = cut('<', '>'); err != nil {
		return r, err
	}

	r.Name, r.Qualifier, _ = strings.Cut(strings.TrimSpace(rest), ":")
	if r.Name == "" || strings.ContainsAny(r.Name+r.Qualifier, " \t\n()[]<>=|,") {
		return r, fmt.Errorf("relation %q: invalid package name", strings.TrimSpace(raw))
	}
	return r, nil
}

func parseConstraint(s string) (Constraint, error) {
	for _, op := range []string{"<<", ">>", "<=", ">=", "=", "<", ">"} {
		if v, ok := strings.CutPrefix(s, op); ok {
			v = strings.TrimSpace(v)
			if v == "" {
				return Constraint{}, fmt.Errorf("the constraint has no version")
			}
			if strings.ContainsAny(v, "<>= \t\n") {
				return Constraint{}, fmt.Errorf("invalid version %q", v)
			}
			// The single characters are obsolete, and include equality.
			if op == "<" || op == ">" {
				op += "="
			}
			return Constraint{op, v}, nil
		}
	}
	return Constraint{}, fmt.Errorf("the constraint %q has none of the operators <<, <=, =, >= and >>", s)
}
