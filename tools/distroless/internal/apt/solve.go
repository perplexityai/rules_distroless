package apt

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
)

// The solver translates the problem to boolean variables, and searches a solution
// like a SAT solver (CDCL): it tries the preferred candidate of a dependency, and
// after a conflict it learns a clause that excludes the reason for it. Unlike with
// plain backtracking, it never fails in the same way twice.
//
// A package has the variable "installed", and one variable for each scope that
// needs it. The scope tells which suites its dependencies can come from.

// scope applies to a requested package and all of its dependencies.
type scope struct {
	suites     []string // All suites, if it is empty.
	transitive bool
}

func (s *scope) allows(p *Package) bool {
	return len(s.suites) == 0 || slices.Contains(s.suites, p.Suite)
}

type variable struct {
	pkg   *Package
	scope *scope // nil for the variable "installed".
	need  string // Describes the problem that the solver can ignore with this variable.

	value  int8 // 1 is true, -1 is false, and 0 is not known yet.
	level  int
	reason *clause // The clause that made the value necessary, or nil for a decision.
	pos    int     // The position in the trail.
	occurs []*clause
	// expanded is whether the clauses for the dependencies exist.
	expanded bool
	needs    []*clause
}

// literal is the index of a variable, or its complement for a negation.
type literal int

func (l literal) variable() int {
	if l < 0 {
		return int(^l)
	}
	return int(l)
}

// clause means that one of the literals is true.
type clause struct {
	literals []literal
	// options has the literals to choose from, with the preferred first. It is
	// empty for clauses that only forbid something.
	options []literal
	text    string    // Explains the clause.
	from    []*clause // The clauses that a learned clause follows from.
}

type variableKey struct {
	pkg   *Package
	scope *scope
}

type solver struct {
	index          *Index
	arch           string
	scopes         []*scope // Of all requests.
	allowUnmet     bool
	allowConflicts bool

	vars    []*variable
	byKey   map[variableKey]literal
	names   map[string][]literal // The variables "installed" by name.
	clauses []*clause
	choices [2][]*clause // Clauses with options. Those with a single name are first.
	trail   []int
	head    int // The first variable of the trail that is not propagated.
	level   int
	steps   int
	pairs   map[[2]literal]bool
}

// maxConflicts stops a search that is too hard. Real repositories need a few.
const maxConflicts = 20000

func (s *solver) value(l literal) int8 {
	if l < 0 {
		return -s.vars[^l].value
	}
	return s.vars[l].value
}

func (s *solver) newVariable(v *variable) literal {
	s.vars = append(s.vars, v)
	return literal(len(s.vars) - 1)
}

// installed returns the variable that a package is installed.
func (s *solver) installed(p *Package) literal {
	key := variableKey{pkg: p}
	if l, ok := s.byKey[key]; ok {
		return l
	}
	l := s.newVariable(&variable{pkg: p})
	s.byKey[key] = l
	for _, other := range s.names[p.Name] {
		s.add(&clause{
			literals: []literal{^l, ^other},
			text:     fmt.Sprintf("only one version of %s can be installed", p.Name),
		})
	}
	s.names[p.Name] = append(s.names[p.Name], l)
	return l
}

// needed returns the variable that a package is needed in a scope.
func (s *solver) needed(p *Package, sc *scope) literal {
	key := variableKey{p, sc}
	if l, ok := s.byKey[key]; ok {
		return l
	}
	installed := s.installed(p)
	l := s.newVariable(&variable{pkg: p, scope: sc})
	s.byKey[key] = l
	s.add(&clause{literals: []literal{^l, installed}})
	return l
}

func (s *solver) add(c *clause) {
	s.clauses = append(s.clauses, c)
	for _, l := range c.literals {
		v := s.vars[l.variable()]
		v.occurs = append(v.occurs, c)
	}
}

func (s *solver) assign(l literal, reason *clause) {
	v := s.vars[l.variable()]
	v.value, v.level, v.reason, v.pos = 1, s.level, reason, len(s.trail)
	if l < 0 {
		v.value = -1
	}
	s.trail = append(s.trail, l.variable())
}

// check assigns the last open literal of a clause. It returns false if there is
// none, and the clause is not met.
func (s *solver) check(c *clause) bool {
	var open literal
	n := 0
	for _, l := range c.literals {
		switch s.value(l) {
		case 1:
			return true
		case 0:
			open = l
			n++
		}
	}
	if n == 1 {
		s.assign(open, c)
	}
	return n > 0
}

// propagate assigns everything that follows from the values so far. It returns a
// clause that is not met, or nil.
func (s *solver) propagate() (*clause, error) {
	for s.head < len(s.trail) {
		v := s.vars[s.trail[s.head]]
		s.head++
		if v.value == 1 && !v.expanded && v.pkg != nil {
			v.expanded = true
			before := len(s.clauses)
			if err := s.expand(v); err != nil {
				return nil, err
			}
			for _, c := range s.clauses[before:] {
				if !s.check(c) {
					return c, nil
				}
			}
		}
		for _, c := range v.occurs {
			if !s.check(c) {
				return c, nil
			}
		}
	}
	return nil, nil
}

// expand adds the clauses that follow from a package.
func (s *solver) expand(v *variable) error {
	stanza, err := v.pkg.stanza()
	if err != nil {
		return err
	}
	if v.scope == nil {
		return s.expandConflicts(v.pkg, stanza)
	}
	if !v.scope.transitive {
		return nil
	}
	self := s.byKey[variableKey{v.pkg, v.scope}]
	for _, field := range []string{"Pre-Depends", "Depends"} {
		clauses, err := control.ParseClauses(stanza.Get(field))
		if err != nil {
			return fmt.Errorf("package %s: %s: %w", v.pkg, field, err)
		}
		for _, alternatives := range clauses {
			var wanted control.Clause
			for _, r := range alternatives {
				if r.AppliesTo(s.arch) {
					wanted = append(wanted, r)
				}
			}
			if len(wanted) == 0 {
				continue
			}
			c := s.choice(wanted, v.scope, false)
			c.text = fmt.Sprintf("%s depends on %s", v.pkg, wanted)
			if len(c.options) == 0 {
				c.text += s.whyMissing(wanted, v.scope)
			}
			if s.allowUnmet {
				slack := s.newVariable(&variable{need: c.text})
				c.options = append(c.options, slack)
			}
			c.literals = append([]literal{^self}, c.options...)
			v.needs = append(v.needs, c)
			s.addChoice(c)
		}
	}
	return nil
}

func (s *solver) expandConflicts(p *Package, stanza control.Stanza) error {
	self := s.installed(p)
	for _, field := range []string{"Conflicts", "Breaks"} {
		clauses, err := control.ParseClauses(stanza.Get(field))
		if err != nil {
			return fmt.Errorf("package %s: %s: %w", p, field, err)
		}
		for _, clause_ := range clauses {
			for _, r := range clause_ {
				if !r.AppliesTo(s.arch) {
					continue
				}
				for _, other := range s.index.candidates(s.arch, r) {
					// A package can provide what it conflicts with.
					if other.Name == p.Name {
						continue
					}
					l := s.installed(other)
					pair := [2]literal{min(self, l), max(self, l)}
					if s.pairs[pair] {
						continue
					}
					s.pairs[pair] = true
					verb := "conflicts with"
					if field == "Breaks" {
						verb = "breaks"
					}
					c := &clause{literals: []literal{^self, ^l}, text: fmt.Sprintf("%s %s %s, which %s is", p, verb, r, other)}
					if r.Name != other.Name {
						c.text = fmt.Sprintf("%s %s %s, which %s provides", p, verb, r, other)
					}
					if s.allowConflicts {
						c.literals = append(c.literals, s.newVariable(&variable{need: c.text}))
					}
					s.add(c)
				}
			}
		}
	}
	return nil
}

// choice makes a clause whose options are the candidates of the alternatives.
func (s *solver) choice(alternatives control.Clause, sc *scope, root bool) *clause {
	c := &clause{}
	var other []*Package
	seen := map[*Package]bool{}
	for _, r := range alternatives {
		for _, p := range s.index.candidates(s.arch, r) {
			switch {
			case seen[p]:
			case sc.allows(p):
				seen[p] = true
				c.options = append(c.options, s.needed(p, sc))
			case !root:
				seen[p] = true
				other = append(other, p)
			}
		}
	}
	// Only one version of a package can be installed. If another request has one
	// from its own suites, a dependency can use the same.
	for _, p := range other {
		if slices.ContainsFunc(s.scopes, func(sc *scope) bool { return sc.allows(p) }) {
			c.options = append(c.options, s.needed(p, sc))
		}
	}
	return c
}

func (s *solver) addChoice(c *clause) {
	names := map[string]bool{}
	for _, l := range c.options {
		if v := s.vars[l]; v.pkg != nil {
			names[v.pkg.Name] = true
		}
	}
	s.add(c)
	// Versions of the same package are not a real choice. Others are left for
	// later, when another package may have answered them already.
	i := 0
	if len(names) > 1 {
		i = 1
	}
	s.choices[i] = append(s.choices[i], c)
}

// whyMissing explains why a dependency has no candidates.
func (s *solver) whyMissing(alternatives control.Clause, sc *scope) string {
	var have []string
	for _, r := range alternatives {
		for _, p := range s.index.byName[nameKey{s.arch, r.Name}] {
			have = append(have, p.String())
		}
	}
	where := "no suite"
	if len(sc.suites) > 0 {
		where = "none of the suites " + strings.Join(sc.suites, ", ")
	}
	result := ", but " + where + " has it"
	if len(have) > 0 {
		result += "; available: " + strings.Join(have, ", ")
	}
	return result
}

// decide picks an option for the next clause that needs one. It returns false if
// there is no such clause, so that the search is done.
func (s *solver) decide() bool {
	for _, choices := range s.choices {
	next:
		for _, c := range choices {
			for _, l := range c.literals {
				if s.value(l) == 1 {
					continue next
				}
			}
			// The first literal is the negated owner, if there is one.
			if len(c.literals) > len(c.options) && s.value(c.literals[0]) == 0 {
				continue
			}
			best := literal(-1)
			for _, l := range c.options {
				if s.value(l) != 0 {
					continue
				}
				if best < 0 {
					best = l
				}
				// Another scope may have it already.
				if v := s.vars[l]; v.pkg != nil && s.value(s.installed(v.pkg)) == 1 {
					best = l
					break
				}
			}
			s.level++
			s.assign(best, nil)
			return true
		}
	}
	return false
}

func (s *solver) backtrack(level int) {
	for len(s.trail) > 0 {
		v := s.vars[s.trail[len(s.trail)-1]]
		if v.level <= level {
			break
		}
		v.value, v.reason = 0, nil
		s.trail = s.trail[:len(s.trail)-1]
	}
	s.level = level
	s.head = min(s.head, len(s.trail))
}

// learn finds the reason for a conflict, and goes back to where it was made. It
// returns false if there is no way to avoid it.
func (s *solver) learn(conflict *clause) (*clause, bool) {
	learned := &clause{from: []*clause{conflict}}
	in := map[literal]bool{}
	for _, l := range conflict.literals {
		in[l] = true
	}
	for {
		top, second := 0, 0
		var last literal
		lastPos := -1
		n := 0
		for l := range in {
			v := s.vars[l.variable()]
			switch {
			case v.level > top:
				top, second, n = v.level, top, 1
			case v.level == top:
				n++
			case v.level > second:
				second = v.level
			}
		}
		for l := range in {
			if v := s.vars[l.variable()]; v.level == top && v.pos > lastPos {
				last, lastPos = l, v.pos
			}
		}
		if top == 0 && lastPos < 0 {
			return learned, false
		}
		if top > 0 && n == 1 {
			for l := range in {
				learned.literals = append(learned.literals, l)
			}
			slices.Sort(learned.literals)
			s.backtrack(second)
			s.add(learned)
			return learned, true
		}
		// Replace the last literal with the reason for its value.
		reason := s.vars[last.variable()].reason
		learned.from = append(learned.from, reason)
		delete(in, last)
		for _, l := range reason.literals {
			if l != ^last {
				in[l] = true
			}
		}
	}
}

// unsolvable is the error for requests that have no solution.
type unsolvable struct{ reasons []string }

func (e *unsolvable) Error() string {
	const limit = 25
	reasons := e.reasons
	more := ""
	if len(reasons) > limit {
		more = fmt.Sprintf("\n  - ... and %d more", len(reasons)-limit)
		reasons = reasons[:limit]
	}
	return "the dependencies cannot be met, because:\n  - " + strings.Join(reasons, "\n  - ") + more
}

// explain lists the original clauses that a clause follows from.
func (s *solver) explain(c *clause) error {
	seen := map[*clause]bool{}
	var visit func(c *clause)
	visit = func(c *clause) {
		if !seen[c] {
			seen[c] = true
			for _, f := range c.from {
				visit(f)
			}
		}
	}
	visit(c)
	e := &unsolvable{}
	for _, c := range s.clauses {
		if seen[c] && c.text != "" && !slices.Contains(e.reasons, c.text) {
			e.reasons = append(e.reasons, c.text)
		}
	}
	return e
}

// run searches a solution for the requests that were added.
func (s *solver) run() error {
	for {
		// Going back can undo what follows from an earlier level, so check all.
		var conflict *clause
		for i := 0; i < len(s.clauses) && conflict == nil; i++ {
			if c := s.clauses[i]; !s.check(c) {
				conflict = c
			}
		}
		for conflict == nil {
			var err error
			if conflict, err = s.propagate(); err != nil {
				return err
			}
			if conflict == nil && !s.decide() {
				return nil
			}
		}
		if s.steps++; s.steps > maxConflicts {
			return errors.New("the search for a solution takes too long; request exact versions to make it easier")
		}
		learned, ok := s.learn(conflict)
		if !ok {
			return s.explain(learned)
		}
	}
}

// rootRequest is a requested package for a single architecture.
type rootRequest struct {
	relation control.Relation
	scope    *scope
}

// selection is the solution for an architecture.
type selection struct {
	packages []*Package
	depends  map[*Package][]*Package
	roots    []*Package
	warnings []string
}

func solveOnce(ix *Index, arch string, requests []rootRequest, allowUnmet, allowConflicts bool) (*selection, error) {
	ix.sort()
	s := &solver{
		index:          ix,
		arch:           arch,
		allowUnmet:     allowUnmet,
		allowConflicts: allowConflicts,
		byKey:          map[variableKey]literal{},
		names:          map[string][]literal{},
		pairs:          map[[2]literal]bool{},
	}
	for _, r := range requests {
		s.scopes = append(s.scopes, r.scope)
	}
	var roots []*clause
	for _, r := range requests {
		alternatives := control.Clause{r.relation}
		c := s.choice(alternatives, r.scope, true)
		c.text = "the manifest has " + r.relation.String()
		if len(c.options) == 0 {
			return nil, errors.New(c.text + s.whyMissing(alternatives, r.scope))
		}
		c.literals = c.options
		s.addChoice(c)
		roots = append(roots, c)
	}
	if err := s.run(); err != nil {
		return nil, err
	}

	// Later choices can make an earlier one superfluous. Only keep what is needed.
	result := &selection{depends: map[*Package][]*Package{}}
	installed := map[*Package]bool{}
	visited := map[*variable]bool{}
	warn := func(v *variable) {
		if !slices.Contains(result.warnings, v.need) {
			result.warnings = append(result.warnings, v.need)
		}
	}
	var visit func(c *clause) *Package
	visit = func(c *clause) *Package {
		for _, l := range c.options {
			v := s.vars[l]
			if v.value != 1 {
				continue
			}
			if v.pkg == nil {
				warn(v)
				return nil
			}
			if !visited[v] {
				visited[v] = true
				if !installed[v.pkg] {
					installed[v.pkg] = true
					result.packages = append(result.packages, v.pkg)
				}
				for _, need := range v.needs {
					p := visit(need)
					if p != nil && p != v.pkg && !slices.Contains(result.depends[v.pkg], p) {
						result.depends[v.pkg] = append(result.depends[v.pkg], p)
					}
				}
			}
			return v.pkg
		}
		panic("the solver left a clause open")
	}
	for i, c := range roots {
		p := visit(c)
		if !slices.Contains(result.roots, p) {
			result.roots = append(result.roots, p)
		}
		if best := s.vars[c.options[0]].pkg; best != p && best.Name == p.Name {
			result.warnings = append(result.warnings, fmt.Sprintf("%s uses %s, because the dependencies of %s cannot be met", requests[i].relation, p, best))
		}
	}
	for _, c := range s.clauses {
		if len(c.options) > 0 || len(c.literals) != 3 {
			continue
		}
		if slack := s.vars[c.literals[2].variable()]; slack.need != "" && slack.value == 1 &&
			installed[s.vars[c.literals[0].variable()].pkg] && installed[s.vars[c.literals[1].variable()].pkg] {
			warn(slack)
		}
	}
	byID := func(list []*Package) {
		sort.Slice(list, func(i, j int) bool { return list[i].ID() < list[j].ID() })
	}
	byID(result.packages)
	byID(result.roots)
	for _, list := range result.depends {
		byID(list)
	}
	return result, nil
}

// solve finds the packages to install. It only ignores a problem if the options
// allow that, and there is no solution without it.
func solve(ix *Index, arch string, requests []rootRequest, strict, allowConflicts bool) (*selection, error) {
	result, first := solveOnce(ix, arch, requests, false, false)
	if first == nil {
		return result, nil
	}
	var u *unsolvable
	if !errors.As(first, &u) {
		return nil, first
	}
	for _, relaxed := range [][2]bool{{true, false}, {false, true}, {true, true}} {
		if relaxed[0] && strict || relaxed[1] && !allowConflicts {
			continue
		}
		result, err := solveOnce(ix, arch, requests, relaxed[0], relaxed[1])
		if err == nil {
			return result, nil
		}
		if !errors.As(err, &u) {
			return nil, err
		}
	}
	return nil, first
}
