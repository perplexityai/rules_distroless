package apt

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/debver"
)

// Package is one version of a package, for one architecture, in one suite.
type Package struct {
	Name    string
	Version string
	Suite   string
	// Arch is the architecture that the package is installed for. Packages with
	// `Architecture: all` are in the index once for each.
	Arch string

	source   *Source
	order    int // The position of its source and suite in the manifest.
	priority string
	text     string // The stanza of the index.
}

// ID identifies the package in the lockfile.
func (p *Package) ID() string {
	return p.Suite + "/" + p.Name + ":" + p.Arch + "=" + p.Version
}

func (p *Package) String() string {
	return p.Name + " " + p.Version + " (" + p.Suite + ")"
}

type nameKey struct{ arch, name string }

type packageKey struct{ arch, name, version, suite string }

// provider is a package that provides another name.
type provider struct {
	pkg     *Package
	version string // "" if the Provides field has none.
}

// Index has the packages of all suites.
type Index struct {
	packages  map[packageKey]*Package
	byName    map[nameKey][]*Package // The newest is first.
	providers map[nameKey][]provider // The most suitable is first.
	suites    []string
	archs     []string
	sorted    bool
}

// NewIndex returns an empty index.
func NewIndex() *Index {
	return &Index{
		packages:  map[packageKey]*Package{},
		byName:    map[nameKey][]*Package{},
		providers: map[nameKey][]provider{},
	}
}

// Add parses the content of a Packages file for an architecture.
func (ix *Index) Add(source *Source, suite, arch, content string) error {
	order := slices.Index(ix.suites, suite)
	if order < 0 {
		order = len(ix.suites)
		ix.suites = append(ix.suites, suite)
	}
	if !slices.Contains(ix.archs, arch) {
		ix.archs = append(ix.archs, arch)
	}
	ix.sorted = false
	return control.Each(content, func(text string) error {
		p := &Package{Suite: suite, Arch: arch, source: source, order: order, text: text}
		var debArch, provides string
		// Parsing the other fields of packages that are not installed is a waste.
		for line := range strings.SplitSeq(text, "\n") {
			name, value, ok := strings.Cut(line, ":")
			if !ok || line[0] == ' ' || line[0] == '\t' {
				continue
			}
			var field *string
			switch {
			case strings.EqualFold(name, "Package"):
				field = &p.Name
			case strings.EqualFold(name, "Version"):
				field = &p.Version
			case strings.EqualFold(name, "Architecture"):
				field = &debArch
			case strings.EqualFold(name, "Priority"):
				field = &p.priority
			case strings.EqualFold(name, "Provides"):
				stanza, err := control.ParseStanza(text)
				if err != nil {
					return err
				}
				provides = stanza.Get("Provides")
				continue
			default:
				continue
			}
			*field = strings.TrimSpace(value)
		}
		if p.Name == "" || p.Version == "" || debArch == "" {
			return fmt.Errorf("a stanza has no Package, Version or Architecture: %.100q", text)
		}
		if debArch != arch && debArch != "all" {
			return nil
		}
		if !namePattern.MatchString(p.Name) {
			return fmt.Errorf("invalid package name %q", p.Name)
		}
		if err := debver.Validate(p.Version); err != nil {
			return fmt.Errorf("package %s: %w", p.Name, err)
		}
		key := packageKey{arch, p.Name, p.Version, suite}
		if ix.packages[key] != nil {
			return nil // The first source that has it wins.
		}
		ix.packages[key] = p
		name := nameKey{arch, p.Name}
		ix.byName[name] = append(ix.byName[name], p)
		if provides != "" {
			clauses, err := control.ParseClauses(provides)
			if err != nil {
				return fmt.Errorf("package %s: Provides: %w", p.Name, err)
			}
			for _, clause := range clauses {
				for _, r := range clause {
					name := nameKey{arch, r.Name}
					ix.providers[name] = append(ix.providers[name], provider{p, r.Constraint.Version})
				}
			}
		}
		return nil
	})
}

func priorityRank(p string) int {
	switch p {
	case "required":
		return 0
	case "important":
		return 1
	case "standard":
		return 2
	case "extra":
		return 4
	}
	return 3
}

func (ix *Index) sort() {
	if ix.sorted {
		return
	}
	for _, packages := range ix.byName {
		slices.SortStableFunc(packages, func(a, b *Package) int {
			if c := debver.Compare(b.Version, a.Version); c != 0 {
				return c
			}
			return a.order - b.order
		})
	}
	for _, providers := range ix.providers {
		slices.SortStableFunc(providers, func(a, b provider) int {
			if c := priorityRank(a.pkg.priority) - priorityRank(b.pkg.priority); c != 0 {
				return c
			}
			if c := debver.Compare(b.pkg.Version, a.pkg.Version); c != 0 {
				return c
			}
			if c := strings.Compare(a.pkg.Name, b.pkg.Name); c != 0 {
				return c
			}
			return a.pkg.order - b.pkg.order
		})
	}
	ix.sorted = true
}

// candidates returns the packages that meet a relation, with the preferred first.
func (ix *Index) candidates(arch string, r control.Relation) []*Package {
	ix.sort()
	if r.Qualifier != "" && r.Qualifier != "any" && r.Qualifier != "native" && r.Qualifier != arch {
		return nil
	}
	var result []*Package
	for _, p := range ix.byName[nameKey{arch, r.Name}] {
		if r.Constraint.Allows(p.Version) {
			result = append(result, p)
		}
	}
	for _, v := range ix.providers[nameKey{arch, r.Name}] {
		// A constraint is never met by a Provides without a version.
		// https://www.debian.org/doc/debian-policy/ch-relationships.html#virtual-packages-provides
		if r.Constraint.Op != "" && (v.version == "" || !r.Constraint.Allows(v.version)) {
			continue
		}
		if !slices.Contains(result, v.pkg) {
			result = append(result, v.pkg)
		}
	}
	return result
}

// Fields that describe the repository and not the package. The control file of an
// installed package does not have them.
var repositoryFields = []string{
	"Filename", "Size", "MD5sum", "SHA1", "SHA256", "SHA512",
	"Description-md5", "Phased-Update-Percentage", "Tag",
}

func (p *Package) stanza() (control.Stanza, error) {
	s, err := control.ParseStanza(p.text)
	if err != nil {
		return nil, fmt.Errorf("package %s: %w", p, err)
	}
	return s, nil
}

// download is where the file of a package is.
type download struct {
	filename string
	sha256   string
	size     int64
}

func (p *Package) download(s control.Stanza) (download, error) {
	d := download{filename: strings.TrimPrefix(s.Get("Filename"), "./"), sha256: strings.ToLower(s.Get("SHA256"))}
	var err error
	if d.size, err = strconv.ParseInt(s.Get("Size"), 10, 64); err != nil || d.size < 0 {
		return d, fmt.Errorf("package %s: invalid Size %q", p, s.Get("Size"))
	}
	if !sha256Pattern.MatchString(d.sha256) {
		return d, fmt.Errorf("package %s has no valid SHA256 in the index", p)
	}
	if err := checkFilename(d.filename); err != nil {
		return d, fmt.Errorf("package %s: %w", p, err)
	}
	return d, nil
}

func checkFilename(name string) error {
	if name == "" || strings.ContainsAny(name, "\\\n\r") {
		return fmt.Errorf("invalid Filename %q", name)
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("invalid Filename %q", name)
		}
	}
	return nil
}

// checkSuites returns an error for suites that no source has.
func (ix *Index) checkSuites(suites []string) error {
	for _, suite := range suites {
		if !slices.Contains(ix.suites, suite) {
			return errors.New("unknown suite " + strconv.Quote(suite) + ", the sources have " + strings.Join(ix.suites, ", "))
		}
	}
	return nil
}
