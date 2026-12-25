package apt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
)

// Manifest describes the packages to lock.
type Manifest struct {
	Sources  []Source  `json:"sources" yaml:"sources"`
	Packages []Request `json:"packages" yaml:"packages"`
	Layers   []Layer   `json:"layers" yaml:"layers"`
	// Overrides replace the files of packages.
	Overrides []Override `json:"overrides" yaml:"overrides"`
	// MergedUsr is not used by the solver. The lockfile has it for the build.
	MergedUsr bool `json:"mergedusr" yaml:"mergedusr"`
	// StrictDependencies makes unmet dependencies an error, which is the default.
	StrictDependencies *bool `json:"strict_dependencies" yaml:"strict_dependencies"`
	// AllowConflicts makes Conflicts and Breaks between packages a warning.
	AllowConflicts bool `json:"allow_conflicts" yaml:"allow_conflicts"`
}

// Source is a Debian repository.
type Source struct {
	// URLs has the main server first, and then its mirrors.
	URLs          []string `json:"urls" yaml:"urls"`
	Suites        []string `json:"suites" yaml:"suites"`
	Components    []string `json:"components" yaml:"components"`
	Architectures []string `json:"architectures" yaml:"architectures"`
	// GPGKeys has paths of keyrings, relative to the manifest.
	GPGKeys       []string `json:"gpg_keys" yaml:"gpg_keys"`
	AllowUnsigned bool     `json:"allow_unsigned" yaml:"allow_unsigned"`
	// Reproducible is whether the content of the URLs never changes.
	Reproducible bool `json:"reproducible" yaml:"reproducible"`
}

// Request is a package to install.
type Request struct {
	// Name can have an architecture and a version, e.g. `bash:amd64 (>= 5)`.
	Name string `json:"name" yaml:"name"`
	// Suites are the only ones to use for the package and its dependencies.
	Suites []string `json:"suites" yaml:"suites"`
	// Architectures defaults to all that have the package.
	Architectures []string `json:"architectures" yaml:"architectures"`
	// IncludeTransitive is whether to add the dependencies, which is the default.
	IncludeTransitive *bool `json:"include_transitive" yaml:"include_transitive"`

	relation control.Relation
}

// UnmarshalJSON accepts a string as the name.
func (r *Request) UnmarshalJSON(data []byte) error {
	if json.Unmarshal(data, &r.Name) == nil {
		return nil
	}
	type plain Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode((*plain)(r))
}

// UnmarshalYAML accepts a string as the name.
func (r *Request) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		return node.Decode(&r.Name)
	}
	// node.Decode does not reject unknown fields.
	known := []string{"name", "suites", "architectures", "include_transitive"}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if key := node.Content[i]; !slices.Contains(known, key.Value) {
			return fmt.Errorf("line %d: field %s not found in package", key.Line, key.Value)
		}
	}
	type plain Request
	return node.Decode((*plain)(r))
}

// Layer is a named part of the packages.
type Layer struct {
	Name     string   `json:"name" yaml:"name"`
	Packages []string `json:"packages" yaml:"packages"`
}

// Override replaces the file of one version of a package.
type Override struct {
	Package string `json:"package" yaml:"package"`
	Version string `json:"version" yaml:"version"`
	// Architectures defaults to all.
	Architectures []string `json:"architectures" yaml:"architectures"`
	// URLs and SHA256 are the new file. Without them, the lockfile only marks the
	// package, so that the build can replace it.
	URLs   []string `json:"urls" yaml:"urls"`
	SHA256 string   `json:"sha256" yaml:"sha256"`
	Size   int64    `json:"size" yaml:"size"`
	// Optional is whether it is fine if the package is not installed.
	Optional bool `json:"optional" yaml:"optional"`
}

// LoadManifest reads a JSON or YAML file.
func LoadManifest(name string) (*Manifest, []byte, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, nil, err
	}
	m, err := ParseManifest(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", name, err)
	}
	return m, data, nil
}

// ParseManifest parses JSON or YAML.
func ParseManifest(data []byte) (*Manifest, error) {
	m := &Manifest{}
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) && json.Valid(data) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(m); err != nil {
			return nil, err
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(m); err != nil && err != io.EOF {
			return nil, err
		}
	}
	return m, m.validate()
}

// Names become parts of URLs and IDs. A suite can have slashes, e.g. stable/updates.
var (
	namePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~_-]*$`)
	suitePattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~_-]*(/[A-Za-z0-9][A-Za-z0-9.+~_-]*)*$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func (m *Manifest) validate() error {
	if len(m.Sources) == 0 {
		return errors.New("the manifest has no sources")
	}
	if len(m.Packages) == 0 {
		return errors.New("the manifest has no packages")
	}
	for i := range m.Sources {
		if err := m.Sources[i].validate(); err != nil {
			return fmt.Errorf("source %d: %w", i+1, err)
		}
	}
	for i := range m.Packages {
		r := &m.Packages[i]
		var err error
		if r.relation, err = control.ParseRelation(r.Name); err != nil {
			return fmt.Errorf("package %q: %w", r.Name, err)
		}
		if q := r.relation.Qualifier; q != "" && q != "any" && q != "native" {
			if len(r.Architectures) > 0 {
				return fmt.Errorf("package %q has an architecture twice", r.Name)
			}
			r.Architectures = []string{q}
		}
	}
	layers := map[string]bool{}
	assigned := map[string]string{}
	for _, l := range m.Layers {
		if !namePattern.MatchString(l.Name) {
			return fmt.Errorf("invalid layer name %q", l.Name)
		}
		if layers[l.Name] {
			return fmt.Errorf("there are two layers with the name %q", l.Name)
		}
		layers[l.Name] = true
		for _, p := range l.Packages {
			if other, ok := assigned[p]; ok {
				return fmt.Errorf("package %q is in the layers %q and %q", p, other, l.Name)
			}
			assigned[p] = l.Name
		}
	}
	for _, o := range m.Overrides {
		if o.Package == "" || o.Version == "" {
			return errors.New("an override needs a package and a version")
		}
		if len(o.URLs) > 0 && !sha256Pattern.MatchString(o.SHA256) {
			return fmt.Errorf("the override of %s needs the SHA256 of its file", o.Package)
		}
		if len(o.URLs) == 0 && o.SHA256 != "" {
			return fmt.Errorf("the override of %s has a SHA256, but no URLs", o.Package)
		}
	}
	return nil
}

func (s *Source) validate() error {
	if len(s.URLs) == 0 || len(s.Suites) == 0 || len(s.Architectures) == 0 {
		return errors.New("it needs urls, suites and architectures")
	}
	for i, raw := range s.URLs {
		raw = strings.TrimRight(strings.TrimPrefix(strings.TrimSpace(raw), "mirror+"), "/")
		u, err := url.Parse(raw)
		if err != nil {
			return err
		}
		if u.Scheme != "https" && u.Scheme != "http" && u.Scheme != "file" {
			return fmt.Errorf("the URL %q does not start with https://, http:// or file://", redact(raw))
		}
		s.URLs[i] = raw
	}
	for _, suite := range s.Suites {
		if !suitePattern.MatchString(suite) {
			return fmt.Errorf("invalid suite %q; flat repositories are not supported", suite)
		}
	}
	if len(s.Components) == 0 {
		return errors.New("it needs components; flat repositories are not supported")
	}
	for _, component := range s.Components {
		if !suitePattern.MatchString(component) {
			return fmt.Errorf("invalid component %q", component)
		}
	}
	for _, arch := range s.Architectures {
		if !namePattern.MatchString(arch) || arch == "all" || arch == "any" {
			return fmt.Errorf("invalid architecture %q", arch)
		}
	}
	if len(s.GPGKeys) == 0 && !s.AllowUnsigned {
		return fmt.Errorf("%s has no gpg_keys, but signature verification is required by default. Add the keys of the repository, or set allow_unsigned to true", redact(s.URLs[0]))
	}
	return nil
}

// immutable returns whether the content of the source never changes.
func (s *Source) immutable() bool {
	if s.Reproducible {
		return true
	}
	for _, raw := range s.URLs {
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		switch u.Hostname() {
		case "snapshot.debian.org", "snapshot-cloudflare.debian.org", "snapshot.ubuntu.com":
		default:
			return false
		}
	}
	return true
}
