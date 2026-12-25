// Package lock reads and writes the lockfile.
package lock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
)

const (
	// Version is the version of the schema.
	Version = 2
	// Kind tells the schema apart from that of the lockfiles that the Starlark
	// extension writes, which have version 2 too.
	Kind = "distroless-lock"
	// DefaultLayer has all packages that no layer of the manifest has.
	DefaultLayer = "default"
)

// Lockfile is the result of `apt-lock`.
type Lockfile struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	// ManifestSHA256 is the hash of the manifest that the lockfile is for.
	ManifestSHA256 string   `json:"manifest_sha256"`
	MergedUsr      bool     `json:"mergedusr"`
	Sources        []Source `json:"sources"`
	// Requested has the IDs of the packages in the manifest, by architecture.
	Requested map[string][]string `json:"requested"`
	Packages  map[string]*Package `json:"packages"`
	// Layers has every package exactly once for its architecture.
	Layers []Layer `json:"layers"`
}

// Source is a suite of a repository.
type Source struct {
	URLs          []string `json:"urls"`
	Suite         string   `json:"suite"`
	Components    []string `json:"components"`
	Architectures []string `json:"architectures"`
	// Indices are the verified files, if the content of the source never changes.
	Indices []File `json:"indices,omitempty"`
}

// File is a file of a source.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// Package is a package for one architecture. Its ID is suite/name:arch=version.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Suite   string `json:"suite"`
	// Architecture is the one that the package is installed for. The control
	// data can have `all` instead.
	Architecture string   `json:"architecture"`
	URLs         []string `json:"urls"`
	SHA256       string   `json:"sha256"`
	Size         int64    `json:"size,omitempty"`
	// Override is whether the manifest overrides the package.
	Override bool `json:"override,omitempty"`
	// Control is the control file, for dpkg/status.
	Control string `json:"control"`
	// DependsOn has the IDs of the direct dependencies.
	DependsOn []string `json:"depends_on"`
}

// Layer is a part of the packages.
type Layer struct {
	Name     string              `json:"name"`
	Packages map[string][]string `json:"packages"` // The IDs, by architecture.
}

// Marshal returns the canonical form of the lockfile.
func (l *Lockfile) Marshal() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // Version constraints have < and >.
	enc.SetIndent("", "  ")
	err := enc.Encode(l)
	return b.Bytes(), err
}

// Load reads a lockfile.
func Load(name string) (*Lockfile, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	l := &Lockfile{}
	if err := json.Unmarshal(data, l); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if l.Version != Version || l.Kind != Kind {
		return nil, fmt.Errorf("%s is not a lockfile of `distroless-tool apt-lock`; create it again", name)
	}
	return l, nil
}

// Lookup finds a package by its ID, or by the fields of its control file. It returns
// the control file and the SHA256 of the package.
func (l *Lockfile) Lookup(id, name, version, arch string) (control, sha256 string, err error) {
	if id != "" {
		p := l.Packages[id]
		if p == nil {
			return "", "", fmt.Errorf("the lockfile has no package %q", id)
		}
		if name != "" && (p.Name != name || p.Version != version) {
			return "", "", fmt.Errorf("the file is %s %s, but it should be %s", name, version, id)
		}
		return p.Control, p.SHA256, nil
	}
	if name == "" {
		return "", "", errors.New("the package has no name")
	}
	var found *Package
	for _, id := range slices.Sorted(maps.Keys(l.Packages)) {
		p := l.Packages[id]
		if p.Name != name || p.Version != version || arch != "all" && p.Architecture != arch {
			continue
		}
		if found != nil && found.SHA256 != p.SHA256 {
			return "", "", fmt.Errorf("the lockfile has different files for %s %s, so the input needs the ID of its package", name, version)
		}
		found = p
	}
	if found == nil {
		return "", "", fmt.Errorf("the lockfile has no package %s %s for %s", name, version, arch)
	}
	return found.Control, found.SHA256, nil
}
