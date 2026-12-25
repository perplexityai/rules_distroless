package apt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/lock"
)

// Lock downloads the indices of a manifest and returns its lockfile. data is the
// content of the manifest.
func (r *Resolver) Lock(ctx context.Context, m *Manifest, data []byte) (*lock.Lockfile, error) {
	ix, sources, err := r.Load(ctx, m)
	if err != nil {
		return nil, err
	}
	l, err := Resolve(ix, m, r.Warn)
	if err != nil {
		return nil, err
	}
	l.Sources = sources
	sum := sha256.Sum256(data)
	l.ManifestSHA256 = hex.EncodeToString(sum[:])
	return l, nil
}

// Resolve solves the dependencies of a manifest.
func Resolve(ix *Index, m *Manifest, warn func(string)) (*lock.Lockfile, error) {
	requests, err := expandRequests(ix, m)
	if err != nil {
		return nil, err
	}
	l := &lock.Lockfile{
		Version:   lock.Version,
		Kind:      lock.Kind,
		MergedUsr: m.MergedUsr,
		Requested: map[string][]string{},
		Packages:  map[string]*lock.Package{},
	}
	for _, layer := range m.Layers {
		l.Layers = append(l.Layers, lock.Layer{Name: layer.Name, Packages: map[string][]string{}})
	}
	used := make([]bool, len(m.Overrides))
	usedLayers := map[string]bool{}
	strict := m.StrictDependencies == nil || *m.StrictDependencies
	for _, arch := range ix.archs {
		if len(requests[arch]) == 0 {
			continue
		}
		s, err := solve(ix, arch, requests[arch], strict, m.AllowConflicts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", arch, err)
		}
		for _, w := range s.warnings {
			warn(arch + ": " + w)
		}
		for _, p := range s.packages {
			lp, err := lockPackage(p, s.depends[p])
			if err != nil {
				return nil, err
			}
			if err := applyOverrides(m.Overrides, used, lp); err != nil {
				return nil, err
			}
			l.Packages[p.ID()] = lp
		}
		l.Requested[arch] = ids(s.roots)
		assignLayers(l, m, arch, s, usedLayers)
	}
	for i, o := range m.Overrides {
		if !used[i] && !o.Optional {
			return nil, fmt.Errorf("the override of %s %s is not used, because %s", o.Package, o.Version, whyUnused(l, o))
		}
	}
	for _, layer := range m.Layers {
		for _, name := range layer.Packages {
			if !usedLayers[name] {
				return nil, fmt.Errorf("the layer %s has the package %s, which is not installed", layer.Name, name)
			}
		}
	}
	return l, nil
}

func ids(packages []*Package) []string {
	result := make([]string, 0, len(packages))
	for _, p := range packages {
		result = append(result, p.ID())
	}
	return result
}

// expandRequests returns the requests for each architecture.
func expandRequests(ix *Index, m *Manifest) (map[string][]rootRequest, error) {
	result := map[string][]rootRequest{}
	scopes := map[string]*scope{}
	for _, r := range m.Packages {
		if err := ix.checkSuites(r.Suites); err != nil {
			return nil, fmt.Errorf("package %s: %w", r.Name, err)
		}
		suites := slices.Clone(r.Suites)
		slices.Sort(suites)
		suites = slices.Compact(suites)
		transitive := r.IncludeTransitive == nil || *r.IncludeTransitive
		key := fmt.Sprint(transitive, suites)
		sc := scopes[key]
		if sc == nil {
			sc = &scope{suites: suites, transitive: transitive}
			scopes[key] = sc
		}

		relation := r.relation
		relation.Qualifier = ""
		archs := r.Architectures
		for _, arch := range archs {
			if !slices.Contains(ix.archs, arch) {
				return nil, fmt.Errorf("package %s: no source has the architecture %s", r.Name, arch)
			}
		}
		if len(archs) == 0 {
			for _, arch := range ix.archs {
				if slices.ContainsFunc(ix.candidates(arch, relation), sc.allows) {
					archs = append(archs, arch)
				}
			}
		}
		if len(archs) == 0 {
			return nil, missingPackage(ix, relation, r)
		}
		for _, arch := range archs {
			if relation.AppliesTo(arch) {
				result[arch] = append(result[arch], rootRequest{relation, sc})
			}
		}
	}
	return result, nil
}

func missingPackage(ix *Index, relation control.Relation, r Request) error {
	where := "any suite"
	if len(r.Suites) > 0 {
		where = "the suites " + strings.Join(r.Suites, ", ")
	}
	var have []string
	for _, arch := range ix.archs {
		for _, p := range ix.byName[nameKey{arch, relation.Name}] {
			if text := p.String(); !slices.Contains(have, text) {
				have = append(have, text)
			}
		}
	}
	if len(have) > 0 {
		return fmt.Errorf("unable to locate package %s in %s; available: %s", relation, where, strings.Join(have, ", "))
	}
	return fmt.Errorf("unable to locate package %s in %s", relation, where)
}

func lockPackage(p *Package, depends []*Package) (*lock.Package, error) {
	s, err := p.stanza()
	if err != nil {
		return nil, err
	}
	d, err := p.download(s)
	if err != nil {
		return nil, err
	}
	var installed control.Stanza
	for _, f := range s {
		if !slices.ContainsFunc(repositoryFields, func(name string) bool { return strings.EqualFold(name, f.Name) }) {
			installed = append(installed, f)
		}
	}
	lp := &lock.Package{
		Name:         p.Name,
		Version:      p.Version,
		Suite:        p.Suite,
		Architecture: p.Arch,
		SHA256:       d.sha256,
		Size:         d.size,
		Control:      installed.String(),
		DependsOn:    ids(depends),
	}
	for _, base := range p.source.URLs {
		lp.URLs = append(lp.URLs, fileURL(base, d.filename))
	}
	return lp, nil
}

func applyOverrides(overrides []Override, used []bool, p *lock.Package) error {
	for i, o := range overrides {
		if o.Package != p.Name || o.Version != p.Version || len(o.Architectures) > 0 && !slices.Contains(o.Architectures, p.Architecture) {
			continue
		}
		if p.Override {
			return fmt.Errorf("there are two overrides of %s %s for %s", p.Name, p.Version, p.Architecture)
		}
		used[i], p.Override = true, true
		if len(o.URLs) > 0 {
			p.URLs, p.SHA256, p.Size = o.URLs, o.SHA256, o.Size
		}
	}
	return nil
}

func whyUnused(l *lock.Lockfile, o Override) string {
	var versions []string
	for _, p := range l.Packages {
		if p.Name == o.Package {
			versions = append(versions, p.Version+" ("+p.Architecture+")")
		}
	}
	if len(versions) == 0 {
		return "the package is not installed"
	}
	sort.Strings(versions)
	return "the installed version is " + strings.Join(versions, ", ")
}

// assignLayers gives every package to one layer. A package that a layer lists is in
// that layer. A dependency is in the first layer that needs it.
func assignLayers(l *lock.Lockfile, m *Manifest, arch string, s *selection, used map[string]bool) {
	byName := map[string]*Package{}
	for _, p := range s.packages {
		byName[p.Name] = p
	}
	owner := map[*Package]int{}
	for i, layer := range m.Layers {
		for _, name := range layer.Packages {
			if p := byName[name]; p != nil {
				used[name] = true
				owner[p] = i
			}
		}
	}
	for i, layer := range m.Layers {
		visited := map[*Package]bool{}
		var visit func(p *Package)
		visit = func(p *Package) {
			if visited[p] {
				return
			}
			visited[p] = true
			if o, ok := owner[p]; ok && o != i {
				return // Its layer has its dependencies too.
			}
			owner[p] = i
			for _, d := range s.depends[p] {
				visit(d)
			}
		}
		for _, name := range layer.Packages {
			if p := byName[name]; p != nil {
				visit(p)
			}
		}
	}
	var rest []string
	for _, p := range s.packages {
		if i, ok := owner[p]; ok {
			l.Layers[i].Packages[arch] = append(l.Layers[i].Packages[arch], p.ID())
		} else {
			rest = append(rest, p.ID())
		}
	}
	if len(rest) == 0 {
		return
	}
	i := slices.IndexFunc(l.Layers, func(layer lock.Layer) bool { return layer.Name == lock.DefaultLayer })
	if i < 0 {
		i = len(l.Layers)
		l.Layers = append(l.Layers, lock.Layer{Name: lock.DefaultLayer, Packages: map[string][]string{}})
	}
	list := append(l.Layers[i].Packages[arch], rest...)
	sort.Strings(list)
	l.Layers[i].Packages[arch] = list
}
