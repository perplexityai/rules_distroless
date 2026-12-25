package rootfs

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// StatusFormat is the format of the list of installed packages.
type StatusFormat string

// The formats that dpkg and scanners know.
const (
	// StatusFile is a single file, /var/lib/dpkg/status.
	StatusFile StatusFormat = "status"
	// StatusDir is a file for every package, in /var/lib/dpkg/status.d.
	StatusDir StatusFormat = "status.d"
)

// AddControl adds a control archive whose data is not part of the tree.
func (t *Tree) AddControl(name string) error {
	c, err := archive.OpenControl(name)
	if err != nil {
		return err
	}
	o := &owner{name: name, md5sums: c.MD5Sums}
	if err := o.setControl(c.Control); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	t.owners = append(t.owners, o)
	return nil
}

// Status returns the entries that list the installed packages.
func (t *Tree) Status(format StatusFormat) ([]*layer.Entry, error) {
	var packages []*owner
	seen := map[string]*owner{}
	for _, o := range t.owners {
		if o.pkg == "" {
			continue
		}
		key := o.pkg + ":" + o.arch
		if format == StatusDir {
			key = o.pkg
		}
		if old := seen[key]; old != nil {
			if old.version != o.version || old.arch != o.arch {
				return nil, fmt.Errorf("package %s is installed twice, as %s (%s) and %s (%s)", o.pkg, old.version, old.arch, o.version, o.arch)
			}
			continue
		}
		seen[key] = o
		packages = append(packages, o)
	}
	sort.Slice(packages, func(i, j int) bool {
		a, b := packages[i], packages[j]
		if a.pkg != b.pkg {
			return a.pkg < b.pkg
		}
		return a.arch < b.arch
	})

	switch format {
	case StatusFile:
		var b strings.Builder
		for _, o := range packages {
			b.WriteString(installed(o.control).String())
			b.WriteByte('\n')
		}
		return []*layer.Entry{layer.File("var/lib/dpkg/status", 0o644, []byte(b.String()))}, nil
	case StatusDir:
		var entries []*layer.Entry
		for _, o := range packages {
			name := "var/lib/dpkg/status.d/" + o.pkg
			entries = append(entries, layer.File(name, 0o644, []byte(o.control.String())))
			if o.md5sums != nil {
				entries = append(entries, layer.File(name+".md5sums", 0o644, o.md5sums))
			}
		}
		return entries, nil
	}
	return nil, errors.New("unknown status format " + string(format))
}

// installed adds the Status field after the name of the package.
func installed(s control.Stanza) control.Stanza {
	var result control.Stanza
	for _, f := range s {
		if strings.EqualFold(f.Name, "Status") {
			continue
		}
		result = append(result, f)
		if strings.EqualFold(f.Name, "Package") {
			result = append(result, control.Field{Name: "Status", Value: "install ok installed"})
		}
	}
	return result
}

// AddStatus adds the list of installed packages to the tree itself.
func (t *Tree) AddStatus(format StatusFormat) error {
	entries, err := t.Status(format)
	if err != nil {
		return err
	}
	paths := map[string]bool{}
	for _, e := range t.Entries {
		paths[e.Path] = true
	}
	for _, e := range entries {
		if paths[e.Path] {
			return fmt.Errorf("an input already has /%s", e.Path)
		}
	}
	t.Entries = append(t.Entries, entries...)
	if t.parents {
		t.Entries = layer.WithParents(t.Entries)
	}
	return nil
}
