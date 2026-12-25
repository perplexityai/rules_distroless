package rootfs

import (
	"archive/tar"
	"fmt"
	"maps"
	"path"
	"runtime"
	"slices"
	"sort"
	"strings"

	"golang.org/x/sync/errgroup"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/glob"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// Input is a Debian package, or a tar archive with any compression.
type Input struct {
	Path string `json:"path"`
	// Name identifies the input in messages and in the layer order. It defaults to
	// the name of the package, or of the file.
	Name string `json:"name,omitempty"`
	// Package is the ID of the package in the lockfile that a data archive belongs to.
	Package string `json:"package,omitempty"`
	// StripPrefix selects a directory of the input as its root. It overrides that of
	// the options.
	StripPrefix string `json:"strip_prefix,omitempty"`
}

// LockLookup finds a package in a lockfile, by its ID or by the fields of its
// control file. It returns the control file, and the SHA256 of the package or "".
type LockLookup func(id, name, version, arch string) (control, sha256 string, err error)

// Options control how the inputs are merged.
type Options struct {
	MergedUsr   bool
	StripPrefix string
	Include     glob.Set // If it is not empty, only these paths and their parents are kept.
	Exclude     glob.Set
	// LastWins lets later inputs replace the files of earlier ones.
	LastWins bool
	// AllowOverwrite has the paths that later inputs can replace.
	AllowOverwrite glob.Set
	// LayerOrder has names of inputs. Each one can replace files of those before it.
	LayerOrder []string
	Parents    bool // Whether to add missing parent directories.
	Lock       LockLookup
}

// Tree is the result of a merge.
type Tree struct {
	Entries []*layer.Entry
	owners  []*owner
	parents bool
}

// Merge reads the inputs and merges them in order.
func Merge(store *layer.Store, inputs []Input, opts Options) (*Tree, error) {
	owners := make([]*owner, len(inputs))
	loaded := make([][]*entry, len(inputs))
	var group errgroup.Group
	group.SetLimit(runtime.GOMAXPROCS(0))
	for i, in := range inputs {
		group.Go(func() error {
			o, entries, err := load(store, in, opts.Lock)
			if err != nil {
				return err
			}
			if prefix := layer.Clean(cmpOr(in.StripPrefix, opts.StripPrefix)); prefix != "" {
				if entries = stripPrefix(entries, prefix); len(entries) == 0 {
					return fmt.Errorf("%s has nothing below the prefix %q", in.Path, prefix)
				}
			}
			owners[i], loaded[i] = o, entries
			return nil
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}

	aliases := map[string]bool{}
	var all []*entry
	for _, entries := range loaded {
		if opts.MergedUsr {
			var err error
			if entries, err = mergeUsr(entries, aliases); err != nil {
				return nil, err
			}
		}
		all = append(all, entries...)
	}
	if err := followSymlinks(all); err != nil {
		return nil, err
	}

	m := &merger{opts: opts, tree: map[string]*entry{}, order: map[string]int{}}
	for i, name := range opts.LayerOrder {
		if _, ok := m.order[name]; ok {
			return nil, fmt.Errorf("the layer order names %q twice", name)
		}
		if !slices.ContainsFunc(owners, func(o *owner) bool { return o.name == name }) {
			return nil, fmt.Errorf("the layer order names %q, which is not an input", name)
		}
		m.order[name] = i
	}
	for i, e := range all {
		e.seq = i
		if m.keep(e.Path) {
			m.add(e)
		}
	}
	if opts.MergedUsr {
		m.addAliases(aliases, len(all))
	}
	m.checkParents()
	if len(m.conflicts) > 0 {
		return nil, m.conflictError()
	}

	t := &Tree{owners: owners}
	needed := map[string]bool{}
	if len(opts.Include) > 0 {
		for p := range m.tree {
			if !opts.Include.MatchTree(p) {
				continue
			}
			for dir := p; dir != "."; dir = path.Dir(dir) {
				needed[dir] = true
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(m.tree)) {
		if len(opts.Include) == 0 || needed[p] {
			t.Entries = append(t.Entries, &m.tree[p].Entry)
		}
	}
	t.parents = opts.Parents
	if t.parents {
		t.Entries = layer.WithParents(t.Entries)
	}
	return t, nil
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func stripPrefix(entries []*entry, prefix string) []*entry {
	var result []*entry
	for _, e := range entries {
		if rest, ok := strings.CutPrefix(e.Path, prefix+"/"); ok {
			e.Path = rest
			result = append(result, e)
		}
	}
	return result
}

// followSymlinks moves entries that are below a symlink to the directory that the
// symlink points to, like dpkg does when it unpacks the packages one by one.
func followSymlinks(entries []*entry) error {
	links := map[string]string{}
	for _, e := range entries {
		if e.Type == tar.TypeSymlink {
			links[e.Path] = e.Link
		} else if !e.IsDir() {
			delete(links, e.Path)
		}
	}
	if len(links) == 0 {
		return nil
	}

	dirs := map[string]bool{"": true}
	for _, e := range entries {
		p := e.Path
		if !e.IsDir() {
			p = layer.Clean(path.Dir("/" + p))
		}
		for ; !dirs[p]; p = layer.Clean(path.Dir("/" + p)) {
			dirs[p] = true
		}
	}

	resolved := map[string]string{"": ""}
	// resolve returns the real path of a directory.
	var resolve func(p string, depth int) (string, error)
	resolve = func(p string, depth int) (string, error) {
		if r, ok := resolved[p]; ok {
			return r, nil
		}
		if depth > 40 {
			return "", fmt.Errorf("too many levels of symlinks at %s", p)
		}
		dir, err := resolve(layer.Clean(path.Dir("/"+p)), depth)
		if err != nil {
			return "", err
		}
		r := layer.Clean(dir + "/" + path.Base(p))
		if link, ok := links[r]; ok {
			target, err := resolve(linkTarget(r, link), depth+1)
			if err != nil {
				return "", err
			}
			// A symlink without a directory behind it is a conflict instead.
			if _, isLink := links[target]; dirs[target] && !isLink {
				r = target
			}
		}
		resolved[p] = r
		return r, nil
	}
	for _, e := range entries {
		var err error
		if e.IsDir() {
			e.Path, err = resolve(e.Path, 0)
		} else {
			var dir string
			dir, err = resolve(layer.Clean(path.Dir("/"+e.Path)), 0)
			e.Path = layer.Clean(dir + "/" + path.Base(e.Path))
		}
		if err != nil {
			return fmt.Errorf("%s: %s: %w", e.owner.name, e.raw, err)
		}
	}
	return nil
}

type conflict struct {
	path   string
	a, b   *entry
	reason string
}

type merger struct {
	opts      Options
	tree      map[string]*entry
	order     map[string]int
	conflicts []conflict
}

// keep applies the filters. Parents of included paths are not known yet, so the
// directories that are not needed get removed at the end.
func (m *merger) keep(p string) bool {
	return !m.opts.Exclude.MatchTree(p)
}

func (m *merger) add(e *entry) {
	old := m.tree[e.Path]
	if old == nil {
		m.tree[e.Path] = e
		return
	}
	// The last occurrence sets the metadata of a directory. In the same archive,
	// it replaces the file.
	if old.IsDir() && e.IsDir() || old.owner == e.owner && old.raw == e.raw {
		m.tree[e.Path] = e
		return
	}
	reason := difference(&old.Entry, &e.Entry)
	if reason == "" {
		return
	}
	switch m.winner(old, e) {
	case e:
		m.tree[e.Path] = e
	case nil:
		// Files that no filter keeps cannot conflict.
		if len(m.opts.Include) == 0 || m.opts.Include.MatchTree(e.Path) {
			m.conflicts = append(m.conflicts, conflict{e.Path, old, e, reason})
		}
	}
}

// winner decides which of two entries is kept, where e comes later. It returns nil
// if nothing allows one to replace the other.
func (m *merger) winner(old, e *entry) *entry {
	if a, ok := m.order[old.owner.name]; ok {
		if b, ok := m.order[e.owner.name]; ok && a != b {
			if a > b {
				return old
			}
			return e
		}
	}
	if m.opts.AllowOverwrite.Match(e.Path) || m.opts.LastWins {
		return e
	}
	// https://www.debian.org/doc/debian-policy/ch-relationships.html#overwriting-files-and-replacing-packages-replaces
	oldReplaces, newReplaces := old.owner.replacesPackage(e.owner), e.owner.replacesPackage(old.owner)
	switch {
	case newReplaces && !oldReplaces:
		return e
	case oldReplaces && !newReplaces:
		return old
	}
	return nil
}

func (o *owner) replacesPackage(other *owner) bool {
	if o.pkg == "" || other.pkg == "" {
		return false
	}
	for _, clause := range o.replaces {
		for _, r := range clause {
			if r.Name == other.pkg && r.Constraint.Allows(other.version) {
				return true
			}
		}
	}
	return false
}

// difference describes why two entries are not the same, or returns "".
func difference(a, b *layer.Entry) string {
	switch {
	case a.Type != b.Type:
		return typeName(a.Type) + " and " + typeName(b.Type)
	case a.Type == tar.TypeSymlink:
		if a.Link != b.Link {
			return fmt.Sprintf("symlinks to %s and %s", a.Link, b.Link)
		}
		return ""
	case a.Type == tar.TypeReg && a.Body.SHA256 != b.Body.SHA256:
		return "different content"
	case a.Mode != b.Mode:
		return fmt.Sprintf("modes %04o and %04o", a.Mode, b.Mode)
	case a.UID != b.UID || a.GID != b.GID:
		return fmt.Sprintf("owners %d:%d and %d:%d", a.UID, a.GID, b.UID, b.GID)
	case a.Major != b.Major || a.Minor != b.Minor:
		return "different devices"
	case !maps.Equal(a.PAXRecords, b.PAXRecords):
		return "different extended attributes"
	}
	return ""
}

func typeName(t byte) string {
	switch t {
	case tar.TypeReg:
		return "file"
	case tar.TypeDir:
		return "directory"
	case tar.TypeSymlink:
		return "symlink"
	}
	return "special file"
}

func (m *merger) addAliases(seen map[string]bool, seq int) {
	system := &owner{name: "the merged /usr"}
	for _, name := range slices.Sorted(maps.Keys(usrMergeAliases)) {
		target := "usr/" + name
		if !seen[name] && m.tree[target] == nil {
			continue
		}
		if !m.keep(name) || !m.keep(target) {
			continue
		}
		for _, dir := range []string{"usr", target} {
			if m.tree[dir] == nil {
				m.add(&entry{Entry: *layer.Dir(dir, 0o755), raw: dir, owner: system, seq: seq})
			}
		}
		m.add(&entry{Entry: *layer.Symlink(name, target), raw: name, owner: system, seq: seq})
	}
}

// checkParents finds files that have other entries below them. If a later input may
// replace an earlier one, only what a container runtime would show is kept.
func (m *merger) checkParents() {
	below := map[string][]*entry{}
	for p, e := range m.tree {
		for dir := path.Dir(p); dir != "."; dir = path.Dir(dir) {
			if d := m.tree[dir]; d != nil && !d.IsDir() {
				below[dir] = append(below[dir], e)
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(below)) {
		file, children := m.tree[p], below[p]
		if file == nil {
			continue // It was below a file that replaced its directory.
		}
		sort.Slice(children, func(i, j int) bool { return children[i].Path < children[j].Path })
		replaced := false
		for _, child := range children {
			if m.tree[child.Path] != child {
				continue
			}
			first, second := file, child
			if child.seq < file.seq {
				first, second = child, file
			}
			w := m.winner(first, second)
			if w == nil {
				m.conflicts = append(m.conflicts, conflict{p, file, child, typeName(file.Type) + ", but another input has " + child.Path})
				break
			}
			if w == file {
				delete(m.tree, child.Path)
			} else {
				replaced = true
			}
		}
		if replaced {
			delete(m.tree, p)
		}
	}
}

func (m *merger) conflictError() error {
	const limit = 20
	var b strings.Builder
	fmt.Fprintf(&b, "%d file conflict(s) between the inputs:\n", len(m.conflicts))
	for i, c := range m.conflicts {
		if i == limit {
			fmt.Fprintf(&b, "  ... and %d more\n", len(m.conflicts)-limit)
			break
		}
		fmt.Fprintf(&b, "  /%s: %s and %s (%s)\n", c.path, c.a.owner.name, c.b.owner.name, c.reason)
	}
	b.WriteString("To resolve them, exclude the path from an input, or choose which input wins with --allow-overwrite=<path>, --layer-order=<name>,<name> or --conflict-policy=last-wins.")
	return fmt.Errorf("%s", b.String())
}
