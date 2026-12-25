// Package locale makes a layer with locales.
package locale

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

const dir = "usr/lib/locale/"

// normalize returns the name of the directory of a locale. For example, C.UTF-8 is
// in C.utf8.
func normalize(name string) string {
	base, modifier, hasModifier := strings.Cut(name, "@")
	if lang, charset, ok := strings.Cut(base, "."); ok {
		charset = strings.NewReplacer("-", "", "_", "").Replace(strings.ToLower(charset))
		base = lang + "." + charset
	}
	if hasModifier {
		base += "@" + modifier
	}
	return base
}

// Extract returns the entries of locales in a package, such as libc-bin or
// locales-all, or in its data archive.
func Extract(store *layer.Store, name string, locales []string) ([]*layer.Entry, error) {
	if len(locales) == 0 {
		return nil, errors.New("no locales")
	}
	for _, l := range locales {
		if l == "" || strings.ContainsAny(l, `/\`) || strings.HasPrefix(l, ".") {
			return nil, fmt.Errorf("invalid locale %q", l)
		}
	}
	f, err := archive.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	nodes := map[string]*layer.Entry{}
	dirs := map[string]*layer.Entry{}
	wanted := map[string]bool{}
	matched := map[string]string{} // From the normalized to the real name.
	var available []string
	err = f.Each(func(h *tar.Header, r io.Reader) error {
		p := layer.Clean(h.Name)
		if h.Typeflag == tar.TypeDir {
			dirs[p] = &layer.Entry{Path: p, Inode: &layer.Inode{Type: tar.TypeDir, Mode: h.Mode & 0o7777, UID: h.Uid, GID: h.Gid, ModTime: h.ModTime}}
		}
		rest, isLocale := strings.CutPrefix(p, dir)
		if isLocale {
			locale, _, _ := strings.Cut(rest, "/")
			if !slices.Contains(available, locale) {
				available = append(available, locale)
			}
			// Old versions of Debian have C.UTF-8, and new ones have C.utf8.
			key := normalize(locale)
			wanted[p] = slices.ContainsFunc(locales, func(l string) bool { return normalize(l) == key })
			if wanted[p] {
				matched[key] = locale
			}
		} else if !strings.HasPrefix(p, "usr/share/doc/") || !strings.HasSuffix(p, "/copyright") {
			return nil
		} else {
			wanted[p] = true
		}
		if h.Typeflag == tar.TypeDir {
			return nil
		}
		e := &layer.Entry{Path: p, Inode: &layer.Inode{Type: h.Typeflag, Mode: h.Mode & 0o7777, UID: h.Uid, GID: h.Gid, ModTime: h.ModTime, Link: h.Linkname}}
		switch h.Typeflag {
		case tar.TypeReg:
			var err error
			if e.Body, err = store.Put(r, h.Size); err != nil {
				return err
			}
		case tar.TypeSymlink:
			e.Mode = 0o777
		case tar.TypeLink:
			// Locales share files, and the first one may not be in the output. That is
			// why nodes has the files of all locales.
			target := nodes[layer.Clean(h.Linkname)]
			if target == nil {
				return fmt.Errorf("%s is a hard link to %s, which is not in the archive before it", p, h.Linkname)
			}
			e.Inode = target.Inode
		default:
			return fmt.Errorf("%s has the unsupported type %q", p, h.Typeflag)
		}
		nodes[p] = e
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for _, l := range locales {
		if matched[normalize(l)] == "" {
			slices.Sort(available)
			have := "it has none"
			if len(available) > 0 {
				have = "it has " + strings.Join(available, ", ")
			}
			return nil, fmt.Errorf("%s does not have the locale %q; %s", name, l, have)
		}
	}

	entries := make([]*layer.Entry, 0, len(nodes))
	for p, e := range nodes {
		if wanted[p] {
			entries = append(entries, e)
		}
	}
	entries = layer.WithParents(entries)
	// Keep the metadata of the directories, including empty ones.
	have := map[string]bool{}
	for i, e := range entries {
		have[e.Path] = true
		if d := dirs[e.Path]; d != nil {
			entries[i] = d
		}
	}
	for p, d := range dirs {
		for _, l := range matched {
			if (p == dir+l || strings.HasPrefix(p, dir+l+"/")) && !have[p] {
				entries = append(entries, d)
			}
		}
	}
	return entries, nil
}
