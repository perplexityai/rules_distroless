// Package rootfs merges Debian packages and tar archives into one file tree.
package rootfs

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// owner is the input that an entry comes from.
type owner struct {
	name     string // Shown in messages, and used by the layer order.
	pkg      string // The name of the package, if there is one.
	version  string
	arch     string
	control  control.Stanza
	md5sums  []byte
	replaces []control.Clause
}

type entry struct {
	layer.Entry
	raw   string // The path in the archive.
	owner *owner
	seq   int // The position in the inputs.
}

func (o *owner) setControl(text []byte) error {
	stanza, err := control.ParseStanza(string(text))
	if err != nil {
		return err
	}
	o.control = stanza
	o.pkg, o.version, o.arch = stanza.Get("Package"), stanza.Get("Version"), stanza.Get("Architecture")
	if o.pkg == "" || o.version == "" || o.arch == "" {
		return errors.New("the control file has no Package, Version or Architecture")
	}
	if strings.ContainsAny(o.pkg, "/ ") || o.pkg[0] == '.' {
		return fmt.Errorf("invalid package name %q", o.pkg)
	}
	if o.replaces, err = control.ParseClauses(stanza.Get("Replaces")); err != nil {
		return err
	}
	return nil
}

// load reads all entries of an input.
func load(store *layer.Store, in Input, lock LockLookup) (*owner, []*entry, error) {
	f, err := archive.Open(in.Path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()

	o := &owner{name: in.Name}
	if f.IsDeb {
		if err := o.setControl(f.Control.Control); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", in.Path, err)
		}
		o.md5sums = f.Control.MD5Sums
	}
	if lock != nil && (f.IsDeb || in.Package != "") {
		text, want, err := lock(in.Package, o.pkg, o.version, o.arch)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", in.Path, err)
		}
		if !f.IsDeb {
			if err := o.setControl([]byte(text)); err != nil {
				return nil, nil, fmt.Errorf("lockfile entry %s: %w", in.Package, err)
			}
		} else if want != "" {
			h := sha256.New()
			if _, err := io.Copy(h, io.NewSectionReader(f.File(), 0, 1<<62)); err != nil {
				return nil, nil, err
			}
			if got := hex.EncodeToString(h.Sum(nil)); got != want {
				return nil, nil, fmt.Errorf("%s: SHA256 is %s, but the lockfile has %s", in.Path, got, want)
			}
		}
	}
	if o.name == "" {
		if o.name = o.pkg; o.name == "" {
			o.name = path.Base(strings.ReplaceAll(in.Path, `\`, "/"))
		}
	}

	var entries []*entry
	byPath := map[string]*entry{}
	err = f.Each(func(h *tar.Header, body io.Reader) error {
		e := &entry{owner: o, raw: layer.Clean(h.Name)}
		e.Path = e.raw
		if e.raw == "" {
			return nil
		}
		node := &layer.Inode{
			Type:    h.Typeflag,
			Mode:    h.Mode & 0o7777,
			UID:     h.Uid,
			GID:     h.Gid,
			ModTime: h.ModTime.Truncate(time.Second),
		}
		for key, value := range h.PAXRecords {
			if strings.HasPrefix(key, "SCHILY.xattr.") {
				if node.PAXRecords == nil {
					node.PAXRecords = map[string]string{}
				}
				node.PAXRecords[key] = value
			}
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse:
			node.Type = tar.TypeReg
			var err error
			if node.Body, err = store.Put(body, h.Size); err != nil {
				return fmt.Errorf("%s: %w", e.raw, err)
			}
		case tar.TypeLink:
			target := byPath[layer.Clean(h.Linkname)]
			if target == nil {
				return fmt.Errorf("%s is a hard link to %s, which is not in the archive before it", e.raw, h.Linkname)
			}
			node = target.Inode
		case tar.TypeSymlink:
			node.Link, node.Mode = h.Linkname, 0o777
		case tar.TypeChar, tar.TypeBlock:
			node.Major, node.Minor = h.Devmajor, h.Devminor
		case tar.TypeDir, tar.TypeFifo:
		default:
			return fmt.Errorf("%s has the unsupported type %q", e.raw, h.Typeflag)
		}
		e.Inode = node
		byPath[e.raw] = e
		entries = append(entries, e)
		return nil
	})
	return o, entries, err
}
