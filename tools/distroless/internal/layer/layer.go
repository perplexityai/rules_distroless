package layer

import (
	"archive/tar"
	"bufio"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
)

// Inode is the content and metadata of a file. Hard links share one.
type Inode struct {
	Type       byte // A type flag of archive/tar, but never TypeLink.
	Mode       int64
	UID, GID   int
	ModTime    time.Time
	Link       string // The target of a symlink.
	Body       *Blob  // Only for regular files.
	Major      int64
	Minor      int64
	PAXRecords map[string]string // Extended attributes.
}

// Entry is a file in the tree.
type Entry struct {
	Path string // Has no leading or trailing slash.
	*Inode
}

// IsDir returns whether the entry is a directory.
func (e *Entry) IsDir() bool { return e.Type == tar.TypeDir }

// Clean normalizes the path of an archive member. The root directory is "".
func Clean(name string) string { return strings.TrimPrefix(path.Clean("/"+name), "/") }

// Dir makes a directory entry, owned by root.
func Dir(name string, mode int64) *Entry {
	return &Entry{Clean(name), &Inode{Type: tar.TypeDir, Mode: mode}}
}

// File makes a file entry, owned by root.
func File(name string, mode int64, data []byte) *Entry {
	return &Entry{Clean(name), &Inode{Type: tar.TypeReg, Mode: mode, Body: NewBlob(data)}}
}

// Symlink makes a symlink entry, owned by root.
func Symlink(name, target string) *Entry {
	return &Entry{Clean(name), &Inode{Type: tar.TypeSymlink, Mode: 0o777, Link: target}}
}

// WithParents adds the directories above the entries that are missing.
func WithParents(entries []*Entry) []*Entry {
	seen := map[string]bool{"": true}
	for _, e := range entries {
		seen[e.Path] = true
	}
	result := entries
	for _, e := range entries {
		for dir := parent(e.Path); !seen[dir]; dir = parent(dir) {
			seen[dir] = true
			result = append(result, Dir(dir, 0o755))
		}
	}
	return result
}

func parent(p string) string {
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}

// Options control how a layer is written.
type Options struct {
	Compression archive.Compression
	// ModTime replaces the time of every entry, unless it is nil.
	ModTime *time.Time
}

// ParseTime parses the value of --mtime: seconds since 1970, or `preserve`.
func ParseTime(s string) (*time.Time, error) {
	if s == "preserve" {
		return nil, nil
	}
	// The rules have always accepted a fraction, e.g. 0.0, but tar has none.
	whole, fraction, _ := strings.Cut(s, ".")
	seconds, err := strconv.ParseInt(whole, 10, 64)
	if err != nil || seconds < 0 || strings.Trim(fraction, "0123456789") != "" {
		return nil, fmt.Errorf("invalid time %q, expected seconds since 1970 or preserve", s)
	}
	t := time.Unix(seconds, 0).UTC()
	return &t, nil
}

// Write writes the entries to a tar archive, sorted by path. Paths must be unique.
func Write(w io.Writer, entries []*Entry, opts Options) error {
	cw, err := archive.NewWriter(w, opts.Compression)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(cw)

	sorted := append([]*Entry(nil), entries...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Path < sorted[j].Path })

	// The first path of an inode has its content, whichever had it in the input.
	written := map[*Inode]string{}
	for i, e := range sorted {
		if e.Path == "" {
			continue // Every image has a root directory.
		}
		if i > 0 && sorted[i-1].Path == e.Path {
			return fmt.Errorf("internal error: duplicate path %s", e.Path)
		}
		h := &tar.Header{
			Typeflag:   e.Type,
			Name:       "./" + e.Path,
			Linkname:   e.Link,
			Mode:       e.Mode & 0o7777,
			Uid:        e.UID,
			Gid:        e.GID,
			ModTime:    e.ModTime,
			Devmajor:   e.Major,
			Devminor:   e.Minor,
			PAXRecords: e.PAXRecords,
		}
		if opts.ModTime != nil {
			h.ModTime = *opts.ModTime
		}
		if e.IsDir() {
			h.Name += "/"
		}
		var body io.Reader
		if first, ok := written[e.Inode]; ok && e.Type == tar.TypeReg {
			h.Typeflag, h.Linkname, h.PAXRecords = tar.TypeLink, "./"+first, nil
		} else {
			written[e.Inode] = e.Path
			if e.Body != nil {
				h.Size, body = e.Body.Size, e.Body.Open()
			}
		}
		if err := tw.WriteHeader(h); err != nil {
			return fmt.Errorf("%s: %w", e.Path, err)
		}
		if body != nil {
			if _, err := io.Copy(tw, body); err != nil {
				return fmt.Errorf("%s: %w", e.Path, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return cw.Close()
}

// WriteFile writes the entries to a file.
func WriteFile(name string, entries []*Entry, opts Options) error {
	return CreateFile(name, func(w io.Writer) error { return Write(w, entries, opts) })
}

// CreateFile replaces a file with what fn writes, but only if fn succeeds.
func CreateFile(name string, fn func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(name), ".distroless-tool-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	bw := bufio.NewWriterSize(f, 1<<20)
	if err = fn(bw); err != nil {
		return err
	}
	if err = bw.Flush(); err != nil {
		return err
	}
	if err = f.Chmod(0o644); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), name)
}
