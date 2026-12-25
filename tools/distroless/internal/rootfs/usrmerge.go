package rootfs

import (
	"archive/tar"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// On a system with a merged /usr, these are symlinks to directories in /usr.
// https://wiki.debian.org/UsrMerge
var usrMergeAliases = map[string]bool{
	"bin":    true,
	"lib":    true,
	"lib32":  true,
	"lib64":  true,
	"libx32": true,
	"sbin":   true,
}

// mergedPath returns where a path is after the merge.
func mergedPath(p string) string {
	if first, _, _ := strings.Cut(p, "/"); usrMergeAliases[first] {
		return "usr/" + p
	}
	return p
}

// linkTarget returns the path that a symlink points to, without following others.
func linkTarget(linkPath, target string) string {
	if strings.HasPrefix(target, "/") {
		return layer.Clean(target)
	}
	return layer.Clean(path.Dir("/"+linkPath) + "/" + target)
}

// mergeUsr moves the entries of one input to /usr. It adds the aliases that the
// input has to seen.
func mergeUsr(entries []*entry, seen map[string]bool) ([]*entry, error) {
	var result []*entry
	for _, e := range entries {
		if usrMergeAliases[e.Path] {
			seen[e.Path] = true
			if e.Type == tar.TypeSymlink {
				if to := linkTarget(e.Path, e.Link); to != "usr/"+e.Path {
					return nil, fmt.Errorf("%s: cannot merge /usr, because /%s is a symlink to %s", e.owner.name, e.Path, e.Link)
				}
				continue // The merge adds this symlink itself.
			}
			if !e.IsDir() {
				return nil, fmt.Errorf("%s: cannot merge /usr, because /%s is not a directory", e.owner.name, e.Path)
			}
		} else if first, _, _ := strings.Cut(e.Path, "/"); usrMergeAliases[first] {
			seen[first] = true
		}

		moved := mergedPath(e.Path)
		if e.Type == tar.TypeSymlink {
			target := linkTarget(e.Path, e.Link)
			// For example, /usr/bin/tool can be a symlink to /bin/tool. These are
			// the same file now, so only the file is left.
			if mergedPath(target) == moved {
				continue
			}
			// The directory of the symlink is one level deeper now.
			if moved != e.Path && !strings.HasPrefix(e.Link, "/") && linkTarget(moved, e.Link) != mergedPath(target) {
				relative, err := filepath.Rel("/"+path.Dir(moved), "/"+mergedPath(target))
				if err != nil {
					return nil, err
				}
				node := *e.Inode
				node.Link = filepath.ToSlash(relative)
				e.Inode = &node
			}
		}
		e.Path = moved
		result = append(result, e)
	}
	return result, nil
}
