package apt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/control"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/lock"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/pgp"
)

// Resolver downloads the indices of a manifest and solves its dependencies.
type Resolver struct {
	Fetcher *Fetcher
	Now     time.Time
	// Dir is the directory that relative paths of keys start from.
	Dir string
	// Warn is called with problems that are not an error, from any goroutine.
	Warn func(string)
}

// release is the parsed Release file of a suite.
type release struct {
	files  map[string]file // By path, relative to the Release file.
	byHash bool
	// archAll is whether packages for all architectures have an index of their own.
	archAll bool
}

// release returns the Release file of a suite. If it has to be signed, it returns
// only text that a trusted key signed.
func (r *Resolver) release(ctx context.Context, src *Source, suite string, keys *pgp.Keyring) (*release, error) {
	opts := pgp.Options{Now: r.Now, AtSigning: src.immutable()}
	var problems []error
	for _, base := range src.URLs {
		dist := base + "/dists/" + suite + "/"
		text, err := r.fetchRelease(ctx, dist, keys, opts)
		if err == nil {
			var rel *release
			if rel, err = r.parseRelease(src, suite, string(text)); err == nil {
				return rel, nil
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		problems = append(problems, fmt.Errorf("%s: %w", redact(base), err))
	}
	err := errors.Join(problems...)
	if keys == nil && allNotFound(problems) {
		return nil, fmt.Errorf("suite %s has no Release file: %w", suite, errNotFound)
	}
	return nil, fmt.Errorf("suite %s: %w", suite, err)
}

func allNotFound(problems []error) bool {
	return !slices.ContainsFunc(problems, func(err error) bool { return !errors.Is(err, errNotFound) })
}

func (r *Resolver) fetchRelease(ctx context.Context, dist string, keys *pgp.Keyring, opts pgp.Options) ([]byte, error) {
	if keys == nil {
		return r.Fetcher.Get(ctx, dist+"Release", -1)
	}
	inline, err := r.Fetcher.Get(ctx, dist+"InRelease", -1)
	if err == nil {
		return keys.VerifyInline(inline, opts)
	}
	if !errors.Is(err, errNotFound) {
		return nil, err
	}
	text, err := r.Fetcher.Get(ctx, dist+"Release", -1)
	if err != nil {
		return nil, err
	}
	signature, err := r.Fetcher.Get(ctx, dist+"Release.gpg", -1)
	if err != nil {
		return nil, fmt.Errorf("GPG verification failed: there is no signature: %w", err)
	}
	return text, keys.VerifyDetached(text, signature, opts)
}

func (r *Resolver) parseRelease(src *Source, suite, text string) (*release, error) {
	s, err := control.ParseStanza(text)
	if err != nil {
		return nil, fmt.Errorf("invalid Release file: %w", err)
	}
	rel := &release{
		files:  map[string]file{},
		byHash: strings.EqualFold(s.Get("Acquire-By-Hash"), "yes"),
		archAll: slices.Contains(strings.Fields(s.Get("Architectures")), "all") &&
			s.Get("No-Support-for-Architecture-all") != "Packages",
	}
	for line := range strings.SplitSeq(s.Get("SHA256"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) != 3 || !sha256Pattern.MatchString(fields[0]) {
			return nil, fmt.Errorf("invalid line in the Release file: %q", line)
		}
		size, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("invalid line in the Release file: %q", line)
		}
		rel.files[fields[2]] = file{size, fields[0]}
	}
	if len(rel.files) == 0 {
		return nil, errors.New("the Release file has no SHA256 hashes")
	}

	// A mirror could serve another suite that has the same key.
	name, codename := s.Get("Suite"), s.Get("Codename")
	base, _, _ := strings.Cut(suite, "/")
	if (name != "" || codename != "") && !slices.Contains([]string{name, codename}, suite) && !slices.Contains([]string{name, codename}, base) {
		r.Warn(fmt.Sprintf("the suite %s of %s says that it is %s (%s)", suite, redact(src.URLs[0]), name, codename))
	}
	if until := s.Get("Valid-Until"); until != "" && !src.immutable() {
		if t, err := time.Parse("Mon, 02 Jan 2006 15:04:05 MST", until); err == nil && r.Now.After(t) {
			r.Warn(fmt.Sprintf("the suite %s of %s is outdated, it was valid until %s", suite, redact(src.URLs[0]), until))
		}
	}
	return rel, nil
}

// Zstd is much faster to decompress than xz. Bzip2 is only for old repositories.
var indexExtensions = []string{".zst", ".xz", ".gz", "", ".bz2"}

// index is a downloaded Packages file.
type index struct {
	path string // Relative to the URL of the source.
	file file
	text string
}

// packages downloads the Packages file of a component. A Release file can list
// files that a server does not have, so it tries all compressions.
func (r *Resolver) packages(ctx context.Context, src *Source, suite, component, arch string, rel *release) (*index, error) {
	dir := component + "/binary-" + arch + "/"
	var problems []error
	listed := false
	for _, ext := range indexExtensions {
		name := dir + "Packages" + ext
		var want *file
		if rel != nil {
			f, ok := rel.files[name]
			if !ok {
				continue
			}
			want = &f
		}
		listed = true
		for _, base := range src.URLs {
			dist := base + "/dists/" + suite + "/"
			var urls []string
			if rel != nil && rel.byHash {
				urls = append(urls, dist+dir+"by-hash/SHA256/"+want.sha256)
			}
			for _, u := range append(urls, dist+name) {
				size := int64(-1)
				if want != nil {
					size = want.size
				}
				data, err := r.Fetcher.Get(ctx, u, size)
				var text string
				if err == nil {
					if want != nil {
						err = want.check(data)
					}
					if err == nil {
						text, err = decompress(data)
					}
					if err != nil {
						err = fmt.Errorf("%s: %w", redact(u), err)
					}
				}
				if err == nil {
					ix := &index{path: "dists/" + suite + "/" + name, text: text}
					if want != nil {
						ix.file = *want
					}
					return ix, nil
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				problems = append(problems, err)
			}
		}
	}
	if !listed {
		return nil, fmt.Errorf("the suite %s of %s has no index for the component %s and the architecture %s", suite, redact(src.URLs[0]), component, arch)
	}
	return nil, fmt.Errorf("cannot download the packages of %s/%s for %s: %w", suite, component, arch, errors.Join(problems...))
}

func decompress(data []byte) (string, error) {
	r, err := archive.Decompress(strings.NewReader(string(data)))
	if err != nil {
		return "", err
	}
	defer r.Close()
	var b strings.Builder
	b.Grow(len(data) * 4)
	n, err := io.Copy(&b, io.LimitReader(r, maxFileSize+1))
	if err == nil && n > maxFileSize {
		err = errors.New("the index is too large")
	}
	return b.String(), err
}

// Load downloads all indices of the manifest.
func (r *Resolver) Load(ctx context.Context, m *Manifest) (*Index, []lock.Source, error) {
	type job struct {
		src     *Source
		suite   string
		indices [][]*index // By architecture. A second one is for all architectures.
	}
	var jobs []*job
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(16)
	for i := range m.Sources {
		src := &m.Sources[i]
		keys, err := r.keyring(src)
		if err != nil {
			return nil, nil, err
		}
		for _, suite := range src.Suites {
			j := &job{src: src, suite: suite}
			jobs = append(jobs, j)
			group.Go(func() error {
				rel, err := r.release(ctx, src, suite, keys)
				if errors.Is(err, errNotFound) && keys == nil {
					r.Warn(err.Error() + "; its packages cannot be checked")
					rel, err = nil, nil
				}
				if err != nil {
					return err
				}
				return r.loadSuite(ctx, src, suite, rel, &j.indices)
			})
		}
	}
	if err := group.Wait(); err != nil {
		return nil, nil, err
	}

	ix := NewIndex()
	var sources []lock.Source
	for _, j := range jobs {
		ls := lock.Source{URLs: j.src.URLs, Suite: j.suite, Components: j.src.Components, Architectures: j.src.Architectures}
		seen := map[string]bool{}
		for i, list := range j.indices {
			arch := j.src.Architectures[i/len(j.src.Components)]
			for _, file := range list {
				if err := ix.Add(j.src, j.suite, arch, file.text); err != nil {
					return nil, nil, fmt.Errorf("%s/%s: %w", redact(j.src.URLs[0]), file.path, err)
				}
				// The indices of other sources change with every update.
				if j.src.immutable() && file.file.sha256 != "" && !seen[file.path] {
					seen[file.path] = true
					ls.Indices = append(ls.Indices, lock.File{Path: file.path, SHA256: file.file.sha256, Size: file.file.size})
				}
			}
		}
		sources = append(sources, ls)
	}
	return ix, sources, nil
}

func (r *Resolver) loadSuite(ctx context.Context, src *Source, suite string, rel *release, out *[][]*index) error {
	result := make([][]*index, len(src.Architectures)*len(src.Components))
	*out = result
	group, ctx := errgroup.WithContext(ctx)
	group.SetLimit(8)
	all := make([]*index, len(src.Components))
	if rel != nil && rel.archAll {
		for c, component := range src.Components {
			group.Go(func() (err error) {
				if !slices.ContainsFunc(indexExtensions, func(ext string) bool {
					_, ok := rel.files[component+"/binary-all/Packages"+ext]
					return ok
				}) {
					return nil
				}
				all[c], err = r.packages(ctx, src, suite, component, "all", rel)
				return err
			})
		}
	}
	for a, arch := range src.Architectures {
		for c, component := range src.Components {
			group.Go(func() error {
				ix, err := r.packages(ctx, src, suite, component, arch, rel)
				if err == nil {
					result[a*len(src.Components)+c] = []*index{ix}
				}
				return err
			})
		}
	}
	if err := group.Wait(); err != nil {
		return err
	}
	for i := range result {
		if ix := all[i%len(src.Components)]; ix != nil {
			result[i] = append(result[i], ix)
		}
	}
	return nil
}

func (r *Resolver) keyring(src *Source) (*pgp.Keyring, error) {
	if len(src.GPGKeys) == 0 {
		return nil, nil // The manifest allows that, or it would be invalid.
	}
	keys := &pgp.Keyring{}
	for _, name := range src.GPGKeys {
		if !filepath.IsAbs(name) {
			name = filepath.Join(r.Dir, name)
		}
		if err := keys.AddFile(name); err != nil {
			return nil, fmt.Errorf("GPG verification failed: %w", err)
		}
	}
	return keys, nil
}

// fileURL returns the URL of a file in the pool. Names can have a literal %.
func fileURL(base, name string) string {
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return base + "/" + strings.Join(parts, "/")
}
