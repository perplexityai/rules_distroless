package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/apt"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/certs"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/etcfiles"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/glob"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/locale"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/lock"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/rootfs"
)

func runAptLock(e *env, fs *flag.FlagSet, args []string) error {
	manifest := fs.String("manifest", "", "path of the JSON or YAML manifest")
	out := fs.String("out", "", "path of the lockfile")
	check := fs.Bool("check", false, "fail if the lockfile would change, instead of writing it")
	keyDir := fs.String("key-dir", "", "directory that relative gpg_keys start from (default: that of the manifest)")
	timeout := fs.Duration("timeout", 10*time.Minute, "time limit for the whole command")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := noArgs(args); err != nil {
		return err
	}
	if *manifest == "" || *out == "" {
		return errors.New("--manifest or --out is missing")
	}
	m, data, err := apt.LoadManifest(*manifest)
	if err != nil {
		return err
	}
	fetcher, err := apt.NewFetcher()
	if err != nil {
		return err
	}
	if *keyDir == "" {
		*keyDir = filepath.Dir(*manifest)
	}
	var mu sync.Mutex
	r := &apt.Resolver{Fetcher: fetcher, Now: time.Now(), Dir: *keyDir, Warn: func(message string) {
		mu.Lock()
		defer mu.Unlock()
		e.warn(message)
	}}
	ctx, cancel := context.WithTimeout(e.ctx, *timeout)
	defer cancel()
	l, err := r.Lock(ctx, m, data)
	if err != nil {
		return err
	}
	text, err := l.Marshal()
	if err != nil {
		return err
	}
	if *check {
		old, err := os.ReadFile(*out)
		if err != nil {
			return err
		}
		if !bytes.Equal(old, text) {
			return fmt.Errorf("%s is not up to date, run the command without --check", *out)
		}
		return nil
	}
	return writeFile(*out, text)
}

func runRootfs(e *env, fs *flag.FlagSet, args []string) error {
	var out output
	out.register(fs)
	var include, exclude, allow, order, controls list
	inputsFile := fs.String("inputs", "", "path of a JSON list of inputs with path, name, package and strip_prefix")
	mergedUsr := fs.Bool("merged-usr", false, "move /bin, /sbin and /lib* to /usr, and link them")
	stripPrefix := fs.String("strip-prefix", "", "directory of the inputs that becomes the root")
	fs.Var(&include, "include", "glob of paths to keep; repeatable")
	fs.Var(&exclude, "exclude", "glob of paths to remove; repeatable")
	policy := fs.String("conflict-policy", "fail", "what to do if inputs have different files with the same path: fail or last-wins")
	fs.Var(&allow, "allow-overwrite", "glob of paths that a later input can replace; repeatable")
	fs.Var(&order, "layer-order", "comma-separated names of inputs; each can replace files of those before it")
	parents := fs.Bool("create-parents", false, "add missing parent directories")
	lockPath := fs.String("lock", "", "lockfile to check the packages with, and to get missing control data from")
	statusOut := fs.String("dpkg-status-out", "", "also write the list of packages; a layer if the name ends with .tar, .tar.gz or .tar.zst, or else the text")
	statusFormat := fs.String("dpkg-status-format", "status", "status for /var/lib/dpkg/status, or status.d for a file per package")
	embed := fs.Bool("embed-dpkg-status", false, "add the list of packages to the layer itself")
	fs.Var(&controls, "control", "control archive of a package that is only in the list of packages; repeatable")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}

	opts := rootfs.Options{MergedUsr: *mergedUsr, StripPrefix: *stripPrefix, Parents: *parents}
	switch *policy {
	case "fail":
	case "last-wins":
		opts.LastWins = true
	default:
		return fmt.Errorf("invalid --conflict-policy %q, expected fail or last-wins", *policy)
	}
	for _, g := range []struct {
		name string
		in   list
		out  *glob.Set
	}{{"include", include, &opts.Include}, {"exclude", exclude, &opts.Exclude}, {"allow-overwrite", allow, &opts.AllowOverwrite}} {
		if *g.out, err = glob.Compile(g.in); err != nil {
			return fmt.Errorf("--%s: %w", g.name, err)
		}
	}
	for _, names := range order {
		opts.LayerOrder = append(opts.LayerOrder, strings.Split(names, ",")...)
	}
	format := rootfs.StatusFormat(*statusFormat)
	if format != rootfs.StatusFile && format != rootfs.StatusDir {
		return fmt.Errorf("invalid --dpkg-status-format %q, expected status or status.d", *statusFormat)
	}

	var inputs []rootfs.Input
	if *inputsFile != "" {
		data, err := os.ReadFile(*inputsFile)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&inputs); err != nil {
			return fmt.Errorf("%s: %w", *inputsFile, err)
		}
	}
	for _, arg := range args {
		inputs = append(inputs, rootfs.Input{Path: arg})
	}
	if len(inputs) == 0 && len(controls) == 0 {
		return errors.New("there are no inputs")
	}
	if out.path == "" && *statusOut == "" {
		return errors.New("--out is missing")
	}
	if *lockPath != "" {
		l, err := lock.Load(*lockPath)
		if err != nil {
			return err
		}
		opts.Lock = l.Lookup
	}

	store := layer.NewStore()
	defer store.Close()
	tree, err := rootfs.Merge(store, inputs, opts)
	if err != nil {
		return err
	}
	for _, c := range controls {
		if err := tree.AddControl(c); err != nil {
			return err
		}
	}
	if *statusOut != "" {
		entries, err := tree.Status(format)
		if err != nil {
			return err
		}
		if err := writeStatus(&out, *statusOut, format, entries); err != nil {
			return err
		}
	}
	if *embed {
		if err := tree.AddStatus(format); err != nil {
			return err
		}
	}
	if out.path == "" {
		return nil
	}
	return out.write(tree.Entries)
}

func writeStatus(out *output, name string, format rootfs.StatusFormat, entries []*layer.Entry) error {
	isLayer := false
	for _, ext := range []string{".tar", ".tar.gz", ".tgz", ".tar.zst"} {
		isLayer = isLayer || strings.HasSuffix(name, ext)
	}
	if isLayer {
		// The compression of --out does not have to be the same.
		opts, err := (&output{compression: "auto", mtime: out.mtime}).optionsFor(name)
		if err != nil {
			return err
		}
		return layer.WriteFile(name, layer.WithParents(entries), opts)
	}
	if format == rootfs.StatusDir {
		return errors.New("--dpkg-status-out has to be a .tar, .tar.gz or .tar.zst for the format status.d")
	}
	return layer.CreateFile(name, func(w io.Writer) error {
		_, err := io.Copy(w, entries[0].Body.Open())
		return err
	})
}

func runCACerts(_ *env, fs *flag.FlagSet, args []string) error {
	var out output
	out.register(fs)
	mode := modeFlag(fs)
	links := fs.Bool("symlinks", false, "also add the single certificates, and links to them by name and OpenSSL hash")
	pemOut := fs.String("pem-out", "", "also write the bundle itself to this path")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	input, err := oneArg(args, "ca-certificates package")
	if err != nil {
		return err
	}
	if _, err := out.options(); err != nil {
		return err
	}
	m, err := etcfiles.ParseMode(*mode)
	if err != nil {
		return fmt.Errorf("--mode: %w", err)
	}
	bundle, err := certs.ReadBundle(input)
	if err != nil {
		return err
	}
	entries, err := bundle.Entries(m, *links)
	if err != nil {
		return err
	}
	if *pemOut != "" {
		if err := writeFile(*pemOut, bundle.PEM()); err != nil {
			return err
		}
	}
	return out.write(entries)
}

func runLocale(_ *env, fs *flag.FlagSet, args []string) error {
	var out output
	out.register(fs)
	var locales list
	fs.Var(&locales, "locale", "locale to extract, e.g. en_US.UTF-8; repeatable (default C.UTF-8)")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	input, err := oneArg(args, "package")
	if err != nil {
		return err
	}
	if _, err := out.options(); err != nil {
		return err
	}
	if len(locales) == 0 {
		locales = list{"C.UTF-8"}
	}
	store := layer.NewStore()
	defer store.Close()
	entries, err := locale.Extract(store, input, locales)
	if err != nil {
		return err
	}
	return out.write(entries)
}

func runJavaKeystore(_ *env, fs *flag.FlagSet, args []string) error {
	var out output
	out.register(fs)
	mode := modeFlag(fs)
	format := fs.String("format", "jks", "jks or pkcs12")
	name := fs.String("path", certs.KeystorePath, "path of the keystore in the layer")
	password := fs.String("password", certs.DefaultPassword, "password of the keystore")
	keystoreOut := fs.String("keystore-out", "", "also write the keystore itself to this path")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return errors.New("there are no certificates")
	}
	if _, err := out.options(); err != nil {
		return err
	}
	m, err := etcfiles.ParseMode(*mode)
	if err != nil {
		return fmt.Errorf("--mode: %w", err)
	}
	var k certs.Keystore
	for _, arg := range args {
		data, err := os.ReadFile(arg)
		if err != nil {
			return err
		}
		if err := k.Add(data); err != nil {
			return fmt.Errorf("%s: %w", arg, err)
		}
	}
	var data []byte
	switch *format {
	case "jks":
		data, err = k.JKS(*password)
	case "pkcs12":
		data, err = k.PKCS12(*password)
	default:
		err = fmt.Errorf("invalid --format %q, expected jks or pkcs12", *format)
	}
	if err != nil {
		return err
	}
	if *keystoreOut != "" {
		if err := writeFile(*keystoreOut, data); err != nil {
			return err
		}
	}
	return out.write(certs.KeystoreEntries(*name, m, data))
}

// file is an entry in the output of `contents`.
type file struct {
	Path string `json:"path"`
	Type string `json:"type"`
	Mode string `json:"mode"`
	Size int64  `json:"size,omitempty"`
	Link string `json:"link,omitempty"` // Relative to the root for a hard link.
}

func runContents(e *env, fs *flag.FlagSet, args []string) error {
	out := fs.String("out", "", "path of the output (default: standard output)")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	input, err := oneArg(args, "input")
	if err != nil {
		return err
	}
	f, err := archive.Open(input)
	if err != nil {
		return err
	}
	defer f.Close()
	types := map[byte]string{
		tar.TypeReg: "file", tar.TypeGNUSparse: "file", tar.TypeDir: "directory", tar.TypeSymlink: "symlink",
		tar.TypeLink: "hardlink", tar.TypeChar: "character_device", tar.TypeBlock: "block_device", tar.TypeFifo: "fifo",
	}
	files := []file{}
	err = f.Each(func(h *tar.Header, _ io.Reader) error {
		entry := file{Path: layer.Clean(h.Name), Type: types[h.Typeflag], Mode: fmt.Sprintf("%04o", h.Mode&0o7777), Size: h.Size, Link: h.Linkname}
		if h.Typeflag == tar.TypeLink {
			entry.Link = layer.Clean(h.Linkname)
		}
		if entry.Path != "" {
			files = append(files, entry)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", input, err)
	}
	text, err := json.MarshalIndent(files, "", "  ")
	if err != nil {
		return err
	}
	text = append(text, '\n')
	if *out != "" {
		return writeFile(*out, text)
	}
	_, err = e.stdout.Write(text)
	return err
}

func runExtract(_ *env, fs *flag.FlagSet, args []string) error {
	dir := fs.String("out-dir", "", "directory to extract to")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("--out-dir is missing")
	}
	if len(args) == 0 {
		return errors.New("there is no input")
	}
	wanted := map[string]bool{}
	for _, p := range args[1:] {
		wanted[layer.Clean(p)] = false
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		return err
	}
	// Symlinks in the archive cannot lead out of the directory.
	root, err := os.OpenRoot(*dir)
	if err != nil {
		return err
	}
	defer root.Close()

	f, err := archive.Open(args[0])
	if err != nil {
		return err
	}
	defer f.Close()
	store := layer.NewStore()
	defer store.Close()
	blobs := map[string]*layer.Blob{}
	modes := map[string]os.FileMode{}
	err = f.Each(func(h *tar.Header, r io.Reader) error {
		p := layer.Clean(h.Name)
		if p == "" {
			return nil
		}
		var blob *layer.Blob
		mode := os.FileMode(h.Mode & 0o777)
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeGNUSparse:
			var err error
			if blob, err = store.Put(r, h.Size); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
		case tar.TypeLink: // It can be the only wanted path of a file.
			target := layer.Clean(h.Linkname)
			if blob, mode = blobs[target], modes[target]; blob == nil {
				return fmt.Errorf("%s is a hard link to %s, which is not in the archive before it", p, h.Linkname)
			}
		}
		if blob != nil {
			blobs[p], modes[p] = blob, mode
		}
		if len(wanted) > 0 {
			if _, ok := wanted[p]; !ok {
				return nil
			}
			wanted[p] = true
		}
		if h.Typeflag == tar.TypeDir {
			return root.MkdirAll(filepath.FromSlash(p), 0o755)
		}
		if parent := path.Dir(p); parent != "." {
			if err := root.MkdirAll(filepath.FromSlash(parent), 0o755); err != nil {
				return err
			}
		}
		if err := root.Remove(filepath.FromSlash(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if h.Typeflag == tar.TypeSymlink {
			return root.Symlink(h.Linkname, filepath.FromSlash(p))
		}
		if blob == nil {
			return fmt.Errorf("%s is a special file, which cannot be extracted", p)
		}
		w, err := root.OpenFile(filepath.FromSlash(p), os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode|0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(w, blob.Open()); err != nil {
			w.Close()
			return err
		}
		return w.Close()
	})
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	for _, p := range args[1:] {
		if !wanted[layer.Clean(p)] {
			return fmt.Errorf("%s does not have %s", args[0], p)
		}
	}
	return nil
}
