// Package cli has the commands of distroless-tool.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/archive"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/etcfiles"
	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// Version is set by the release build.
var Version = "dev"

// env is what a command can use.
type env struct {
	ctx            context.Context
	stdout, stderr io.Writer
}

func (e *env) warn(message string) { fmt.Fprintln(e.stderr, "warning: "+message) }

type command struct {
	name, args, summary string
	run                 func(e *env, fs *flag.FlagSet, args []string) error
}

var commands = []command{
	{"apt-lock", "--manifest=<file> --out=<file>", "resolve Debian packages and write a lockfile", runAptLock},
	{"rootfs", "[flags] <input>...", "merge .deb files and tar archives into one layer", runRootfs},
	{"passwd", "--spec=<file> --out=<file>", "make a layer with /etc/passwd", runPasswd},
	{"group", "--spec=<file> --out=<file>", "make a layer with /etc/group", runGroup},
	{"os-release", "--spec=<file> --out=<file>", "make a layer with os-release", runOSRelease},
	{"home", "--spec=<file> --out=<file>", "make a layer with home directories", runHome},
	{"cacerts", "--out=<file> <ca-certificates package>", "make a layer with a bundle of CA certificates", runCACerts},
	{"locale", "--out=<file> --locale=<name> <package>", "make a layer with locales", runLocale},
	{"java-keystore", "--out=<file> <certificates>...", "make a layer with a Java keystore", runJavaKeystore},
	{"contents", "<input>", "list the files of a package or tar archive as JSON", runContents},
	{"extract", "--out-dir=<dir> <input> [<path>...]", "extract files of a package or tar archive", runExtract},
}

// errUsage means that the message was printed already.
var errUsage = errors.New("usage")

// Main runs a command and returns the exit code.
func Main(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	usage := func(w io.Writer) {
		fmt.Fprint(w, "Usage: distroless-tool <command> [flags] [arguments]\n\nCommands:\n")
		for _, c := range commands {
			fmt.Fprintf(w, "  %-14s %s\n", c.name, c.summary)
		}
		fmt.Fprint(w, "  version        print the version\n\n"+
			"Use `distroless-tool <command> --help` for the flags of a command.\n"+
			"An argument @<file> is replaced with the lines of the file.\n")
	}
	args, err := expandArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "help", "--help", "-help", "-h":
		usage(stdout)
		return 0
	case "version", "--version":
		fmt.Fprintln(stdout, Version)
		return 0
	}
	i := slices.IndexFunc(commands, func(c command) bool { return c.name == args[0] })
	if i < 0 {
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	c := commands[i]
	fs := flag.NewFlagSet(c.name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: distroless-tool %s %s\n\n%s.\n\nFlags:\n", c.name, c.args, strings.ToUpper(c.summary[:1])+c.summary[1:])
		fs.PrintDefaults()
	}
	err = c.run(&env{ctx, stdout, stderr}, fs, args[1:])
	switch {
	case err == nil || errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errUsage):
		return 2
	}
	fmt.Fprintf(stderr, "error: %s: %v\n", c.name, err)
	return 1
}

// expandArgs replaces @file with the lines of the file, which avoids the limit for
// the length of a command.
func expandArgs(args []string) ([]string, error) {
	var result []string
	for _, arg := range args {
		name, ok := strings.CutPrefix(arg, "@")
		if !ok {
			result = append(result, arg)
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(data)) {
			if line = strings.TrimRight(line, "\r\n"); line != "" {
				result = append(result, line)
			}
		}
	}
	return result, nil
}

// parse parses flags, which can be before and after other arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errUsage // The flag package printed it.
		}
		n := len(args) - fs.NArg()
		if n > 0 && args[n-1] == "--" {
			return append(rest, fs.Args()...), nil
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func noArgs(args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	return nil
}

func oneArg(args []string, what string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("expected one %s, got %d arguments", what, len(args))
	}
	return args[0], nil
}

// list is a flag that can be repeated.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }

func (l *list) Set(s string) error {
	*l = append(*l, s)
	return nil
}

// output has the flags of all commands that write a layer.
type output struct {
	path, compression, mtime string
}

func (o *output) register(fs *flag.FlagSet) {
	fs.StringVar(&o.path, "out", "", "path of the layer")
	fs.StringVar(&o.compression, "compression", "auto", "none, gzip or zstd; auto depends on the extension of the output")
	fs.StringVar(&o.mtime, "mtime", "0", "modification time of all entries in seconds since 1970, or preserve")
}

func (o *output) options() (layer.Options, error) {
	var opts layer.Options
	if o.path == "" {
		return opts, errors.New("--out is missing")
	}
	return o.optionsFor(o.path)
}

func (o *output) optionsFor(path string) (opts layer.Options, err error) {
	if opts.Compression, err = archive.CompressionFor(o.compression, path); err != nil {
		return opts, err
	}
	if opts.ModTime, err = layer.ParseTime(o.mtime); err != nil {
		return opts, fmt.Errorf("--mtime: %w", err)
	}
	return opts, nil
}

func (o *output) write(entries []*layer.Entry) error {
	opts, err := o.options()
	if err != nil {
		return err
	}
	return layer.WriteFile(o.path, entries, opts)
}

func writeFile(path string, data []byte) error {
	return layer.CreateFile(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// runSpec makes a layer from a JSON file.
func runSpec(fs *flag.FlagSet, args []string, mode *string, build func(spec []byte, mode int64) ([]*layer.Entry, error)) error {
	var out output
	out.register(fs)
	spec := fs.String("spec", "", "path of a JSON file with the content")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := noArgs(args); err != nil {
		return err
	}
	if *spec == "" {
		return errors.New("--spec is missing")
	}
	opts, err := out.options()
	if err != nil {
		return err
	}
	m, err := etcfiles.ParseMode(*mode)
	if err != nil {
		return fmt.Errorf("--mode: %w", err)
	}
	data, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	entries, err := build(data, m)
	if err != nil {
		return fmt.Errorf("%s: %w", *spec, err)
	}
	return layer.WriteFile(out.path, entries, opts)
}

func modeFlag(fs *flag.FlagSet) *string {
	return fs.String("mode", "0644", "mode of the files")
}

func runPasswd(_ *env, fs *flag.FlagSet, args []string) error {
	return runSpec(fs, args, modeFlag(fs), func(spec []byte, mode int64) ([]*layer.Entry, error) {
		data, err := etcfiles.Passwd(spec)
		return layer.WithParents([]*layer.Entry{layer.File("etc/passwd", mode, data)}), err
	})
}

func runGroup(_ *env, fs *flag.FlagSet, args []string) error {
	return runSpec(fs, args, modeFlag(fs), func(spec []byte, mode int64) ([]*layer.Entry, error) {
		data, err := etcfiles.Group(spec)
		return layer.WithParents([]*layer.Entry{layer.File("etc/group", mode, data)}), err
	})
}

func runOSRelease(_ *env, fs *flag.FlagSet, args []string) error {
	path := fs.String("path", "/usr/lib/os-release", "path of the file in the layer")
	symlink := fs.Bool("symlink", true, "link /etc/os-release to the file, if it is elsewhere")
	return runSpec(fs, args, modeFlag(fs), func(spec []byte, mode int64) ([]*layer.Entry, error) {
		data, err := etcfiles.OSRelease(spec)
		if err != nil {
			return nil, err
		}
		return etcfiles.OSReleaseEntries(*path, mode, data, *symlink)
	})
}

func runHome(_ *env, fs *flag.FlagSet, args []string) error {
	var out output
	out.register(fs)
	spec := fs.String("spec", "", "path of a JSON file with the directories")
	args, err := parse(fs, args)
	if err != nil {
		return err
	}
	if err := noArgs(args); err != nil {
		return err
	}
	if *spec == "" {
		return errors.New("--spec is missing")
	}
	opts, err := out.options()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(*spec)
	if err != nil {
		return err
	}
	entries, err := etcfiles.Home(data, opts.ModTime)
	if err != nil {
		return fmt.Errorf("%s: %w", *spec, err)
	}
	opts.ModTime = nil // The entries have their own times.
	return layer.WriteFile(out.path, entries, opts)
}
