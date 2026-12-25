package archive

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

const arMagic = "!<arch>\n"

// Member is a file in an ar archive.
type Member struct {
	Name string
	Data *io.SectionReader
}

// ReadAr lists the members of an ar archive.
func ReadAr(r io.ReaderAt, size int64) ([]Member, error) {
	magic := make([]byte, len(arMagic))
	if _, err := r.ReadAt(magic, 0); err != nil || string(magic) != arMagic {
		return nil, errors.New("not an ar archive")
	}
	var members []Member
	for offset := int64(len(arMagic)); offset < size; {
		header := make([]byte, 60)
		if n, err := r.ReadAt(header, offset); n != len(header) {
			return nil, fmt.Errorf("ar archive is truncated in the header at offset %d: %w", offset, err)
		}
		if string(header[58:]) != "`\n" {
			return nil, fmt.Errorf("ar archive has an invalid header at offset %d", offset)
		}
		length, err := strconv.ParseInt(strings.TrimSpace(string(header[48:58])), 10, 64)
		offset += int64(len(header))
		if err != nil || length < 0 || length > size-offset {
			return nil, fmt.Errorf("ar archive has an invalid member size %q", header[48:58])
		}
		name := strings.TrimSuffix(strings.TrimRight(string(header[:16]), " "), "/")
		members = append(members, Member{name, io.NewSectionReader(r, offset, length)})
		offset += length + length%2
	}
	return members, nil
}

// Input is an opened package or tar archive.
type Input struct {
	Path string
	// IsDeb is whether the file is a Debian package. Then Control is not nil.
	IsDeb   bool
	Control *Control

	file *os.File
	data io.Reader
}

// Control is the content of a control archive.
type Control struct {
	Control []byte // The `control` file.
	MD5Sums []byte // The `md5sums` file, or nil.
}

// Open opens a .deb, or a tar archive with any compression.
func Open(name string) (*Input, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	in := &Input{Path: name, file: f, data: f}
	if err := in.init(); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return in, nil
}

func (in *Input) init() error {
	head := make([]byte, len(arMagic))
	if n, _ := in.file.ReadAt(head, 0); n < len(head) || string(head) != arMagic {
		return nil
	}
	in.IsDeb = true
	info, err := in.file.Stat()
	if err != nil {
		return err
	}
	members, err := ReadAr(in.file, info.Size())
	if err != nil {
		return err
	}
	if len(members) == 0 || members[0].Name != "debian-binary" {
		return errors.New("not a Debian package: the first member is not debian-binary")
	}
	version, err := io.ReadAll(io.LimitReader(members[0].Data, 64))
	if err != nil {
		return err
	}
	if !bytes.HasPrefix(version, []byte("2.")) {
		return fmt.Errorf("unsupported Debian package format %q", strings.TrimSpace(string(version)))
	}
	in.data = nil
	for _, m := range members[1:] {
		switch {
		case isMember(m.Name, "control.tar") && in.Control == nil:
			if in.Control, err = ReadControl(m.Data); err != nil {
				return fmt.Errorf("%s: %w", m.Name, err)
			}
		case isMember(m.Name, "data.tar") && in.data == nil:
			in.data = m.Data
		}
	}
	if in.Control == nil {
		return errors.New("Debian package has no control archive")
	}
	if in.data == nil {
		return errors.New("Debian package has no data archive")
	}
	return nil
}

func isMember(name, stem string) bool {
	return name == stem || strings.HasPrefix(name, stem+".")
}

// File returns the file itself, not its data archive.
func (in *Input) File() *os.File { return in.file }

// Close closes the file.
func (in *Input) Close() error { return in.file.Close() }

// Each calls fn for every entry of the data archive. It can be called once.
func (in *Input) Each(fn func(*tar.Header, io.Reader) error) error {
	if err := eachEntry(in.data, fn); err != nil {
		return fmt.Errorf("%s: %w", in.Path, err)
	}
	return nil
}

func eachEntry(r io.Reader, fn func(*tar.Header, io.Reader) error) error {
	dr, err := Decompress(r)
	if err != nil {
		return err
	}
	defer dr.Close()
	tr := tar.NewReader(dr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			// Read to the end, so that the decompressor checks its checksum.
			_, err = io.Copy(io.Discard, dr)
			return err
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		if err := fn(h, tr); err != nil {
			return err
		}
	}
}

// OpenControl reads a control archive that was extracted from its package.
func OpenControl(name string) (*Control, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c, err := ReadControl(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

// ReadControl reads a control archive with any compression.
func ReadControl(r io.Reader) (*Control, error) {
	c := &Control{}
	err := eachEntry(r, func(h *tar.Header, body io.Reader) error {
		var err error
		switch path.Clean("/" + h.Name) {
		case "/control":
			c.Control, err = io.ReadAll(body)
		case "/md5sums":
			c.MD5Sums, err = io.ReadAll(body)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	if c.Control == nil {
		return nil, errors.New("control archive has no control file")
	}
	return c, nil
}
