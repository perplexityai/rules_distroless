// Package archive reads Debian packages and compressed tar archives.
package archive

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// Decompress detects the compression of r from its first bytes. Data without a
// known signature is returned as it is.
func Decompress(r io.Reader) (io.ReadCloser, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	head, err := br.Peek(6)
	if err != nil && err != io.EOF {
		return nil, err
	}
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return gzip.NewReader(br)
	case bytes.HasPrefix(head, []byte{0x28, 0xb5, 0x2f, 0xfd}):
		zr, err := zstd.NewReader(br, zstd.WithDecoderMaxWindow(1<<30))
		if err != nil {
			return nil, err
		}
		return zr.IOReadCloser(), nil
	case bytes.HasPrefix(head, []byte{0xfd, '7', 'z', 'X', 'Z', 0}):
		xr, err := xz.NewReader(br)
		return io.NopCloser(xr), err
	case bytes.HasPrefix(head, []byte("BZh")):
		return io.NopCloser(bzip2.NewReader(br)), nil
	case bytes.HasPrefix(head, []byte{0x5d, 0, 0}):
		lr, err := lzma.NewReader(br)
		return io.NopCloser(lr), err
	}
	return io.NopCloser(br), nil
}

// Compression is the format of an output file.
type Compression string

// The compressions that OCI layers can have.
const (
	None Compression = "none"
	Gzip Compression = "gzip"
	Zstd Compression = "zstd"
)

// CompressionFor returns the compression with the given name. With "" or "auto" it
// depends on the extension of the path.
func CompressionFor(name, path string) (Compression, error) {
	switch name {
	case "none", "gzip", "zstd":
		return Compression(name), nil
	case "", "auto":
		switch {
		case strings.HasSuffix(path, ".gz"), strings.HasSuffix(path, ".tgz"):
			return Gzip, nil
		case strings.HasSuffix(path, ".zst"), strings.HasSuffix(path, ".tzst"):
			return Zstd, nil
		case strings.HasSuffix(path, ".tar"):
			return None, nil
		}
		return "", fmt.Errorf("cannot tell the compression of %q from its extension (.tar, .tar.gz or .tar.zst), set --compression", path)
	}
	return "", fmt.Errorf("unknown compression %q, expected auto, none, gzip or zstd", name)
}

type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// NewWriter compresses to w. The output depends only on the input.
func NewWriter(w io.Writer, c Compression) (io.WriteCloser, error) {
	switch c {
	case None:
		return nopWriteCloser{w}, nil
	case Gzip:
		// The header has no name and no time unless they are set.
		return gzip.NewWriterLevel(w, gzip.DefaultCompression)
	case Zstd:
		return zstd.NewWriter(w, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	}
	return nil, fmt.Errorf("unknown compression %q", c)
}
