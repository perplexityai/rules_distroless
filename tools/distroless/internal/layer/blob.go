// Package layer builds deterministic tar archives.
package layer

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"sync"
)

// Blob is the content of a file.
type Blob struct {
	Size   int64
	SHA256 [sha256.Size]byte

	data   []byte
	file   *os.File
	offset int64
}

// NewBlob makes a blob from bytes.
func NewBlob(data []byte) *Blob {
	return &Blob{Size: int64(len(data)), SHA256: sha256.Sum256(data), data: data}
}

// Open returns the content.
func (b *Blob) Open() io.Reader {
	if b.file != nil {
		return io.NewSectionReader(b.file, b.offset, b.Size)
	}
	return bytes.NewReader(b.data)
}

// defaultMemoryLimit is large enough for the packages of most images.
const defaultMemoryLimit = 1 << 30

// Store holds blobs in memory. After a limit, it writes them to a temporary file.
// It is safe for concurrent use.
type Store struct {
	limit int64

	mu    sync.Mutex
	used  int64
	file  *os.File
	end   int64
	close bool
}

// NewStore returns an empty store. Close it to remove its temporary file.
func NewStore() *Store { return &Store{limit: defaultMemoryLimit} }

// Put reads a blob of the given size.
func (s *Store) Put(r io.Reader, size int64) (*Blob, error) {
	s.mu.Lock()
	if s.close {
		s.mu.Unlock()
		return nil, errors.New("the store is closed")
	}
	b := &Blob{Size: size}
	if s.used+size <= s.limit {
		s.used += size
	} else {
		if s.file == nil {
			f, err := os.CreateTemp("", "distroless-tool-*")
			if err != nil {
				s.mu.Unlock()
				return nil, err
			}
			s.file = f
		}
		b.file, b.offset = s.file, s.end
		s.end += size
	}
	s.mu.Unlock()

	h := sha256.New()
	if b.file == nil {
		b.data = make([]byte, size)
		if _, err := io.ReadFull(r, b.data); err != nil {
			return nil, err
		}
		h.Write(b.data)
	} else {
		w := io.NewOffsetWriter(b.file, b.offset)
		if _, err := io.CopyN(io.MultiWriter(w, h), r, size); err != nil {
			return nil, err
		}
	}
	h.Sum(b.SHA256[:0])
	return b, nil
}

// Close removes the temporary file. Blobs cannot be read after that.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.close = true
	if s.file == nil {
		return nil
	}
	return errors.Join(s.file.Close(), os.Remove(s.file.Name()))
}
