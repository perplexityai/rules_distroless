// Package apt reads Debian repositories and solves the dependencies of packages.
package apt

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// errNotFound means that a mirror does not have a file.
var errNotFound = errors.New("not found")

// Fetcher downloads files.
type Fetcher struct {
	Client *http.Client
	// Backoff is the time to wait before the second attempt. It doubles after that.
	Backoff time.Duration
	Netrc   map[string]Login
}

// Login is an entry of a .netrc file.
type Login struct{ User, Password string }

// NewFetcher returns a fetcher that uses the proxy and netrc of the environment.
func NewFetcher() (*Fetcher, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = time.Minute
	transport.MaxIdleConnsPerHost = 8
	// Index files are compressed already, and their hashes are of what is stored.
	transport.DisableCompression = true
	netrc, err := loadNetrc()
	if err != nil {
		return nil, err
	}
	return &Fetcher{Client: &http.Client{Transport: transport}, Backoff: time.Second, Netrc: netrc}, nil
}

// maxFileSize is more than any index file has. It limits files without a known size.
const maxFileSize = 2 << 30

// Get downloads a file. Without a size, pass -1.
func (f *Fetcher) Get(ctx context.Context, rawURL string, size int64) ([]byte, error) {
	limit := size
	if limit < 0 {
		limit = maxFileSize
	}
	if path, ok := strings.CutPrefix(rawURL, "file://"); ok {
		return readLocal(path, limit)
	}
	const attempts = 4
	var err error
	for i := range attempts {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(f.Backoff << (i - 1)):
			}
		}
		var data []byte
		var retry bool
		if data, retry, err = f.get(ctx, rawURL, limit); err == nil || !retry {
			return data, err
		}
	}
	return nil, err
}

func (f *Fetcher) get(ctx context.Context, rawURL string, limit int64) (data []byte, retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "rules_distroless")
	if login, ok := f.Netrc[req.URL.Hostname()]; ok && req.URL.User == nil {
		req.SetBasicAuth(login.User, login.Password)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		var dns *net.DNSError
		permanent := errors.As(err, &dns) && dns.IsNotFound
		return nil, !permanent && ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return nil, false, fmt.Errorf("%s: %w", redact(rawURL), errNotFound)
	default:
		retry := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout
		return nil, retry, fmt.Errorf("%s: %s", redact(rawURL), resp.Status)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, ctx.Err() == nil, fmt.Errorf("%s: %w", redact(rawURL), err)
	}
	if int64(len(data)) > limit {
		return nil, false, fmt.Errorf("%s is larger than %d bytes", redact(rawURL), limit)
	}
	return data, false, nil
}

func readLocal(path string, limit int64) ([]byte, error) {
	path, err := url.PathUnescape(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS == "windows" {
		path = strings.TrimPrefix(path, "/")
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", path, errNotFound)
	}
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return os.ReadFile(path)
}

// redact removes the password from a URL.
func redact(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Redacted()
}

// file is the size and hash of an index file.
type file struct {
	size   int64
	sha256 string
}

func (want file) check(data []byte) error {
	if int64(len(data)) != want.size {
		return fmt.Errorf("size is %d, but Release has %d", len(data), want.size)
	}
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != want.sha256 {
		return fmt.Errorf("SHA256 is %s, but Release has %s", got, want.sha256)
	}
	return nil
}

func loadNetrc() (map[string]Login, error) {
	name := os.Getenv("NETRC")
	if name == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, nil // There is no home directory in some sandboxes.
		}
		name = filepath.Join(home, ".netrc")
	}
	f, err := os.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parseNetrc(f)
}

func parseNetrc(r io.Reader) (map[string]Login, error) {
	result := map[string]Login{}
	scanner := bufio.NewScanner(r)
	var machine string
	inMacro := false
	for scanner.Scan() {
		line := scanner.Text()
		if inMacro { // A macro ends with an empty line.
			inMacro = strings.TrimSpace(line) != ""
			continue
		}
		words := strings.Fields(line)
		for i := 0; i < len(words); i++ {
			if strings.HasPrefix(words[i], "#") {
				break
			}
			if words[i] == "macdef" {
				inMacro = true
				break
			}
			if words[i] == "default" {
				machine = "" // Never send it to a repository that it is not for.
				continue
			}
			if i+1 == len(words) {
				break
			}
			value := words[i+1]
			i++
			login := result[machine]
			switch words[i-1] {
			case "machine":
				machine = value
				continue
			case "login":
				login.User = value
			case "password":
				login.Password = value
			default:
				continue
			}
			if machine != "" {
				result[machine] = login
			}
		}
	}
	return result, scanner.Err()
}
