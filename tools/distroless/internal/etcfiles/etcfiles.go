// Package etcfiles makes layers with system files that do not come from a package.
package etcfiles

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/perplexityai/rules_distroless/tools/distroless/internal/layer"
)

// scalar is a JSON string or number. Starlark macros accept both for IDs and modes.
type scalar string

func (s *scalar) UnmarshalJSON(data []byte) error {
	var n json.Number
	if len(data) > 0 && data[0] != '"' {
		if err := json.Unmarshal(data, &n); err != nil {
			return errors.New("expected a string or a number")
		}
		*s = scalar(n)
		return nil
	}
	return json.Unmarshal(data, (*string)(s))
}

func (s scalar) id(name string) (int, error) {
	n, err := strconv.ParseUint(string(s), 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q", name, string(s))
	}
	return int(n), nil
}

// ParseMode parses an octal mode, e.g. 0644.
func ParseMode(s string) (int64, error) {
	mode, err := strconv.ParseInt(s, 8, 64)
	if err != nil || mode < 0 || mode > 0o7777 {
		return 0, fmt.Errorf("invalid mode %q, expected an octal number such as 0644", s)
	}
	return mode, nil
}

func decode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("there is text after the JSON value")
	}
	return nil
}

func required(name, value string) error {
	if value == "" {
		return fmt.Errorf("%s is missing", name)
	}
	return nil
}

// line joins the fields of a passwd or group entry.
func line(fields ...string) (string, error) {
	for _, f := range fields {
		if strings.ContainsAny(f, ":\n\r\x00") {
			return "", fmt.Errorf("%q must not have a colon or a line break", f)
		}
	}
	return strings.Join(fields, ":") + "\n", nil
}

// Passwd returns the content of /etc/passwd for a JSON list of users.
func Passwd(spec []byte) ([]byte, error) {
	var users []struct {
		Username string   `json:"username"`
		Password *string  `json:"password"`
		UID      scalar   `json:"uid"`
		GID      scalar   `json:"gid"`
		Gecos    []string `json:"gecos"`
		Home     string   `json:"home"`
		Shell    string   `json:"shell"`
	}
	if err := decode(spec, &users); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	seen := map[string]bool{}
	for i, u := range users {
		_, uidErr := u.UID.id("uid")
		_, gidErr := u.GID.id("gid")
		if err := errors.Join(required("username", u.Username), uidErr, gidErr, required("home", u.Home), required("shell", u.Shell)); err != nil {
			return nil, fmt.Errorf("user %d: %w", i+1, err)
		}
		if seen[u.Username] {
			return nil, fmt.Errorf("there are two users with the name %q", u.Username)
		}
		seen[u.Username] = true
		text, err := line(u.Username, password(u.Password), string(u.UID), string(u.GID), strings.Join(u.Gecos, ","), u.Home, u.Shell)
		if err != nil {
			return nil, fmt.Errorf("user %d: %w", i+1, err)
		}
		b.WriteString(text)
	}
	return b.Bytes(), nil
}

// password returns the field for the password. An exclamation mark locks the account.
func password(p *string) string {
	if p == nil {
		return "!"
	}
	return *p
}

// Group returns the content of /etc/group for a JSON list of groups.
func Group(spec []byte) ([]byte, error) {
	var groups []struct {
		Name     string   `json:"name"`
		Password *string  `json:"password"`
		GID      scalar   `json:"gid"`
		Users    []string `json:"users"`
	}
	if err := decode(spec, &groups); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	seen := map[string]bool{}
	for i, g := range groups {
		_, gidErr := g.GID.id("gid")
		if err := errors.Join(required("name", g.Name), gidErr); err != nil {
			return nil, fmt.Errorf("group %d: %w", i+1, err)
		}
		if seen[g.Name] {
			return nil, fmt.Errorf("there are two groups with the name %q", g.Name)
		}
		seen[g.Name] = true
		text, err := line(g.Name, password(g.Password), string(g.GID), strings.Join(g.Users, ","))
		if err != nil {
			return nil, fmt.Errorf("group %d: %w", i+1, err)
		}
		b.WriteString(text)
	}
	return b.Bytes(), nil
}

// OSRelease returns the content of os-release. The spec is a JSON object, whose
// order is kept.
func OSRelease(spec []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(spec))
	if t, err := dec.Token(); err != nil {
		return nil, err
	} else if t != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	var b bytes.Buffer
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := t.(string)
		var value scalar
		if err := dec.Decode(&value); err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		if !validKey(key) {
			return nil, fmt.Errorf("invalid key %q", key)
		}
		if seen[key] {
			return nil, fmt.Errorf("the key %s is there twice", key)
		}
		seen[key] = true
		quoted, err := quote(string(value))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		fmt.Fprintf(&b, "%s=%s\n", key, quoted)
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("there is text after the JSON object")
	}
	return b.Bytes(), nil
}

func validKey(key string) bool {
	for i, c := range []byte(key) {
		letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '_'
		if !letter && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return key != ""
}

// quote quotes a value like in a shell, but only if it is necessary. Values that
// have quotes already are kept.
func quote(value string) (string, error) {
	if strings.ContainsAny(value, "\n\r\x00") {
		return "", errors.New("a value must not have line breaks")
	}
	if n := len(value); n >= 2 && value[0] == value[n-1] && (value[0] == '"' || value[0] == '\'') {
		return value, nil
	}
	if !strings.ContainsFunc(value, func(c rune) bool {
		return !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("_-.:/@%+=,", c))
	}) {
		return value, nil
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(value) + `"`, nil
}

// Home returns the entries for a JSON list of home directories. The time of a
// directory is mtime, unless the list has one.
func Home(spec []byte, mtime *time.Time) ([]*layer.Entry, error) {
	var homes []struct {
		Home string `json:"home"`
		UID  scalar `json:"uid"`
		GID  scalar `json:"gid"`
		Mode scalar `json:"mode"`
		Time scalar `json:"time"`
	}
	if err := decode(spec, &homes); err != nil {
		return nil, err
	}
	var entries []*layer.Entry
	seen := map[string]bool{}
	for i, h := range homes {
		uid, uidErr := h.UID.id("uid")
		gid, gidErr := h.GID.id("gid")
		if h.Mode == "" {
			h.Mode = "700"
		}
		mode, modeErr := ParseMode(string(h.Mode))
		t, timeErr := mtime, error(nil)
		if h.Time != "" {
			t, timeErr = layer.ParseTime(string(h.Time))
		}
		if err := errors.Join(required("home", h.Home), uidErr, gidErr, modeErr, timeErr); err != nil {
			return nil, fmt.Errorf("home %d: %w", i+1, err)
		}
		e := layer.Dir(h.Home, mode)
		if e.Path == "" || seen[e.Path] {
			return nil, fmt.Errorf("home %d: the directory %q is the root, or is there twice", i+1, h.Home)
		}
		seen[e.Path] = true
		e.UID, e.GID = uid, gid
		if t != nil {
			e.ModTime = *t
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// OSReleaseEntries returns the file, and optionally the link that most programs read.
func OSReleaseEntries(name string, mode int64, content []byte, symlink bool) ([]*layer.Entry, error) {
	entries := []*layer.Entry{layer.File(name, mode, content)}
	const link = "etc/os-release"
	if entries[0].Path == "" {
		return nil, fmt.Errorf("invalid path %q", name)
	}
	if symlink && entries[0].Path != link {
		target := "../" + entries[0].Path
		entries = append(entries, layer.Symlink(link, path.Clean(target)))
	}
	return layer.WithParents(entries), nil
}
