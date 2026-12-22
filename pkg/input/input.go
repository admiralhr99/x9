// Package input reads target lists line by line, so a list of millions of URLs
// never has to sit in memory.
package input

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io"
	"net/url"
	"os"
	"sort"
	"strings"
)

// maxLineSize caps a single input line (long wayback/gau URLs exceed the
// scanner's 64KB default and would abort the run).
const maxLineSize = 4 * 1024 * 1024

// Normalize cleans one list line. It reports false for blank lines and
// comments, strips <...> or quotes around the URL, and adds https:// when no
// scheme is given (schemes are case-insensitive: HTTPS://x stays as it is).
func Normalize(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", false
	}
	line = strings.TrimPrefix(line, "<")
	line = strings.TrimSuffix(line, ">")
	line = strings.Trim(line, "\"'")
	lower := strings.ToLower(line)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		line = "https://" + line
	}
	return line, true
}

// ForEach calls fn for every target in the file at path, in order.
func ForEach(path string, fn func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxLineSize)
	for sc.Scan() {
		if u, ok := Normalize(sc.Text()); ok {
			fn(u)
		}
	}
	return sc.Err()
}

// Spool copies r (stdin) to a temporary file, so the list can be read twice:
// once to learn every site's parameters, once to fuzz. Call cleanup when done.
func Spool(r io.Reader) (path string, cleanup func(), err error) {
	f, err := os.CreateTemp("", "x9-input-*.txt")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { os.Remove(f.Name()) }
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		cleanup()
		return "", nil, fmt.Errorf("reading stdin: %w", err)
	}
	if err := f.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return f.Name(), cleanup, nil
}

// Rereadable returns a path to the list that can be read more than once.
// A regular file is used as it is; stdin ("-") and anything else (a pipe such
// as -l <(cmd), /dev/stdin, a FIFO) is spooled to a temporary file first,
// because reading it once drains it. Call cleanup when done.
func Rereadable(path string) (string, func(), error) {
	if path == "-" {
		return Spool(os.Stdin)
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", nil, err
	}
	if fi.Mode().IsRegular() {
		return path, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	return Spool(f)
}

// EndpointSet recognises URLs that hit an endpoint already seen: the same
// host, path and parameter names, whatever the values. Passive sources list
// the same page many times with different values (?id=1, ?id=2, ...); testing
// one of them is enough. Memory is one 8-byte hash per endpoint.
type EndpointSet struct {
	seen map[uint64]struct{}
}

func NewEndpointSet() *EndpointSet {
	return &EndpointSet{seen: make(map[uint64]struct{})}
}

// Add reports whether rawURL is the first URL of its endpoint.
func (s *EndpointSet) Add(rawURL string) bool {
	h := fnv.New64a()
	h.Write([]byte(EndpointKey(rawURL)))
	sum := h.Sum64()
	if _, ok := s.seen[sum]; ok {
		return false
	}
	s.seen[sum] = struct{}{}
	return true
}

// EndpointKey is scheme://host/path?sorted,parameter,names. A URL that does
// not parse is its own key.
func EndpointKey(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	var names []string
	for name := range u.Query() {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + u.EscapedPath() + "?" + strings.Join(names, ",")
}
