package input

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"example.com/a?x=1":      "https://example.com/a?x=1",
		"HTTPS://Example.com/":   "HTTPS://Example.com/",
		`"http://example.com/"`:  "http://example.com/",
		"<https://example.com/>": "https://example.com/",
	}
	for in, want := range cases {
		if got, ok := Normalize(in); !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, skip := range []string{"", "   ", "# comment"} {
		if _, ok := Normalize(skip); ok {
			t.Errorf("Normalize(%q) kept a blank/comment line", skip)
		}
	}
}

func TestForEachAndSpool(t *testing.T) {
	path, cleanup, err := Spool(strings.NewReader("a.example/x?q=1\n\n# c\nhttps://b.example/\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for i := 0; i < 2; i++ { // the spooled list can be read more than once
		got = nil
		if err := ForEach(path, func(u string) { got = append(got, u) }); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(got, " ") != "https://a.example/x?q=1 https://b.example/" {
		t.Errorf("ForEach = %v", got)
	}
	cleanup()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("spool file left behind: %v", err)
	}
	if err := ForEach(filepath.Join(t.TempDir(), "missing"), func(string) {}); err == nil {
		t.Error("ForEach on a missing file returned no error")
	}
}

func TestEndpointSet(t *testing.T) {
	s := NewEndpointSet()
	steps := []struct {
		url  string
		want bool
	}{
		{"https://a.example/p?id=1&q=x", true},
		{"https://a.example/p?q=y&id=2", false}, // same names, other values and order
		{"https://A.EXAMPLE/p?id=3&q=z", false}, // host case
		{"https://a.example/p?id=1", true},      // fewer names
		{"https://a.example/other?id=1", true},  // other path
		{"http://a.example/p?id=1", true},       // other scheme
	}
	for _, st := range steps {
		if got := s.Add(st.url); got != st.want {
			t.Errorf("Add(%s) = %v, want %v", st.url, got, st.want)
		}
	}
}
