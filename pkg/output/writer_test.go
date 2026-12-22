package output

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	r, w, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w
	fn()
	w.Close()
	os.Stdout = old
	b, _ := io.ReadAll(r)
	return string(b)
}

// Regression: console results went to stderr via the logger, so -silent
// printed nothing, piping got nothing, and -fmt / unverified URLs were ignored.
func TestConsoleWriterStdout(t *testing.T) {
	out := captureStdout(t, func() {
		w := NewConsoleWriter(false)
		w.SetIgnoreDuplicates(true)
		w.Write(models.FuzzResult{URL: "https://t.com/?q=1", Type: "fuzzed", Parameter: "q"})
		w.Write(models.FuzzResult{URL: "https://t.com/?q=1", Type: "fuzzed", Parameter: "q"}) // dup
		w.Write(models.FuzzResult{URL: "https://t.com/?q=2", Type: "dangerous", Parameter: "q", ReflectionType: "html_tag"})
	})
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout = %q", out)
	}
	if lines[1] != "[VULNERABLE] [q] [html_tag] https://t.com/?q=2" {
		t.Errorf("line = %q", lines[1])
	}

	js := captureStdout(t, func() {
		w := NewConsoleWriter(false)
		w.SetFormat(FormatJSON)
		w.Write(models.FuzzResult{URL: "https://t.com/?q=1", Type: "reflected", Parameter: "q"})
	})
	if !strings.HasPrefix(js, `{"url":"https://t.com/?q=1"`) {
		t.Errorf("json = %q", js)
	}

	none := captureStdout(t, func() {
		w := NewConsoleWriter(false)
		w.SetStatsOnly(true)
		w.Write(models.FuzzResult{URL: "https://t.com/?q=1", Type: "dangerous"})
	})
	if none != "" {
		t.Errorf("stats-only printed %q", none)
	}
}

// Regression: header injection keeps the payload only in the request headers,
// so the dedupe key treated every -v value for a header as the same result.
func TestHeaderPayloadsNotDeduped(t *testing.T) {
	out := captureStdout(t, func() {
		w := NewConsoleWriter(false)
		w.SetIgnoreDuplicates(true)
		for _, p := range []string{"<b/m", `"m"`, `"m"`} {
			w.Write(models.FuzzResult{URL: "https://t.com/", Type: "fuzzed", Parameter: "X-Host",
				InjectPoint: "header", InjectHeader: "X-Host", Payload: p})
		}
	})
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 2 {
		t.Fatalf("wrote %d lines, want 2 (two payloads, one duplicate):\n%s", n, out)
	}
}

// The duplicate filter forgets everything at its cap instead of growing.
func TestSeenSetIsBounded(t *testing.T) {
	s := newSeenSet(3)
	for _, k := range []string{"a", "b", "c"} {
		if !s.add(k) {
			t.Errorf("%q reported as seen", k)
		}
	}
	if s.add("a") {
		t.Error("duplicate accepted below the cap")
	}
	if !s.add("d") || len(s.seen) != 1 {
		t.Errorf("after the cap: %d entries, want 1", len(s.seen))
	}
}
