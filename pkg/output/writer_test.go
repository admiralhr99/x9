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
