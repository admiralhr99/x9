//go:build unix

package input

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Regression: a pipe passed with -l <(cmd) was drained by the first of the
// two passes, so nothing was fuzzed.
func TestRereadablePipe(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "list")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	go func() {
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err == nil {
			w.WriteString("a.example/?q=1\nb.example/\n")
			w.Close()
		}
	}()
	path, cleanup, err := Rereadable(fifo)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	for pass := 1; pass <= 2; pass++ {
		var got []string
		if err := ForEach(path, func(u string) { got = append(got, u) }); err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, " ") != "https://a.example/?q=1 https://b.example/" {
			t.Errorf("pass %d: %v", pass, got)
		}
	}

	// A regular file is used in place.
	reg := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(reg, []byte("c.example/\n"), 0o600)
	if p, _, err := Rereadable(reg); err != nil || p != reg {
		t.Errorf("regular file: %q, %v", p, err)
	}
}
