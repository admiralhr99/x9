package browser

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// All pages share one connection to the browser, and a message above 64 MB
// breaks it.
func TestHugePageIsLoadedOnce(t *testing.T) {
	parallel(t)
	filler := []byte(strings.Repeat("a", 1<<20))
	s := serve(t, map[string]string{"/next": `<input name="ok">`}, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<input name="ok"><!--`))
		for range 70 {
			_, _ = w.Write(filler)
		}
		_, _ = w.Write([]byte(`-->`))
	})
	b := start(t, Options{Timeout: 15 * time.Second})
	if _, err := b.Render(s.URL + "/huge"); err == nil {
		t.Error("no error for a page that is too large")
	}
	s.mu.Lock()
	n := 0
	for _, r := range s.got {
		if r.URL.Path == "/huge" {
			n++
		}
	}
	s.mu.Unlock()
	if n != 1 {
		t.Errorf("loaded %d times", n)
	}
	if p := render(t, b, s.URL+"/next"); !strings.Contains(p.all(), `name="ok"`) {
		t.Errorf("the next page was not read: %s", p.all())
	}
}

func TestHugeScriptIsSkipped(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{
		"/":        `<input name="ok"><script src="/huge.js"></script><script src="/app.js"></script>`,
		"/huge.js": `var data = "` + strings.Repeat("a", 11<<20) + `"`,
		"/app.js":  `var app = 1`,
	}, nil)
	p := render(t, start(t, Options{Timeout: 15 * time.Second}), s.URL+"/")
	if p.Skipped != 1 || len(p.Scripts) != 1 || !strings.Contains(p.all(), `name="ok"`) {
		t.Errorf("skipped %d scripts, read %d", p.Skipped, len(p.Scripts))
	}
}
