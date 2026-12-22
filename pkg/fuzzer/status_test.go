package fuzzer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

func TestParseStatusFilter(t *testing.T) {
	f, err := ParseStatusFilter(" 200, 301-399 ")
	if err != nil {
		t.Fatal(err)
	}
	for code, want := range map[int]bool{200: true, 201: false, 300: false, 301: true, 399: true, 400: false} {
		if f.Match(code) != want {
			t.Errorf("Match(%d) = %v, want %v", code, !want, want)
		}
	}
	empty, err := ParseStatusFilter("")
	if err != nil || !empty.Match(500) {
		t.Errorf("an empty filter must keep everything (err %v)", err)
	}
	for _, bad := range []string{"abc", "200-", "-200", "399-301", "99", "1000", "200,,x", "2xx", ","} {
		if _, err := ParseStatusFilter(bad); err == nil {
			t.Errorf("ParseStatusFilter(%q) accepted", bad)
		}
	}
}

// statusServer reflects every value; the status depends on the parameters.
func statusServer(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case len(q) > 1:
			w.WriteHeader(400)
		case q.Has("admin"):
			w.WriteHeader(403)
		case q.Has("boom"):
			w.WriteHeader(500)
		}
		for _, v := range q {
			fmt.Fprintf(w, "<p>%s</p>", v[0])
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustFilter(t *testing.T, spec string) StatusFilter {
	t.Helper()
	f, err := ParseStatusFilter(spec)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func paramsOf(res []models.FuzzResult) string {
	var out []string
	for _, r := range res {
		out = append(out, fmt.Sprintf("%s=%d", r.Parameter, r.StatusCode))
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestStatusFilterOnFindings(t *testing.T) {
	srv := statusServer(t)
	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, StatusFilter: mustFilter(t, "200,500-599")})
	if err := f.FuzzURL(srv.URL+"/", []string{"ok", "admin", "boom"}, false); err != nil {
		t.Fatal(err)
	}
	if got := paramsOf(w.res); got != "boom=500 ok=200" {
		t.Errorf("results = %q", got)
	}
	if n := f.stats.VulnerableURLs + f.stats.ReflectedURLs; n != 2 {
		t.Errorf("stats count %d findings, want 2", n)
	}
}

// Without -vf the generated URLs are the results, so -fs has to request them.
func TestStatusFilterOnGeneratedURLs(t *testing.T) {
	srv := statusServer(t)
	f, w := newTestFuzzer(t, FuzzOptions{StatusFilter: mustFilter(t, "403")})
	if err := f.FuzzURL(srv.URL+"/", []string{"ok", "admin", "boom"}, false); err != nil {
		t.Fatal(err)
	}
	if got := paramsOf(w.res); got != "admin=403" || w.res[0].Type != "fuzzed" {
		t.Errorf("results = %q (%+v)", got, w.res)
	}
}

// A chunk's status says nothing about its parameters' own status.
func TestStatusFilterAppliesAfterChunkSplit(t *testing.T) {
	srv := statusServer(t)
	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ChunkSize: 3, StatusFilter: mustFilter(t, "200")})
	if err := f.FuzzURL(srv.URL+"/", []string{"ok", "admin", "fine"}, false); err != nil {
		t.Fatal(err)
	}
	if got := paramsOf(w.res); got != "fine=200 ok=200" {
		t.Errorf("results = %q", got)
	}
}
