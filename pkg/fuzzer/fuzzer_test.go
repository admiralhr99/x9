package fuzzer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/client"
)

type memWriter struct {
	mu  sync.Mutex
	res []models.FuzzResult
}

func (w *memWriter) Write(r models.FuzzResult) {
	w.mu.Lock()
	w.res = append(w.res, r)
	w.mu.Unlock()
}
func (w *memWriter) Close() {}

func (w *memWriter) byType(typ string) []models.FuzzResult {
	var out []models.FuzzResult
	for _, r := range w.res {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

func newTestFuzzer(t *testing.T, opts FuzzOptions) (*Fuzzer, *memWriter) {
	t.Helper()
	c, err := client.New(client.Options{Timeout: 5})
	if err != nil {
		t.Fatal(err)
	}
	if opts.FuzzValues == nil {
		opts.FuzzValues = []string{"<b/x9mark"}
	}
	if opts.GenerationStrategy == "" {
		opts.GenerationStrategy = "combine"
	}
	if opts.ValueStrategy == "" {
		opts.ValueStrategy = "suffix"
	}
	if opts.ParamTypes == "" {
		opts.ParamTypes = "all"
	}
	w := &memWriter{}
	return New(c, w, opts, models.NewStats()), w
}

// Regression: every path without a query got a "/" appended
// (/search.php -> /search.php/), which hits a different route.
func TestFuzzURLKeepsPath(t *testing.T) {
	f, w := newTestFuzzer(t, FuzzOptions{})
	if err := f.FuzzURL("https://t.com/search.php", []string{"q"}, false); err != nil {
		t.Fatal(err)
	}
	if len(w.res) == 0 {
		t.Fatal("no results")
	}
	for _, r := range w.res {
		if !strings.HasPrefix(r.URL, "https://t.com/search.php?") {
			t.Errorf("path changed: %s", r.URL)
		}
	}
	// A bare host still gets a root path.
	f2, w2 := newTestFuzzer(t, FuzzOptions{})
	f2.FuzzURL("https://t.com", []string{"q"}, false)
	if len(w2.res) == 0 || !strings.HasPrefix(w2.res[0].URL, "https://t.com/?") {
		t.Errorf("bare host: %+v", w2.res)
	}
}

// Regression: the -diff baseline was always learned with GET+query, so body
// fuzzing against a POST-only endpoint flagged every param as "reacted".
func TestDiffBaselineUsesInjectPoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			fmt.Fprint(w, "no")
			return
		}
		r.ParseForm()
		if r.PostForm.Get("debug") != "" {
			fmt.Fprint(w, "ok plus a lot of extra debug output here")
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, DiffDetect: true, InjectPoint: PointBody})
	if err := f.FuzzURL(srv.URL+"/login", []string{"user", "debug", "foo"}, false); err != nil {
		t.Fatal(err)
	}
	reacted := w.byType("reacted")
	if len(reacted) != 1 || reacted[0].Parameter != "debug" {
		t.Fatalf("reacted = %+v, want only debug", reacted)
	}
}

// Regression: -X was ignored for query injection.
func TestMethodOverrideQuery(t *testing.T) {
	var mu sync.Mutex
	methods := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		methods[r.Method]++
		mu.Unlock()
		fmt.Fprint(w, r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, Method: "POST"})
	f.FuzzURL(srv.URL+"/p", []string{"q"}, false)
	if methods["GET"] != 0 || methods["POST"] == 0 {
		t.Fatalf("methods = %v, want POST only", methods)
	}
	if d := w.byType("dangerous"); len(d) != 1 || d[0].ResponseSize == 0 {
		t.Errorf("results = %+v (want one dangerous result with ResponseSize set)", w.res)
	}
}

// Regression: parameterCache, Stats.ParameterTypes and the detector cache were
// shared by workers without locking ("concurrent map writes"). Run with -race.
func TestFuzzURLsConcurrentExtract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<form><input type="hidden" name="csrf" value="1"><input name="user"></form><p>%s</p>`, r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ExtractParams: true, ConcurrentScans: 8, NoProgress: true})
	var urls []string
	for i := 0; i < 24; i++ {
		urls = append(urls, fmt.Sprintf("%s/s?q=a%d", srv.URL, i))
	}
	f.FuzzURLs(urls, []string{"x"}, false)
	if len(w.byType("dangerous")) != 24 {
		t.Errorf("dangerous = %d, want 24", len(w.byType("dangerous")))
	}
}

// An unreachable host is abandoned after a few network errors instead of
// timing out on every param x value combination.
func TestDeadHostCutoff(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	addr := srv.URL
	srv.Close() // connection refused from now on

	f, _ := newTestFuzzer(t, FuzzOptions{VerifyInjection: true})
	params := make([]string, 50)
	for i := range params {
		params[i] = fmt.Sprintf("p%d", i)
	}
	if err := f.FuzzURL(addr+"/x", params, false); err == nil {
		t.Fatal("expected an error for an unreachable host")
	}
	if got := f.stats.TotalInjections; got != 50 {
		t.Fatalf("injections = %d", got)
	}
}

// Regression: -diff flagged every parameter on pages that echo the request
// query (pagination/sort links, form actions). The baseline probes use a
// 12-char name and value "1", so the echoed query had a different length for
// every real parameter and payload.
func TestDiffIgnoresQueryEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<a href="/s?%s&amp;page=2">next</a> <a href="/s?%s">sort</a>`,
			strings.ReplaceAll(r.URL.RawQuery, "&", "&amp;"), r.URL.RawQuery)
		if r.URL.Query().Get("debug") != "" {
			fmt.Fprint(w, "plus a lot of extra debug output here")
		}
	}))
	defer srv.Close()

	for _, gs := range []string{"combine", "add", "replace"} {
		f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, DiffDetect: true, GenerationStrategy: gs})
		if err := f.FuzzURL(srv.URL+"/s?q=foo&lang=en", []string{"user", "debug", "foo"}, false); err != nil {
			t.Fatal(err)
		}
		reacted := w.byType("reacted")
		if len(reacted) != 1 || reacted[0].Parameter != "debug" {
			var got []string
			for _, r := range reacted {
				got = append(got, r.Parameter+" ("+r.DiffReason+")")
			}
			t.Errorf("%s: reacted = %v, want only debug", gs, got)
		}
	}
}

// Regression: the detector computed a context sample (sized by -ms) but it was
// never copied onto the result, so -ms had no visible effect.
func TestResultCarriesSample(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, MaxSampleLength: 200})
	f.FuzzURL(srv.URL+"/p", []string{"q"}, false)
	d := w.byType("dangerous")
	if len(d) != 1 || !strings.Contains(d[0].Sample, "<b/x9mark") {
		t.Fatalf("results = %+v, want one dangerous result with a sample", w.res)
	}
}

// Regression: a response was searched for every -v value, not only the one that
// was sent, so x9mark" counted as reflected when the server dropped its quote.
func TestOnlyTheSentValueCounts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>%s</p>", strings.ReplaceAll(r.FormValue("q"), `"`, ""))
	}))
	defer srv.Close()
	for _, size := range []int{1, 5} {
		f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ChunkSize: size, FuzzValues: []string{"x9mark", `x9mark"`}})
		f.FuzzURL(srv.URL+"/p", []string{"q", "other"}, false)
		var got []string
		for _, r := range w.res {
			got = append(got, r.Type+" "+r.Parameter+"="+r.Payload)
		}
		if strings.Join(got, ", ") != "reflected q=x9mark" {
			t.Errorf("chunks of %d: got %v, want only the value without a quote", size, got)
		}
	}
}
