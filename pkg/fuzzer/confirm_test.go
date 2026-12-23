package fuzzer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

func manyParams(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("word%d", i)
	}
	return out
}

// reacted fuzzes a server with -vf -diff and returns the reported parameters
// and the number of requests.
func reacted(t *testing.T, o FuzzOptions, params []string, h func(w http.ResponseWriter, r *http.Request, n int32)) (string, int32) {
	t.Helper()
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h(w, r, n.Add(1)) }))
	defer srv.Close()
	o.VerifyInjection, o.DiffDetect, o.ConcurrentScans = true, true, 1
	f, w := newTestFuzzer(t, o)
	f.FuzzURL(srv.URL+"/p", params, false)
	var got []string
	for _, r := range w.byType("reacted") {
		got = append(got, r.Parameter)
	}
	sort.Strings(got)
	return strings.Join(got, " "), n.Load()
}

// debugPage changes for one real parameter.
func debugPage(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, "<p>hello</p>")
	if r.FormValue("debug") != "" {
		fmt.Fprint(w, "<pre>a long trace of everything</pre>")
	}
}

func TestReactedIsConfirmed(t *testing.T) {
	params := append(manyParams(20), "debug", "pid")
	var unlucky, mixed atomic.Int32
	for _, c := range []struct {
		name string
		want string
		h    func(w http.ResponseWriter, r *http.Request, n int32)
	}{
		{"steady page", "debug", func(w http.ResponseWriter, r *http.Request, n int32) { debugPage(w, r) }},
		{"now and then an error", "debug", func(w http.ResponseWriter, r *http.Request, n int32) {
			if n%7 == 0 && r.FormValue("debug") == "" {
				w.WriteHeader(503)
				return
			}
			debugPage(w, r)
		}},
		{"the same request fails twice", "debug", func(w http.ResponseWriter, r *http.Request, n int32) {
			if r.FormValue("word3") != "" && unlucky.Add(1) <= 2 {
				w.WriteHeader(503)
				return
			}
			debugPage(w, r)
		}},
		{"it works again, but the check fails", "debug", func(w http.ResponseWriter, r *http.Request, n int32) {
			madeUp := strings.HasPrefix(r.URL.RawQuery, "x9") && mixed.Load() == 2
			if madeUp || (r.FormValue("word3") != "" && mixed.Add(1) != 2) {
				w.WriteHeader(503)
				return
			}
			debugPage(w, r)
		}},
		{"client gets blocked", "", func(w http.ResponseWriter, r *http.Request, n int32) {
			if n > 10 {
				w.WriteHeader(403)
				return
			}
			debugPage(w, r)
		}},
		{"page echoes parameter names", "debug", func(w http.ResponseWriter, r *http.Request, n int32) {
			for name := range r.URL.Query() {
				fmt.Fprintf(w, "<p>unknown filter: %s</p>", name)
			}
			debugPage(w, r)
		}},
		{"payload is blocked", "", func(w http.ResponseWriter, r *http.Request, n int32) {
			if strings.Contains(r.URL.RawQuery, "x9mark") {
				w.WriteHeader(403)
				return
			}
			debugPage(w, r)
		}},
	} {
		if got, _ := reacted(t, FuzzOptions{}, params, c.h); got != c.want {
			t.Errorf("%s: reacted = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestConfirmationAtEveryInjectPoint(t *testing.T) {
	for _, point := range []string{PointQuery, PointBody, PointJSON, PointHeader} {
		for _, size := range []int{1, 5} {
			h := func(real bool) func(http.ResponseWriter, *http.Request, int32) {
				return func(w http.ResponseWriter, r *http.Request, _ int32) {
					dump, _ := httputil.DumpRequest(r, true)
					sent := string(dump)
					if strings.Contains(strings.ToLower(sent), "debug") == real && strings.Contains(sent, "x9mark") {
						w.WriteHeader(500)
					}
				}
			}
			o := FuzzOptions{InjectPoint: point, ChunkSize: size}
			if got, _ := reacted(t, o, append(manyParams(6), "debug"), h(true)); got != "debug" {
				t.Errorf("%s, chunks of %d: reacted = %q, want debug", point, size, got)
			}
			if got, _ := reacted(t, o, manyParams(6), h(false)); got != "" {
				t.Errorf("%s, chunks of %d: reacted = %q for a payload any name triggers", point, size, got)
			}
		}
	}
}

// Confirming costs requests for candidates only.
func TestQuietPageCostsNothingExtra(t *testing.T) {
	_, n := reacted(t, FuzzOptions{LearnRequests: 3}, manyParams(20), func(w http.ResponseWriter, r *http.Request, _ int32) { debugPage(w, r) })
	if n != 3+20 {
		t.Errorf("%d requests, want 23", n)
	}
}

// A server that refuses long requests hides everything in a chunk.
func TestChunkShrinksToWhatTheServerAccepts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.RawQuery) > 300 {
			w.WriteHeader(http.StatusRequestURITooLong)
			return
		}
		fmt.Fprintf(w, "<p>%s</p>", r.FormValue("q"))
	}))
	defer srv.Close()
	for _, diff := range []bool{false, true} {
		f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, DiffDetect: diff, ChunkSize: 40})
		f.FuzzURL(srv.URL+"/p", append(manyParams(60), "q"), false)
		var got []string
		for _, r := range w.res {
			got = append(got, r.Type+":"+r.Parameter)
		}
		if strings.Join(got, " ") != "dangerous:q" {
			t.Errorf("diff %v: got %v, want [dangerous:q]", diff, got)
		}
	}
}

// Regression: with -ck the pairs of a chunk were not recognised as an echo of
// the request, so a page that lists them looked changed and was checked again.
func TestEchoOfAChunk(t *testing.T) {
	r := models.FuzzResult{
		URL: "https://t.com/p?a=x&aa=x&b=x", Parameter: "b,a,aa", ChunkParams: []string{"b", "a", "aa"},
	}
	if n := echoFreeLen("<i>aa=x</i><i>b=x</i><i>a=x</i>", r); n != len("<i></i><i></i><i></i>") {
		t.Errorf("%d bytes left, want 21", n)
	}
}

// The size check is for the added parameters: a page's own are sent one at a time.
func TestNoSizeCheckWithoutAChunk(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.Add(1) }))
	defer srv.Close()
	f, _ := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ChunkSize: 5})
	f.FuzzURL(srv.URL+"/p?a=1&b=2&c=3", []string{"added"}, false)
	if n.Load() != 4 {
		t.Errorf("%d requests for 4 parameters", n.Load())
	}
}
