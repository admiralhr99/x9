package fuzzer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

// tested maps "path param" -> parameter_type for every generated request.
func tested(t *testing.T, res []models.FuzzResult) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, r := range res {
		u, err := url.Parse(r.URL)
		if err != nil {
			t.Fatal(err)
		}
		out[u.Host+u.Path+" "+r.Parameter] = r.ParameterType
	}
	return out
}

var siteURLs = []string{
	"https://a.example/path1/?param1=value1&param2=value2",
	"https://a.example/pathx/file.php?param3=value3&param4=value4",
	"https://b.example/other?zzz=1",
}

func TestClassificationAcrossSite(t *testing.T) {
	f, w := newTestFuzzer(t, FuzzOptions{NoProgress: true})
	f.FuzzURLs(siteURLs, []string{"param3", "redirect"}, false)
	got := tested(t, w.res)

	want := map[string]string{
		"a.example/path1/ param1":         TypeNormal,
		"a.example/path1/ param3":         TypeReusable, // wordlist name used elsewhere on the site
		"a.example/path1/ redirect":       TypeHidden,   // wordlist name never seen on the site
		"a.example/pathx/file.php param3": TypeNormal,
		"b.example/other param3":          TypeHidden, // a.example's names don't leak to b.example
	}
	for k, typ := range want {
		if got[k] != typ {
			t.Errorf("%s: type %q, want %q", k, got[k], typ)
		}
	}
	if _, ok := got["a.example/path1/ param4"]; ok {
		t.Error("param4 reused on /path1/ without -rp")
	}
}

func TestReuseParams(t *testing.T) {
	f, w := newTestFuzzer(t, FuzzOptions{NoProgress: true, ReuseParams: true})
	f.FuzzURLs(siteURLs, nil, false)
	got := tested(t, w.res)

	for _, k := range []string{"a.example/path1/ param3", "a.example/path1/ param4",
		"a.example/pathx/file.php param1", "a.example/pathx/file.php param2"} {
		if got[k] != TypeReusable {
			t.Errorf("%s: type %q, want reusable", k, got[k])
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "b.example") && k != "b.example/other zzz" {
			t.Errorf("cross-site reuse: %s", k)
		}
	}
	// A reused parameter is added next to the page's own, which keep their values.
	for _, r := range w.res {
		if r.Parameter == "param3" && strings.Contains(r.URL, "/path1/") &&
			!strings.Contains(r.URL, "param1=value1") {
			t.Errorf("reuse dropped the page's own params: %s", r.URL)
		}
	}
}

// -pt external used to select every -p name; it still does now that they are
// typed hidden or reusable.
func TestParamTypesExternalAlias(t *testing.T) {
	f, w := newTestFuzzer(t, FuzzOptions{NoProgress: true, ParamTypes: "external"})
	f.FuzzURLs(siteURLs[:2], []string{"param3", "redirect"}, false)
	var names []string
	for k := range tested(t, w.res) {
		if strings.HasPrefix(k, "a.example/path1/") {
			names = append(names, strings.Fields(k)[1])
		}
	}
	sort.Strings(names)
	if strings.Join(names, ",") != "param3,redirect" {
		t.Errorf("-pt external on /path1/ tested %v, want [param3 redirect]", names)
	}

	f2, w2 := newTestFuzzer(t, FuzzOptions{NoProgress: true, ParamTypes: "hidden"})
	f2.FuzzURLs(siteURLs[:2], []string{"param3", "redirect"}, false)
	for k := range tested(t, w2.res) {
		if !strings.HasSuffix(k, " redirect") {
			t.Errorf("-pt hidden tested %s", k)
		}
	}
}

func TestChunkGeneration(t *testing.T) {
	for _, gs := range []string{"combine", "replace"} {
		f, w := newTestFuzzer(t, FuzzOptions{NoProgress: true, ChunkSize: 2, GenerationStrategy: gs})
		f.FuzzURL("https://t.example/p?id=1", []string{"a", "b", "c", "d", "e"}, false)
		var params []string
		for _, r := range w.res {
			params = append(params, r.Parameter)
			u, _ := url.Parse(r.URL)
			q := u.Query()
			if r.Parameter == "a,b" {
				if q.Get("a") != "<b/x9mark" || q.Get("b") != "<b/x9mark" || len(r.ChunkParams) != 2 || r.Payload != "<b/x9mark" {
					t.Errorf("%s: chunk request %+v", gs, r)
				}
				if keep := q.Get("id") == "1"; keep != (gs == "combine") {
					t.Errorf("%s: id kept=%v in %s", gs, keep, r.URL)
				}
			}
		}
		// The URL's own parameter is still tested alone; e is a chunk of one.
		if got := strings.Join(params, " "); got != "id a,b c,d e" {
			t.Errorf("%s: requests = %q", gs, got)
		}
	}
}

func TestChunkHitIsAttributed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		fmt.Fprintf(w, "<p>%s</p>", q.Get("b"))
		if q.Get("x") != "" && q.Get("y") != "" { // reflects only with both present
			fmt.Fprint(w, q.Get("x"))
		}
	}))
	defer srv.Close()

	f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ChunkSize: 3})
	f.FuzzURL(srv.URL+"/p", []string{"a", "b", "c", "x", "y"}, false)
	var got []string
	for _, r := range w.byType("dangerous") {
		got = append(got, r.Parameter)
	}
	sort.Strings(got)
	// a,b,c is split and only b reported; x,y needs both, so the chunk stands.
	if strings.Join(got, " ") != "b x,y" {
		t.Fatalf("dangerous = %v, want [b x,y]", got)
	}
}

func TestCustomPatternsReachDetector(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<p>ok</p><!-- q=%s -->", r.URL.Query().Get("q"))
	}))
	defer srv.Close()

	for _, withPattern := range []bool{false, true} {
		// A plain marker: the built-in checks see only body text here.
		opts := FuzzOptions{VerifyInjection: true, FuzzValues: []string{"x9plain"}}
		if withPattern {
			opts.CustomPatterns = map[string]string{"html_comment": `<!--[^>]*FUZZ`}
		}
		f, w := newTestFuzzer(t, opts)
		f.FuzzURL(srv.URL+"/?q=1", nil, false)
		d := w.byType("dangerous")
		if withPattern && (len(d) == 0 || d[0].ReflectionType != "custom:html_comment") {
			t.Errorf("with -cp: dangerous = %+v", d)
		}
		if !withPattern && len(d) != 0 {
			t.Errorf("without -cp: dangerous = %+v", d)
		}
	}
}

// Chunks are built separately for each injection point; a hit must still be
// traced to the one parameter that reflects.
func TestChunkInjectPoints(t *testing.T) {
	for _, point := range []string{PointBody, PointJSON, PointHeader} {
		t.Run(point, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				var v string
				switch point {
				case PointBody:
					v = r.PostFormValue("X-B")
				case PointJSON:
					var obj map[string]string
					if err := json.NewDecoder(r.Body).Decode(&obj); err != nil {
						t.Errorf("bad JSON body: %v", err)
					}
					v = obj["X-B"]
				case PointHeader:
					v = r.Header.Get("X-B")
				}
				fmt.Fprintf(w, "<p>%s</p>", v)
			}))
			defer srv.Close()

			f, w := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ChunkSize: 3, InjectPoint: point})
			f.FuzzURL(srv.URL+"/p", []string{"X-A", "X-B", "X-C", "X-D", "X-E", "X-F"}, false)
			d := w.byType("dangerous")
			if len(d) != 1 || d[0].Parameter != "X-B" || d[0].InjectPoint != point {
				t.Fatalf("dangerous = %+v, want only X-B", d)
			}
			// One to see whether the server takes three at once, two chunks,
			// then the three parameters of the one that hit.
			if n := requests.Load(); n != 6 {
				t.Errorf("sent %d requests, want 6", n)
			}
		})
	}
}
