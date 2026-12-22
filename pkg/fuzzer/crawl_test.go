package fuzzer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// pageServer serves fixed pages and counts requests per path.
func pageServer(t *testing.T, pages map[string]string) (string, func(string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		body, ok := pages[r.URL.Path]
		if !ok {
			w.WriteHeader(404)
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func(path string) int { mu.Lock(); defer mu.Unlock(); return hits[path] }
}

// typesFor lists the parameters generated for one path as "name:type".
func typesFor(w *memWriter, prefix string) string {
	seen := map[string]bool{}
	var out []string
	for _, r := range w.res {
		k := r.Parameter + ":" + r.ParameterType
		if strings.HasPrefix(r.URL, prefix+"?") && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// Regression: -e read only the first page of each host and tested its fields
// on all the others, whose own fields were never found.
func TestExtractReadsEveryPage(t *testing.T) {
	base, hits := pageServer(t, map[string]string{
		"/one": `<input name="alpha">`, "/two": `<input name="beta">`,
	})
	f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, ConcurrentScans: 1})
	f.FuzzURLs([]string{base + "/one", base + "/two", base + "/two"}, nil, false)
	if got := typesFor(w, base+"/one"); got != "alpha:normal" {
		t.Errorf("/one tested %q", got)
	}
	if got := typesFor(w, base+"/two"); got != "beta:normal" {
		t.Errorf("/two tested %q", got)
	}
	if n := hits("/two"); n != 1 {
		t.Errorf("/two fetched %d times, want 1", n)
	}
}

var crawlSite = map[string]string{
	"/start": `<input name="own"><a href="a?x=1&amp;y=2">a</a> <a href="/start#top">self</a> <a href="/logo.png">i</a>
		<a href="https://other.invalid/z">ext</a> <a href="/account/logout">bye</a> <a href="/item?action=delete&id=4">rm</a>
		<a href="javascript:void(0)">js</a> <a href="mailto:a@b.c">m</a>`,
	"/a": `<input name="fa"><input type="hidden" name="ha"><a href="/b">b</a>`,
	"/b": `<input name="fb"><a href="/start">back</a>`,
}

func TestCrawlDepth(t *testing.T) {
	for depth, want := range map[int]string{
		0: "own:normal x:reusable y:reusable",
		1: "own:normal x:reusable y:reusable",
		2: "fa:reusable ha:hidden own:normal x:reusable y:reusable",
		3: "fa:reusable fb:reusable ha:hidden own:normal x:reusable y:reusable",
		9: "fa:reusable fb:reusable ha:hidden own:normal x:reusable y:reusable",
	} {
		base, hits := pageServer(t, crawlSite)
		f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, CrawlDepth: depth})
		if err := f.FuzzURL(base+"/start", nil, false); err != nil {
			t.Fatal(err)
		}
		// "action" and "id" come from the delete link itself, on every depth.
		got := strings.NewReplacer("action:reusable ", "", "id:reusable ", "").Replace(typesFor(w, base+"/start"))
		if got != want {
			t.Errorf("depth %d tested %q, want %q", depth, got, want)
		}
		for _, r := range w.res {
			if !strings.HasPrefix(r.URL, base+"/start?") {
				t.Errorf("depth %d: crawled page became a target: %s", depth, r.URL)
			}
		}
		if n := hits("/start"); n != 1 {
			t.Errorf("depth %d: /start fetched %d times", depth, n)
		}
		for _, p := range []string{"/logo.png", "/account/logout", "/item"} {
			if hits(p) != 0 {
				t.Errorf("depth %d: crawler requested %s", depth, p)
			}
		}
	}
}

// Two input URLs that link to the same pages share the crawl's requests.
func TestCrawlSharesPages(t *testing.T) {
	base, hits := pageServer(t, map[string]string{
		"/1": `<a href="/shared">s</a>`, "/2": `<a href="/shared">s</a>`, "/shared": `<input name="s">`,
	})
	f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, CrawlDepth: 2, ConcurrentScans: 4})
	f.FuzzURLs([]string{base + "/1", base + "/2"}, nil, false)
	if typesFor(w, base+"/1") != "s:reusable" || typesFor(w, base+"/2") != "s:reusable" {
		t.Errorf("results = %v", urlsOf(w.res))
	}
	if n := hits("/shared"); n != 1 {
		t.Errorf("/shared fetched %d times, want 1", n)
	}
}

// An endless site (calendar, generated paths) must not run forever.
func TestCrawlIsBounded(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		fmt.Fprintf(w, `<a href="%s/x">1</a><a href="%s/y">2</a>`, r.URL.Path, r.URL.Path)
	}))
	defer srv.Close()
	f, _ := newTestFuzzer(t, FuzzOptions{ExtractParams: true, CrawlDepth: 1000})
	if err := f.FuzzURL(srv.URL+"/s", nil, false); err != nil {
		t.Fatal(err)
	}
	if got := n.Load(); got != 1+maxCrawlPages {
		t.Errorf("%d requests, want the page plus %d crawled", got, maxCrawlPages)
	}
}

// The page cache lives for the whole run, so it must hold a page's distinct
// parameters and not the page itself (names and values cut out of the body
// would keep all of it in memory).
func TestPageCacheStaysSmall(t *testing.T) {
	const pageSize, count = 1 << 18, 16
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat(`<a href="/p?dup=1">x</a>`, 50), "https://t.com/?abs=1 ")
		fmt.Fprint(w, strings.Repeat("x", pageSize))
	}))
	defer srv.Close()
	f, _ := newTestFuzzer(t, FuzzOptions{ExtractParams: true, CrawlDepth: 2})

	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	for i := range count {
		pg := f.readPages([]string{fmt.Sprintf("%s/%d", srv.URL, i)})[0]
		if len(pg.params) != 2 {
			t.Fatalf("%d parameters kept, want dup and abs once each", len(pg.params))
		}
	}
	if grown := int64(heap()) - int64(before); grown > count*pageSize/4 {
		t.Errorf("cache of %d pages holds %d KB", count, grown>>10)
	}
	runtime.KeepAlive(f)
}

func TestUnsafeLinksAreFoundWhenEncoded(t *testing.T) {
	start, _ := url.Parse("https://t.example/")
	for link, want := range map[string]bool{
		"http://t.example/list":                 false, // would send cookies unencrypted
		"https://t.example/list?do=show":        true,
		"https://t.example/list?q=100%25":       true,
		"https://t.example/list?do=delete":      false,
		"https://t.example/list?do=%64elete":    false,
		"https://t.example/list?do=log%2Dout":   false,
		"https://t.example/%6Cogout":            false,
		"https://t.example/list?do=%zz&a=%64el": false, // not decodable
		"https://t.example/list?do=Log+out":     false,
	} {
		if got := crawlable(start, link); got != want {
			t.Errorf("crawlable(%s) = %v", link, got)
		}
	}
}
