package fuzzer

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/admiralhr99/x9/pkg/browser"
)

// fakeRenderer returns prepared pages by path.
type fakeRenderer struct {
	base  string
	pages map[string]*browser.Page
	calls atomic.Int32
}

func (r *fakeRenderer) Render(url string) (*browser.Page, error) {
	r.calls.Add(1)
	p := r.pages[strings.TrimPrefix(url, r.base)]
	if p == nil {
		return nil, errors.New("tab crashed")
	}
	return p, nil
}

func rendered(url, source, dom string) *browser.Page {
	return &browser.Page{URL: url, Status: 200, Source: source, Documents: []browser.Document{{URL: url, HTML: dom}}}
}

func TestExtractFromRenderedPage(t *testing.T) {
	base, hits := pageServer(t, map[string]string{"/app": `<input name="plain">`})
	p := rendered(base+"/app", `<input name="removed_later">`, `<input name="built"><input type="hidden" name="csrf" value="x">`)
	p.Documents = append(p.Documents,
		browser.Document{URL: base + "/frame", HTML: `<input name="in_frame">`},
		browser.Document{URL: "about:srcdoc", HTML: `<input name="in_srcdoc">`},
		browser.Document{URL: "https://ads.example/", HTML: `<input name="advert">`})
	p.Scripts = []browser.Script{
		{URL: base + "/app.js", Source: `fetch("/api?from_js=1")`},
		{URL: "", Source: `params.get("from_eval")`},
		{URL: "https://static.app-cdn.example/main.js", Source: `fetch("/api?from_cdn=1")`},
		{URL: "https://www.googletagmanager.com/gtm.js", Source: `fetch("/collect?tracker=1")`},
	}
	p.Requests = []string{base + "/app", base + "/api?from_request=1", "https://tracker.example/collect?tid=1"}
	r := &fakeRenderer{base: base, pages: map[string]*browser.Page{"/app": p}}
	f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, ConcurrentScans: 2, Renderer: r})
	f.FuzzURLs([]string{base + "/app"}, nil, false)
	want := "built:normal csrf:hidden from_cdn:reusable from_eval:reusable from_js:reusable from_request:reusable in_frame:normal in_srcdoc:normal removed_later:normal"
	if got := typesFor(w, base+"/app"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if n := hits("/app"); n != 0 {
		t.Errorf("page also requested %d times without the browser", n)
	}
}

func TestCrawlFollowsRenderedLinks(t *testing.T) {
	base, _ := pageServer(t, nil)
	r := &fakeRenderer{base: base, pages: map[string]*browser.Page{
		"/":        rendered(base+"/", `<div id="root"></div>`, `<a href="/account">a</a><a href="/logout">x</a>`),
		"/account": rendered(base+"/account", ``, `<input name="iban">`),
	}}
	f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, CrawlDepth: 2, ConcurrentScans: 2, Renderer: r})
	f.FuzzURLs([]string{base + "/"}, nil, false)
	if got := typesFor(w, base+"/"); got != "iban:reusable" {
		t.Errorf("got %q", got)
	}
	if n := r.calls.Load(); n != 2 {
		t.Errorf("%d pages rendered, want 2", n)
	}
}

// A page the browser cannot load is read the plain way.
func TestRenderFailureFallsBack(t *testing.T) {
	base, _ := pageServer(t, map[string]string{"/app": `<input name="plain">`})
	f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, ConcurrentScans: 1, Renderer: &fakeRenderer{base: base}})
	f.FuzzURLs([]string{base + "/app"}, nil, false)
	if got := typesFor(w, base+"/app"); got != "plain:normal" {
		t.Errorf("got %q", got)
	}
}
