package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/rod/lib/launcher"
)

// running limits the tests that use a browser at the same time.
var running = make(chan struct{}, 4)

// parallel lets a test run next to the others.
func parallel(t *testing.T) {
	t.Parallel()
	running <- struct{}{}
	t.Cleanup(func() { <-running })
}

func start(t *testing.T, o Options) *Browser {
	t.Helper()
	if _, ok := launcher.LookPath(); !ok {
		t.Skip("no Chrome or Chromium installed")
	}
	if o.Timeout == 0 {
		o.Timeout = 8 * time.Second
	}
	if o.Quiet == 0 {
		o.Quiet = 500 * time.Millisecond
	}
	o.SkipSSLVerify = true
	o.NoSandbox = os.Geteuid() == 0 // these pages are the tests' own
	b, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

// site serves fixed pages and records the requests it gets.
type site struct {
	URL string
	mu  sync.Mutex
	got []*http.Request
}

func serve(t *testing.T, routes map[string]string, special http.HandlerFunc) *site {
	t.Helper()
	s := &site{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.got = append(s.got, r)
		s.mu.Unlock()
		if body, ok := routes[r.URL.Path]; ok {
			switch {
			case strings.HasSuffix(r.URL.Path, ".js"):
				w.Header().Set("Content-Type", "text/javascript")
			case strings.HasPrefix(r.URL.Path, "/api"):
				w.Header().Set("Content-Type", "application/json")
			default:
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
			}
			fmt.Fprint(w, body)
		} else if special != nil {
			special(w, r)
		} else {
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	return s
}

func (s *site) request(path string) *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.got {
		if r.URL.Path == path {
			return r
		}
	}
	return nil
}

func (p *Page) all() string {
	var sb strings.Builder
	for _, d := range p.Documents {
		sb.WriteString(d.HTML)
	}
	return sb.String()
}

// script returns the source of the scripts loaded from url.
func (p *Page) script(url string) string {
	var sb strings.Builder
	for _, s := range p.Scripts {
		if s.URL == url {
			sb.WriteString(s.Source)
		}
	}
	return sb.String()
}

func render(t *testing.T, b *Browser, url string) *Page {
	t.Helper()
	p, err := b.Render(url)
	if err != nil {
		t.Fatalf("%s: %s", url, err)
	}
	return p
}

func TestRendersWhatScriptsBuild(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{
		"/spa": `<!doctype html><div id="app">Loading</div><script src="/app.js"></script>`,
		"/app.js": `const app = document.getElementById("app");
			fetch("/api/fields?from=spa").then(r => r.json()).then(names => {
				app.innerHTML = names.map(n => '<input name="' + n + '">').join("") + '<a href="/next?tab=1&amp;page=2">n</a>';
			});
			setTimeout(() => { const i = document.createElement("input"); i.name = "late"; app.after(i); }, 700);
			class Box extends HTMLElement { connectedCallback() {
				this.attachShadow({mode: "closed"}).innerHTML = '<input name="in_closed_shadow">'; } }
			customElements.define("my-box", Box); document.body.append(document.createElement("my-box"));
			const f = document.createElement("iframe"); f.src = "/frame"; document.body.append(f);`,
		"/api/fields": `["one", "two"]`,
		"/frame":      `<input name="in_frame">`,
	}, nil)
	p := render(t, start(t, Options{Quiet: time.Second}), s.URL+"/spa")
	for _, want := range []string{`name="one"`, `name="two"`, `name="late"`, `name="in_closed_shadow"`, `name="in_frame"`, `/next?tab=1&amp;page=2`} {
		if !strings.Contains(p.all(), want) {
			t.Errorf("rendered page lacks %s", want)
		}
	}
	if !strings.Contains(p.Source, "Loading") || strings.Contains(p.Source, `name="one"`) {
		t.Errorf("Source is not what the server sent: %q", p.Source)
	}
	if p.Status != 200 || p.URL != s.URL+"/spa" {
		t.Errorf("status %d, URL %s", p.Status, p.URL)
	}
	if !strings.Contains(strings.Join(p.Requests, " "), "/api/fields?from=spa") {
		t.Errorf("requests = %v", p.Requests)
	}
	if src := p.script(s.URL + "/app.js"); !strings.Contains(src, `customElements.define`) {
		t.Errorf("app.js source missing (%d scripts)", len(p.Scripts))
	}
	if len(p.Documents) != 2 || p.Documents[1].URL != s.URL+"/frame" {
		t.Errorf("%d documents", len(p.Documents))
	}
}

func TestMarkupIsEscaped(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<p id="x"></p><script>x.textContent = '<input name="fake">'; x.title = 'a"b&c'</script>`}, nil)
	p := render(t, start(t, Options{}), s.URL+"/")
	if !strings.Contains(p.all(), `<p id="x" title="a&quot;b&amp;c">&lt;input name="fake"&gt;</p>`) {
		t.Errorf("text or attribute not escaped: %s", p.all())
	}
}

func TestHeadersCookiesAndUserAgent(t *testing.T) {
	parallel(t)
	other := serve(t, map[string]string{"/lib.js": `window.lib = 1`, "/moved.js": `window.moved = 1`}, nil)
	away := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	s := serve(t, map[string]string{
		"/":    `<script src="` + away + `/lib.js"></script><script src="/redirect"></script><script>fetch("/api"); document.title = document.cookie</script>`,
		"/api": `{}`,
	}, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, away+"/moved.js", http.StatusFound) })
	b := start(t, Options{UserAgent: "agent/9", Headers: map[string]string{"Authorization": "secret"}, Cookies: "sid=abc; theme=dark"})
	p := render(t, b, s.URL+"/")
	for _, path := range []string{"/", "/api"} {
		r := s.request(path)
		if r == nil || r.Header.Get("Authorization") != "secret" || r.UserAgent() != "agent/9" || !strings.Contains(r.Header.Get("Cookie"), "sid=abc") {
			t.Errorf("%s: headers %v", path, r)
		}
	}
	if !strings.Contains(p.all(), "theme=dark") {
		t.Error("scripts cannot see the cookies")
	}
	for _, path := range []string{"/lib.js", "/moved.js"} {
		if r := other.request(path); r == nil || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Errorf("%s: missing, or credentials sent to another host: %v", path, r)
		}
	}
}

// Pages that never settle are still read, at the timeout.
func TestPagesThatNeverSettle(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{
		"/hang":   `<input name="ok"><script>fetch("/slow")</script>`,
		"/image":  `<input name="ok"><img src="/slow">`,
		"/busy":   `<input name="ok"><script>setInterval(() => document.body.append("x"), 50)</script>`,
		"/dialog": `<script>alert(1); confirm("?"); prompt("?")</script><input name="ok">`,
		"/popup":  `<input name="ok"><script>window.open("/hang")</script>`,
		"/unload": `<input name="ok"><script>onbeforeunload = e => { e.preventDefault(); return "stay" }</script>`,
	}, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-r.Context().Done():
			case <-time.After(20 * time.Second):
			}
		}
	})
	b := start(t, Options{Timeout: 6 * time.Second, MaxTabs: 6})
	var wg sync.WaitGroup
	for _, path := range []string{"/hang", "/image", "/busy", "/dialog", "/popup", "/unload"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			begin := time.Now()
			p, err := b.Render(s.URL + path)
			if err != nil {
				t.Errorf("%s: %s", path, err)
			} else if !strings.Contains(p.all(), `name="ok"`) {
				t.Errorf("%s: not read: %s", path, p.all())
			}
			if d := time.Since(begin); d > 15*time.Second { // "/slow" takes 20
				t.Errorf("%s took %s", path, d)
			}
		}()
	}
	wg.Wait()
	if n := b.openTabs(); n != 0 {
		t.Errorf("%d tabs left open", n)
	}
}

func TestStaysOnTheSite(t *testing.T) {
	parallel(t)
	other := serve(t, map[string]string{"/": `<input name="elsewhere">`}, nil)
	away := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/"
	s := serve(t, map[string]string{
		"/js":    `<input name="here"><script>location.href = "` + away + `"</script>`,
		"/local": `<script>location.href = "/landed"</script>`, "/landed": `<input name="landed">`,
	}, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/landed", http.StatusFound) })
	b := start(t, Options{})
	if p := render(t, b, s.URL+"/js"); !strings.Contains(p.all(), `name="here"`) {
		t.Errorf("left the site: %s", p.all())
	}
	if other.request("/") != nil {
		t.Error("the other host was requested")
	}
	for _, path := range []string{"/local", "/redirect"} {
		if p := render(t, b, s.URL+path); !strings.Contains(p.all(), `name="landed"`) || p.URL != s.URL+"/landed" {
			t.Errorf("%s: got %s %s", path, p.URL, p.all())
		}
	}
}

func TestRenderErrors(t *testing.T) {
	parallel(t)
	s := serve(t, nil, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/file" {
			w.Header().Set("Content-Disposition", "attachment; filename=x.bin")
			fmt.Fprint(w, "data")
			return
		}
		w.WriteHeader(500)
		fmt.Fprint(w, `<input name="on_error_page">`)
	})
	dead := httptest.NewServer(nil)
	dead.Close()
	b := start(t, Options{Timeout: 3 * time.Second})
	for _, u := range []string{dead.URL + "/", s.URL + "/file"} {
		if p, err := b.Render(u); err == nil {
			t.Errorf("%s: no error (%+v)", u, p)
		}
	}
	if p := render(t, b, s.URL+"/boom"); p.Status != 500 || !strings.Contains(p.all(), "on_error_page") {
		t.Errorf("error page: %+v", p)
	}
	if _, err := New(Options{Path: "/no/such/chrome", NoSandbox: true}); err == nil || !strings.Contains(err.Error(), "/no/such/chrome") {
		t.Errorf("missing browser: %v", err)
	}
}

// A page whose script never returns cannot be read, but what the server sent can.
// Sites use "debugger" statements to hinder inspection.
func TestDebuggerStatementsDoNotStopThePage(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<body><script>
		setInterval("debugger", 50);
		debugger;
		document.body.innerHTML = '<input name="after_' + 'debugger">';</script>`}, nil)
	if p := render(t, start(t, Options{}), s.URL+"/"); len(p.Documents) == 0 || !strings.Contains(p.Documents[0].HTML, `<input name="after_debugger">`) {
		t.Errorf("the page stopped: %+v", p.Documents)
	}
}

func TestScriptThatNeverReturns(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<input name="sent"><script>while (true) {}</script>`, "/ok": `<input name="ok">`}, nil)
	b := start(t, Options{Timeout: 2 * time.Second})
	begin := time.Now()
	p := render(t, b, s.URL+"/")
	if !strings.Contains(p.Source, `name="sent"`) || p.Status != 200 {
		t.Errorf("source not kept: %+v", p)
	}
	if d := time.Since(begin); d > 15*time.Second { // "/slow" takes 20
		t.Errorf("took %s", d)
	}
	if p := render(t, b, s.URL+"/ok"); !strings.Contains(p.all(), `name="ok"`) {
		t.Error("the next page is not rendered")
	}
}

// All JavaScript that ran is returned, also code without a file of its own.
func TestScriptsWithoutAFile(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<script>
		eval("window.fromEval = 1; debugger");
		const el = document.createElement("script");
		el.src = URL.createObjectURL(new Blob(["window.fromBlob = 1"])); document.head.append(el); el.onload = () => el.remove();
		import("/lazy.js");</script>`, "/lazy.js": `export const lazy = "fromImport"`}, nil)
	p := render(t, start(t, Options{}), s.URL+"/")
	var all strings.Builder
	for _, sc := range p.Scripts {
		all.WriteString(sc.Source)
	}
	for _, want := range []string{"window.fromEval = 1; debugger", "window.fromBlob = 1", "fromImport"} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("no script with %q", want)
		}
	}
}

// Every request to the site is throttled, and images are answered locally.
func TestThrottleAndImages(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{
		"/":     `<img src="/pic?size=9" onload="document.title = 'loaded'"><script src="/a.js"></script><script src="/b.js"></script>`,
		"/a.js": ``, "/b.js": ``,
	}, nil)
	var calls atomic.Int32
	p := render(t, start(t, Options{Throttle: func() { calls.Add(1) }}), s.URL+"/")
	if s.request("/pic") != nil {
		t.Error("the image was requested")
	}
	if !strings.Contains(p.all(), "<title>loaded</title>") {
		t.Error("the image did not load for the page")
	}
	if !strings.Contains(strings.Join(p.Requests, " "), "/pic?size=9") {
		t.Errorf("image URL not recorded: %v", p.Requests)
	}
	if n := calls.Load(); n != 3 {
		t.Errorf("%d throttled requests, want 3: %v", n, p.Requests)
	}
}

// Waiting for the rate limit must not use up a page's time.
func TestSlowRateLimit(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{
		"/":        `<body><script src="/a.js"></script>`,
		"/a.js":    `const s = document.createElement("script"); s.src = "/b.js"; document.body.append(s)`,
		"/b.js":    `document.body.innerHTML = '<input name="built">'`,
		"/endless": `<body><input name="ok"><script>let n = 0; const next = () => fetch("/api?" + n++).finally(next); next()</script>`,
		"/api":     ``,
	}, nil)
	var turn sync.Mutex
	limit := func() { turn.Lock(); defer turn.Unlock(); time.Sleep(900 * time.Millisecond) }
	b := start(t, Options{Throttle: limit, Timeout: 1500 * time.Millisecond, Quiet: 200 * time.Millisecond})
	if p := render(t, b, s.URL+"/"); !strings.Contains(p.all(), `name="built"`) {
		t.Errorf("read before it was complete: %s", p.all())
	}
	begin := time.Now()
	if p := render(t, b, s.URL+"/endless"); !strings.Contains(p.all(), `name="ok"`) {
		t.Errorf("endless page not read: %s", p.all())
	}
	if d := time.Since(begin); d > 14*time.Second {
		t.Errorf("endless page took %s", d)
	}
}

func TestProxyWithLogin(t *testing.T) {
	parallel(t)
	var seen atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if user, pass, _ := parseProxyAuth(r); user != "me" || pass != "p@ss" {
			w.Header().Set("Proxy-Authenticate", `Basic realm="proxy"`)
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		seen.Add(1)
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<input name="via_%s">`, r.URL.Hostname())
	}))
	defer proxy.Close()
	b := start(t, Options{Proxy: strings.Replace(proxy.URL, "http://", "http://me:p%40ss@", 1)})
	// Chrome bypasses proxies for local hosts unless told not to.
	for _, host := range []string{"target.invalid", "127.0.0.1"} {
		if p := render(t, b, "http://"+host+"/"); !strings.Contains(p.all(), "via_"+host) {
			t.Errorf("%s: not through the proxy: %s", host, p.all())
		}
	}
	bad := start(t, Options{Proxy: strings.Replace(proxy.URL, "http://", "http://me:wrong@", 1), Timeout: 3 * time.Second})
	if p, err := bad.Render("http://target.invalid/"); err == nil && strings.Contains(p.all(), "via_") {
		t.Error("a wrong password worked")
	}
}

func parseProxyAuth(r *http.Request) (string, string, bool) {
	c := &http.Request{Header: http.Header{"Authorization": r.Header["Proxy-Authorization"]}}
	return c.BasicAuth()
}

// DevTools refuses to return very deep documents as a tree.
func TestDeepDocument(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<script>let e = document.body; for (let i = 0; i < 450; i++) { const d = document.createElement("div"); e.append(d); e = d }
		e.innerHTML = '<input name="deep">'</script>`}, nil)
	if p := render(t, start(t, Options{}), s.URL+"/"); !strings.Contains(p.all(), `name="deep"`) {
		t.Error("deep element missing")
	}
}

func TestManyPagesAtOnce(t *testing.T) {
	parallel(t)
	s := serve(t, nil, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<script>requestAnimationFrame(() => setTimeout(() => document.body.innerHTML = '<input name="p' + location.pathname.slice(1) + '">', 200))</script>`)
	})
	b := start(t, Options{MaxTabs: 4})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, err := b.Render(fmt.Sprintf("%s/%d", s.URL, i))
			if err != nil || !strings.Contains(p.all(), fmt.Sprintf(`name="p%d"`, i)) {
				t.Errorf("page %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
}

func TestRecoversFromACrash(t *testing.T) {
	parallel(t)
	s := serve(t, map[string]string{"/": `<input name="ok">`}, nil)
	b := start(t, Options{})
	render(t, b, s.URL+"/")
	proc, err := os.FindProcess(b.pid())
	if err != nil || b.pid() == 0 {
		t.Fatalf("pid %d: %v", b.pid(), err)
	}
	proc.Kill()
	time.Sleep(200 * time.Millisecond)
	if p := render(t, b, s.URL+"/"); !strings.Contains(p.all(), `name="ok"`) {
		t.Error("not rendered after the restart")
	}
}

func TestCloseLeavesNothing(t *testing.T) {
	parallel(t)
	b := start(t, Options{})
	dir, pid := b.profile, b.pid()
	if _, err := os.Stat(dir); dir == "" || err != nil {
		t.Fatalf("profile %q: %v", dir, err)
	}
	b.Close()
	b.Close() // safe twice
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("profile left behind: %v", err)
	}
	if alive(pid) {
		t.Errorf("browser %d still running", pid)
	}
	if _, err := b.Render("http://127.0.0.1/"); err == nil {
		t.Error("rendered after Close")
	}
}

// Large applications load more than 20 MB of JavaScript with one page.
func TestLargeScripts(t *testing.T) {
	parallel(t)
	page := ""
	for i := range 4 {
		page += fmt.Sprintf(`<script src="/big%d.js"></script>`, i)
	}
	s := serve(t, map[string]string{"/": page}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprintf(w, "/*%s*/var u%s = 1", strings.Repeat("x", 6<<20), strings.Trim(r.URL.Path, "/.js"))
	})
	p := render(t, start(t, Options{}), s.URL+"/")
	size := 0
	for _, sc := range p.Scripts {
		size += len(sc.Source)
	}
	if size < 24<<20 {
		t.Errorf("got %d MB of scripts, want 24", size>>20)
	}
}
