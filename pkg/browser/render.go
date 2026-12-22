package browser

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
	"github.com/projectdiscovery/rod/lib/proto"
)

const (
	maxSourceBytes = 10 << 20 // per page, like the HTTP client
	maxScriptBytes = 64 << 20 // per page, all scripts together
	// One script comes in one message, and one above 64 MB breaks the
	// connection to the browser. JSON can take six bytes per character.
	maxOneScript = 10 << 20
	maxRequests  = 1000 // recorded request URLs per page
	maxURLLength = 8 << 10
)

// pixel is a transparent 1x1 GIF, the answer to every image request.
var pixel = []byte("GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;")

// iconRegex matches the icon that Chrome asks for with every page.
var iconRegex = regexp.MustCompile(`(?i)\.(ico|png|svg|gif|jpe?g|webp)$`)

// Page is a rendered page.
type Page struct {
	URL       string // after redirects and navigation by scripts
	Status    int
	Source    string     // the HTML the server sent
	Documents []Document // the page and its frames as they ended up; the page is first
	Scripts   []Script   // all JavaScript that was loaded, inline and eval code included
	Requests  []string   // URLs the page requested
	Skipped   int        // scripts left out because the page has too much JavaScript
}

// Document is the HTML of a page or frame, shadow roots included.
type Document struct{ URL, HTML string }

// Script is a piece of JavaScript. URL is the file's, the page's for inline
// code, or empty.
type Script struct{ URL, Source string }

// loading follows one page while it loads.
type loading struct {
	b     *Browser
	page  *rod.Page
	url   *url.URL
	login *url.Userinfo // for the proxy
	frame proto.PageFrameID

	mu      sync.Mutex
	out     Page
	offsite string // where the page tried to go
	scripts []*proto.DebuggerScriptParsed
	pending map[proto.NetworkRequestID]bool
	changed time.Time // last sign of activity
	asked   map[proto.FetchRequestID]bool
	held    int  // requests waiting for Throttle
	reading bool // the server's HTML is being taken from the browser
}

func (b *Browser) render(engine *rod.Browser, u *url.URL) (*Page, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loadCtx, stopLoading := context.WithCancel(ctx)
	defer stopLoading()
	l := &loading{
		b: b, url: u,
		pending: make(map[proto.NetworkRequestID]bool), asked: make(map[proto.FetchRequestID]bool),
	}
	go l.clock(ctx, stopLoading, cancel)

	page, login, done, err := b.tab(ctx, engine, u)
	if err != nil {
		return nil, fmt.Errorf("could not open a tab: %w", err)
	}
	defer done()
	l.page, l.login, l.frame = page.Context(ctx), login, page.FrameID
	if err := l.prepare(u); err != nil {
		return nil, fmt.Errorf("could not prepare the tab: %w", err)
	}

	res, err := proto.PageNavigate{URL: u.String()}.Call(l.page.Context(loadCtx))
	switch {
	case l.left() != "" && (err != nil || res.ErrorText != ""):
		return nil, fmt.Errorf("the page redirects to another host: %s", l.left())
	case loadCtx.Err() != nil:
		return nil, fmt.Errorf("no response within %s", b.opts.Timeout)
	case errors.Is(err, cdp.ErrMessageTooLarge) && l.isReading():
		return nil, errTooLarge
	case err != nil:
		return nil, err
	case res.IsDownload:
		return nil, errors.New("the page is a download")
	case res.ErrorText != "":
		return nil, errors.New(res.ErrorText)
	}
	l.settle(l.page.Context(loadCtx))
	return l.read(), nil
}

// clock ends the loading after Timeout, and everything a little later. Time in
// which requests wait for Throttle does not count, within limits: a page can
// request something all the time.
func (l *loading) clock(ctx context.Context, stopLoading, cancel func()) {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	timeout := l.b.opts.Timeout
	free := 4 * timeout
	var used time.Duration
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		passed := time.Since(last)
		last = last.Add(passed)
		l.mu.Lock()
		held := l.held > 0
		l.mu.Unlock()
		if held && free > 0 {
			free -= passed
			continue
		}
		if used += passed; used >= timeout+grace {
			cancel()
			return
		} else if used >= timeout {
			stopLoading()
		}
	}
}

// prepare subscribes to the page's events and sets its cookies.
func (l *loading) prepare(u *url.URL) error {
	none := 0
	for _, req := range []interface{ Call(proto.Client) error }{
		proto.PageEnable{},
		// Bodies are not read through the Network domain, so keep none.
		proto.NetworkEnable{MaxTotalBufferSize: &none, MaxResourceBufferSize: &none},
		proto.NetworkSetBypassServiceWorker{Bypass: true},
		proto.DebuggerSetSkipAllPauses{Skip: true}, // "debugger" statements
		proto.FetchEnable{
			Patterns:           []*proto.FetchRequestPattern{{URLPattern: "*", RequestStage: proto.FetchRequestStageRequest}},
			HandleAuthRequests: true,
		},
	} {
		if err := req.Call(l.page); err != nil {
			return err
		}
	}
	for _, c := range l.b.cookiesFor(u) {
		if err := (proto.NetworkSetCookies{Cookies: []*proto.NetworkCookieParam{c}}).Call(l.page); err != nil {
			return fmt.Errorf("cookie %q: %w", c.Name, err)
		}
	}
	// Handlers that call the browser run on their own: the events arrive one
	// at a time and a waiting handler would hold up the ones after it.
	wait := l.page.EachEvent(
		func(e *proto.PageJavascriptDialogOpening) {
			// "OK" only where it cannot confirm an action.
			ok := e.Type == proto.PageDialogTypeAlert || e.Type == proto.PageDialogTypeBeforeunload
			go func() { _ = proto.PageHandleJavaScriptDialog{Accept: ok}.Call(l.page) }()
		},
		// Older browsers (seen with Chromium 131) stop at "debugger" statements
		// all the same, and sites use them to hinder inspection.
		func(e *proto.DebuggerPaused) { go func() { _ = proto.DebuggerResume{}.Call(l.page) }() },
		func(e *proto.FetchRequestPaused) { go l.request(e) },
		func(e *proto.FetchAuthRequired) { go l.auth(e) },
		func(e *proto.DebuggerScriptParsed) {
			l.mu.Lock()
			l.scripts = append(l.scripts, e)
			l.mu.Unlock()
		},
		func(e *proto.NetworkRequestWillBeSent) {
			// A worker's own script has no loader, and its end is not reported here.
			if e.LoaderID != "" && e.Type != proto.NetworkResourceTypeEventSource && e.Type != proto.NetworkResourceTypePing {
				l.track(e.RequestID, true)
			}
		},
		func(e *proto.NetworkLoadingFinished) { l.track(e.RequestID, false) },
		func(e *proto.NetworkLoadingFailed) { l.track(e.RequestID, false) },
	)
	go wait()
	return nil
}

// cookiesFor returns the user's cookies for the page u. Those of an https page
// are never sent unencrypted.
func (b *Browser) cookiesFor(u *url.URL) []*proto.NetworkCookieParam {
	var out []*proto.NetworkCookieParam
	for _, c := range b.cookies {
		out = append(out, &proto.NetworkCookieParam{
			Name: c[0], Value: c[1], URL: u.Scheme + "://" + u.Host, Path: "/",
			Secure: u.Scheme == "https" || strings.HasPrefix(c[0], "__Secure-") || strings.HasPrefix(c[0], "__Host-"),
		})
	}
	return out
}

// sameOrigin reports whether a request of page may carry the user's headers:
// same scheme, host and port, or the usual upgrade from http to https.
func sameOrigin(page, request *url.URL) bool {
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		return map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if !strings.EqualFold(page.Hostname(), request.Hostname()) {
		return false
	}
	if page.Scheme == "http" && request.Scheme == "https" {
		return port(page) == "80" && port(request) == "443"
	}
	return page.Scheme == request.Scheme && port(page) == port(request)
}

func (l *loading) track(id proto.NetworkRequestID, open bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if open {
		l.pending[id] = true
	} else {
		delete(l.pending, id)
	}
	l.changed = time.Now()
}

// hold counts the requests that wait for Throttle.
func (l *loading) hold(n int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held += n
	l.changed = time.Now()
}

func (l *loading) isReading() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.reading
}

func (l *loading) left() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.offsite
}

// request decides about one request of the page, or takes the HTML of the
// page's own response.
func (l *loading) request(e *proto.FetchRequestPaused) {
	var err error
	main := e.FrameID == l.frame && e.ResourceType == proto.NetworkResourceTypeDocument
	if e.ResponseStatusCode != nil || e.ResponseErrorReason != "" {
		if e.ResponseStatusCode != nil {
			l.keepSource(e)
		}
		err = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(l.page)
	} else {
		err = l.forward(e, main)
	}
	if err != nil { // a paused request would hang the page
		_ = proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonFailed}.Call(l.page)
	}
}

func (l *loading) forward(e *proto.FetchRequestPaused, main bool) error {
	u, err := url.Parse(e.Request.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return proto.FetchContinueRequest{RequestID: e.RequestID}.Call(l.page) // data:, blob:
	}
	own := strings.EqualFold(u.Hostname(), l.url.Hostname())
	icon := e.ResourceType == proto.NetworkResourceTypeOther && iconRegex.MatchString(u.Path)

	l.mu.Lock()
	if !icon && len(l.out.Requests) < maxRequests && len(e.Request.URL) <= maxURLLength {
		l.out.Requests = append(l.out.Requests, e.Request.URL)
	}
	if main && !own {
		l.offsite = e.Request.URL
	}
	l.mu.Unlock()

	switch {
	case main && !own:
		// "Aborted" leaves the current page in place, other reasons show an error page.
		return proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonAborted}.Call(l.page)
	case icon || e.ResourceType == proto.NetworkResourceTypeImage:
		return proto.FetchFulfillRequest{
			RequestID: e.RequestID, ResponseCode: 200, Body: pixel,
			ResponseHeaders: []*proto.FetchHeaderEntry{{Name: "Content-Type", Value: "image/gif"}, {Name: "Access-Control-Allow-Origin", Value: "*"}},
		}.Call(l.page)
	case e.ResourceType == proto.NetworkResourceTypeFont, e.ResourceType == proto.NetworkResourceTypeMedia:
		return proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonAborted}.Call(l.page)
	}

	if own && l.b.opts.Throttle != nil {
		l.hold(1)
		l.b.opts.Throttle()
		l.hold(-1)
	}
	next := proto.FetchContinueRequest{RequestID: e.RequestID, InterceptResponse: main}
	if len(l.b.opts.Headers) > 0 && sameOrigin(l.url, u) {
		next.Headers = l.headers(e.Request.Headers)
	}
	return next.Call(l.page)
}

// headers returns the headers of a request with the custom ones in place.
func (l *loading) headers(sent proto.NetworkHeaders) []*proto.FetchHeaderEntry {
	var out []*proto.FetchHeaderEntry
	custom := make(map[string]bool, len(l.b.opts.Headers))
	for name, value := range l.b.opts.Headers {
		custom[strings.ToLower(name)] = true
		out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value})
	}
	for name, value := range sent {
		if !custom[strings.ToLower(name)] {
			out = append(out, &proto.FetchHeaderEntry{Name: name, Value: value.Str()})
		}
	}
	return out
}

// keepSource stores the HTML and status the server sent for the page.
func (l *loading) keepSource(e *proto.FetchRequestPaused) {
	status := *e.ResponseStatusCode
	if status >= 300 && status < 400 {
		return // a redirect has no body to read
	}
	l.mu.Lock()
	l.reading = true
	l.mu.Unlock()
	var source string
	res, err := (proto.FetchGetResponseBody{RequestID: e.RequestID}).Call(l.page)
	if err == nil {
		source = res.Body
		if res.Base64Encoded {
			raw, _ := base64.StdEncoding.DecodeString(res.Body)
			source = string(raw)
		}
	}
	l.mu.Lock()
	l.out.URL, l.out.Status, l.out.Source = e.Request.URL, status, source[:min(len(source), maxSourceBytes)]
	l.reading = err != nil
	l.mu.Unlock()
}

// auth answers the proxy's login once and declines everything else.
func (l *loading) auth(e *proto.FetchAuthRequired) {
	l.mu.Lock()
	again := l.asked[e.RequestID]
	l.asked[e.RequestID] = true
	l.mu.Unlock()
	answer := &proto.FetchAuthChallengeResponse{Response: proto.FetchAuthChallengeResponseResponseCancelAuth}
	if e.AuthChallenge.Source == proto.FetchAuthChallengeSourceProxy && l.login != nil && !again {
		answer.Response = proto.FetchAuthChallengeResponseResponseProvideCredentials
		answer.Username = l.login.Username()
		answer.Password, _ = l.login.Password()
	}
	_ = proto.FetchContinueWithAuth{RequestID: e.RequestID, AuthChallengeResponse: answer}.Call(l.page)
}

// settle waits until the page stopped loading and changing, at most until the
// context of page ends. The network alone is no sign: an application is silent
// between loading its code and building the page.
func (l *loading) settle(page *rod.Page) {
	ctx := page.GetContext()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	nodes := -1
	for {
		dom, err := (proto.MemoryGetDOMCounters{}).Call(page)
		if ctx.Err() != nil {
			return
		}
		l.mu.Lock()
		if err != nil || dom.Nodes != nodes || l.held > 0 {
			l.changed = time.Now()
		}
		quiet := l.b.opts.Quiet
		if len(l.pending) > 0 {
			quiet *= 4 // long polling never ends
		}
		settled := time.Since(l.changed) >= quiet
		l.mu.Unlock()
		if settled {
			return
		}
		if err == nil {
			nodes = dom.Nodes
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return
		}
	}
}

// read returns the settled page. A page whose script never returns does not
// answer; the result then has no Documents.
func (l *loading) read() *Page {
	docs, final := l.documents()
	scripts, skipped := l.sources()
	l.mu.Lock()
	defer l.mu.Unlock()
	out := l.out
	out.Requests = append([]string(nil), l.out.Requests...)
	out.Documents, out.Scripts, out.Skipped = docs, scripts, skipped
	if final != "" {
		out.URL = final
	}
	return &out
}

// documents returns the HTML of the page and its same-site frames.
func (l *loading) documents() (docs []Document, pageURL string) {
	tree, err := (proto.PageGetFrameTree{}).Call(l.page)
	if err != nil {
		return nil, ""
	}
	root, err := (proto.DOMGetDocument{}).Call(l.page)
	if err != nil {
		return nil, tree.FrameTree.Frame.URL
	}
	add := func(u string, node proto.DOMBackendNodeID) {
		res, err := (proto.DOMGetOuterHTML{BackendNodeID: node, IncludeShadowDOM: true}).Call(l.page)
		if err == nil {
			docs = append(docs, Document{URL: u, HTML: res.OuterHTML})
		}
	}
	add(tree.FrameTree.Frame.URL, root.Root.BackendNodeID)

	var walk func([]*proto.PageFrameTree)
	walk = func(children []*proto.PageFrameTree) {
		for _, child := range children {
			if owner, err := (proto.DOMGetFrameOwner{FrameID: child.Frame.ID}).Call(l.page); err == nil {
				depth := 1
				el, err := (proto.DOMDescribeNode{BackendNodeID: owner.BackendNodeID, Depth: &depth, Pierce: true}).Call(l.page)
				if err == nil && el.Node.ContentDocument != nil {
					add(child.Frame.URL, el.Node.ContentDocument.BackendNodeID)
				}
			}
			walk(child.ChildFrames)
		}
	}
	walk(tree.FrameTree.ChildFrames)
	return docs, tree.FrameTree.Frame.URL
}

// sources returns the JavaScript the page loaded, and how many scripts are
// missing because they are too large.
func (l *loading) sources() (out []Script, skipped int) {
	l.mu.Lock()
	parsed := l.scripts
	l.mu.Unlock()
	seen := make(map[string]bool)
	size := 0
	for _, s := range parsed {
		if s.Hash != "" && seen[s.Hash+s.URL] {
			continue
		}
		if s.Length != nil && (*s.Length > maxOneScript || size+*s.Length > maxScriptBytes) {
			skipped++
			continue
		}
		// Fails for scripts of a page that was left since.
		res, err := (proto.DebuggerGetScriptSource{ScriptID: s.ScriptID}).Call(l.page)
		if err != nil {
			if l.page.GetContext().Err() != nil {
				return out, skipped
			}
			continue
		}
		seen[s.Hash+s.URL] = true
		size += len(res.ScriptSource)
		if strings.TrimSpace(res.ScriptSource) != "" {
			out = append(out, Script{URL: s.URL, Source: res.ScriptSource})
		}
	}
	return out, skipped
}
