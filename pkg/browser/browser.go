// Package browser renders pages in a headless Chrome or Chromium, so the
// fields, links and requests that a page's JavaScript creates can be read.
package browser

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/proto"
)

const (
	defaultTimeout = 15 * time.Second
	defaultQuiet   = time.Second
	defaultTabs    = 4
	// grace is the extra time to read a page once its Timeout is over.
	grace = 3 * time.Second
)

// Options configures a Browser. Zero values select the defaults.
type Options struct {
	Path          string            // browser executable; empty finds an installed one
	Proxy         string            // empty uses HTTP_PROXY/HTTPS_PROXY/NO_PROXY
	UserAgent     string            // empty keeps the browser's own
	Headers       map[string]string // sent to the rendered page's host only
	Cookies       string            // "a=1; b=2", set for the rendered page's host only
	SkipSSLVerify bool
	NoSandbox     bool          // run pages without the browser's sandbox
	Timeout       time.Duration // longest wait for one page to settle
	Quiet         time.Duration // time without changes that counts as settled
	MaxTabs       int           // pages rendered at the same time
	Throttle      func()        // called before each request to the page's host
}

// Browser is a running browser. It is safe for concurrent use.
type Browser struct {
	opts    Options
	path    string
	cookies [][2]string
	tabs    chan struct{}

	mu       sync.Mutex
	engine   *rod.Browser
	launcher *launcher.Launcher
	profile  string // temporary profile directory
	closed   bool
}

var (
	errClosed = errors.New("browser is closed")
	// errTooLarge is the page's own fault: another try would end the same way,
	// and break the connection for the other pages again.
	errTooLarge = errors.New("the page is too large")
)

// New starts a browser. It never downloads one.
func New(o Options) (*Browser, error) {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.Quiet <= 0 {
		o.Quiet = defaultQuiet
	}
	if o.MaxTabs <= 0 {
		o.MaxTabs = defaultTabs
	}
	if err := checkSandbox(runtime.GOOS, os.Geteuid(), o.NoSandbox); err != nil {
		return nil, err
	}
	b := &Browser{opts: o, tabs: make(chan struct{}, o.MaxTabs)}

	if o.Path != "" {
		path, err := exec.LookPath(o.Path)
		if err != nil {
			return nil, fmt.Errorf("browser %s cannot be run: %w", o.Path, err)
		}
		b.path = path
	} else if path, ok := launcher.LookPath(); ok {
		b.path = path
	} else {
		return nil, errors.New("no Chrome, Chromium or Edge found; install one or give its path")
	}

	if o.Proxy != "" {
		u, err := url.Parse(o.Proxy)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid proxy %q", o.Proxy)
		}
		if u.User != nil && strings.HasPrefix(u.Scheme, "socks") {
			return nil, errors.New("the browser cannot log in to a SOCKS proxy; use an HTTP proxy")
		}
	}

	b.opts.Headers = make(map[string]string, len(o.Headers))
	for name, value := range o.Headers {
		switch http.CanonicalHeaderKey(name) {
		case "Cookie":
			b.opts.Cookies = strings.Trim(value+"; "+b.opts.Cookies, "; ")
		case "User-Agent":
			b.opts.UserAgent = value
		case "Host": // Chrome does not allow another Host than the URL's
			return nil, errors.New("the browser cannot send a custom Host header")
		default:
			b.opts.Headers[name] = value
		}
	}
	for _, pair := range strings.Split(b.opts.Cookies, ";") {
		if name, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok {
			b.cookies = append(b.cookies, [2]string{name, value})
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.launch(); err != nil {
		return nil, err
	}
	return b, nil
}

// checkSandbox reports whether the browser can run with the wanted sandbox.
// Chrome refuses to start as root with it. Pages are untrusted, so giving up
// the sandbox is the user's decision.
func checkSandbox(goos string, uid int, off bool) error {
	if goos == "linux" && uid == 0 && !off {
		return errors.New("the sandbox of Chrome does not work as root; run x9 as another user, or add -no-sandbox if you accept that a malicious page could then attack this machine more easily")
	}
	return nil
}

// launch starts the browser process. The caller holds b.mu.
func (b *Browser) launch() error {
	profile, err := os.MkdirTemp("", "x9-browser-")
	if err != nil {
		return err
	}
	l := launcher.New().
		Compliant(false).
		Bin(b.path).
		UserDataDir(profile).
		Set("window-size", "1280,2000").
		Set("hide-scrollbars").
		Set("mute-audio").
		Set("disable-gpu").
		Set("disable-extensions").
		Set("disable-component-update").
		Set("disable-notifications").
		Set("no-default-browser-check").
		// HttpsUpgrades would request https:// first for every http:// URL,
		// LazyFrameLoading would leave frames outside the window empty.
		Set("disable-features", "HttpsUpgrades", "LazyFrameLoading", "Translate", "MediaRouter", "OptimizationHints").
		// Pages are untrusted: keep the protections that rod turns off.
		Delete("disable-site-isolation-trials").
		Delete("disable-ipc-flooding-protection").
		Delete("disable-popup-blocking")
	if b.opts.UserAgent != "" {
		l.Set("user-agent", b.opts.UserAgent)
	}
	if b.opts.SkipSSLVerify {
		l.Set("ignore-certificate-errors")
	}
	l.NoSandbox(b.opts.NoSandbox) // rod turns the sandbox off in containers

	stop := func() {
		if l.PID() != 0 {
			l.Kill()
			l.Cleanup() // waits for the exit
		}
		os.RemoveAll(profile)
	}
	control, err := l.Launch()
	if err != nil {
		stop()
		if runtime.GOOS == "linux" && !b.opts.NoSandbox {
			err = fmt.Errorf("%w (containers often do not support Chrome's sandbox; -no-sandbox runs without it)", err)
		}
		return fmt.Errorf("could not start %s: %w", b.path, err)
	}
	engine := rod.New().Compliant(false).NoDefaultDevice().ControlURL(control)
	if err := engine.Connect(); err != nil {
		stop()
		return fmt.Errorf("could not connect to %s: %w", b.path, err)
	}
	b.engine, b.launcher, b.profile = engine, l, profile
	return nil
}

// stop ends the browser process and removes its profile. The caller holds b.mu.
func (b *Browser) stop() {
	if b.launcher == nil {
		return
	}
	_ = b.engine.Timeout(2 * time.Second).Close()
	b.launcher.Kill()
	b.launcher.Cleanup() // waits for the exit
	os.RemoveAll(b.profile)
	b.launcher = nil
}

// Close stops the browser and removes its temporary files.
func (b *Browser) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	b.stop()
}

// current returns the running browser, or an error after Close.
func (b *Browser) current() (*rod.Browser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.launcher == nil {
		return nil, errClosed
	}
	return b.engine, nil
}

// revive restarts the browser if used, the one a page failed in, has died.
// It reports whether the page is worth another try.
func (b *Browser) revive(used *rod.Browser) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return false
	}
	if b.engine != used {
		return true // another page restarted it already
	}
	if _, err := (proto.BrowserGetVersion{}).Call(used.Timeout(2 * time.Second)); err == nil {
		return false
	}
	b.stop()
	return b.launch() == nil
}

// Render loads a page, runs its JavaScript, waits until the page settles and
// returns what it consists of then. The page cannot leave its host.
func (b *Browser) Render(pageURL string) (*Page, error) {
	u, err := url.Parse(pageURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("cannot render %q: not an http(s) URL", pageURL)
	}
	b.tabs <- struct{}{}
	defer func() { <-b.tabs }()

	engine, err := b.current()
	if err != nil {
		return nil, err
	}
	p, err := b.render(engine, u)
	if err != nil && b.revive(engine) && !errors.Is(err, errTooLarge) {
		if engine, err = b.current(); err == nil {
			p, err = b.render(engine, u)
		}
	}
	return p, err
}

// proxyFor returns the proxy for a URL, by the same rules as x9's HTTP client.
func (b *Browser) proxyFor(u *url.URL) (*url.URL, error) {
	if b.opts.Proxy != "" {
		return url.Parse(b.opts.Proxy)
	}
	return http.ProxyFromEnvironment(&http.Request{URL: u})
}

// tab opens an empty page with cookies and storage of its own. done closes it
// together with every window it opened.
func (b *Browser) tab(ctx context.Context, engine *rod.Browser, u *url.URL) (page *rod.Page, login *url.Userinfo, done func(), err error) {
	proxy, err := b.proxyFor(u)
	if err != nil {
		return nil, nil, nil, err
	}
	create := proto.TargetCreateBrowserContext{DisposeOnDetach: true, ProxyServer: "direct://"}
	if proxy != nil {
		login = proxy.User
		create.ProxyServer = proxy.Scheme + "://" + proxy.Host
		create.ProxyBypassList = "<-loopback>" // Chrome skips it for local hosts otherwise
	}
	bounded := engine.Context(ctx)
	res, err := create.Call(bounded)
	if err != nil {
		return nil, nil, nil, err
	}
	done = func() {
		_ = proto.TargetDisposeBrowserContext{BrowserContextID: res.BrowserContextID}.Call(engine.Timeout(grace))
	}
	_ = proto.BrowserSetDownloadBehavior{
		Behavior: proto.BrowserSetDownloadBehaviorBehaviorDeny, BrowserContextID: res.BrowserContextID,
	}.Call(bounded)

	own := *bounded
	own.BrowserContextID = res.BrowserContextID
	page, err = own.Page(proto.TargetCreateTarget{})
	if err != nil {
		done()
		return nil, nil, nil, err
	}
	return page, login, done, nil
}
