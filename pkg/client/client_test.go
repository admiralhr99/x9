package client

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func echoServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s ua=%s", r.Host, r.UserAgent())
	}))
}

// Regression: -ua was never passed to the client, and a Host header (-H or
// header injection) was silently dropped by net/http.
func TestUserAgentAndHost(t *testing.T) {
	srv := echoServer()
	defer srv.Close()
	c, _ := New(Options{Timeout: 5, UserAgent: "x9-test", Headers: "Host: vhost.internal"})
	_, body, _, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "host=vhost.internal ua=x9-test" {
		t.Fatalf("body = %q", body)
	}
	c2, _ := New(Options{Timeout: 5})
	_, body, _, _ = c2.Do("GET", srv.URL, "", "", map[string]string{"host": "evil.com"})
	if string(body)[:13] != "host=evil.com" {
		t.Fatalf("header-injected Host ignored: %q", body)
	}
}

// -r retries after a network error.
func TestRetry(t *testing.T) {
	var n int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&n, 1) == 1 {
			conn, _, _ := w.(http.Hijacker).Hijack()
			conn.Close() // drop the first attempt
			return
		}
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	c, _ := New(Options{Timeout: 5, Retries: 1})
	_, body, status, err := c.Get(srv.URL)
	if err != nil || status != 200 || string(body) != "ok" {
		t.Fatalf("status=%d body=%q err=%v", status, body, err)
	}
	c0, _ := New(Options{Timeout: 5, Retries: 0})
	atomic.StoreInt32(&n, 0)
	if _, _, _, err := c0.Get(srv.URL); err == nil {
		t.Fatal("expected error without retries")
	}
}

// -rl caps requests per second.
func TestRateLimit(t *testing.T) {
	srv := echoServer()
	defer srv.Close()
	c, _ := New(Options{Timeout: 5, RateLimit: 10})
	start := time.Now()
	for i := 0; i < 6; i++ {
		c.Get(srv.URL)
	}
	if el := time.Since(start); el < 450*time.Millisecond {
		t.Fatalf("6 requests at 10 rps took %s", el)
	}
}

// Responses are read up to maxResponseBodyBytes.
func TestResponseBodyCap(t *testing.T) {
	big := strings.Repeat("A", maxResponseBodyBytes+4096)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, big)
	}))
	defer srv.Close()
	c, _ := New(Options{Timeout: 10})
	_, body, status, err := c.Get(srv.URL)
	if err != nil || status != 200 || len(body) != maxResponseBodyBytes {
		t.Fatalf("status=%d len=%d err=%v", status, len(body), err)
	}
}

// Sequential requests to one host reuse a single connection.
func TestKeepAlive(t *testing.T) {
	var conns int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			atomic.AddInt32(&conns, 1)
		}
	}
	srv.Start()
	defer srv.Close()

	c, _ := New(Options{Timeout: 5})
	for i := 0; i < 5; i++ {
		if _, _, _, err := c.Get(srv.URL); err != nil {
			t.Fatal(err)
		}
	}
	if n := atomic.LoadInt32(&conns); n != 1 {
		t.Fatalf("opened %d connections for 5 requests, want 1", n)
	}
}

// Regression: -H splits on commas, and the pieces without a colon were thrown
// away, so "Accept: a/b, c/d" was sent as "Accept: a/b".
func TestHeaderValueWithComma(t *testing.T) {
	c, err := New(Options{Headers: "X-Forwarded-For: 1.1.1.1, 2.2.2.2,X-Two: b"})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.headers["X-Forwarded-For"]; got != "1.1.1.1, 2.2.2.2" {
		t.Errorf("X-Forwarded-For = %q", got)
	}
	if got := c.headers["X-Two"]; got != "b" {
		t.Errorf("X-Two = %q", got)
	}
}

// The browser sends the same identity as the client: the user's own headers
// and User-Agent, but not the client's Accept defaults.
func TestIdentity(t *testing.T) {
	c, err := New(Options{Headers: "X-Team: red, Authorization: Bearer a,b"})
	if err != nil {
		t.Fatal(err)
	}
	headers, ua := c.Identity()
	if len(headers) != 2 || headers["X-Team"] != "red" || headers["Authorization"] != "Bearer a,b" || !strings.HasPrefix(ua, "Mozilla/5.0") {
		t.Errorf("got %v, %q", headers, ua)
	}
	c, _ = New(Options{UserAgent: "one", Headers: "user-agent: two"})
	if headers, ua := c.Identity(); ua != "two" || len(headers) != 0 {
		t.Errorf("-H User-Agent: got %v, %q", headers, ua)
	}
}

// Headers given with -H hold API keys and tokens: they must not follow a
// redirect to another site or to an unencrypted connection.
func TestRedirectsDropCustomHeaders(t *testing.T) {
	var got http.Header
	record := func(w http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }
	plain := httptest.NewServer(http.HandlerFunc(record))
	defer plain.Close()
	redirect := func(to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/end" {
				record(w, r)
				return
			}
			http.Redirect(w, r, to, http.StatusFound)
		}
	}
	otherSite := httptest.NewServer(redirect(strings.Replace(plain.URL, "127.0.0.1", "localhost", 1)))
	defer otherSite.Close()
	sameSite := httptest.NewServer(redirect("/end"))
	defer sameSite.Close()
	downgrade := httptest.NewTLSServer(redirect(plain.URL))
	defer downgrade.Close()

	c, err := New(Options{Timeout: 5, FollowRedirects: true, SkipSSLVerify: true, Headers: "X-Api-Key: secret, Authorization: token", Cookies: "sid=1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, url string
		keep      bool
	}{{"same site", sameSite.URL, true}, {"other site", otherSite.URL, false}, {"https to http", downgrade.URL, false}} {
		got = nil
		if _, _, _, err := c.Get(tc.url); err != nil {
			t.Fatal(tc.name, err)
		}
		for _, h := range []string{"X-Api-Key", "Authorization", "Cookie"} {
			if (got.Get(h) != "") != tc.keep {
				t.Errorf("%s: %s = %q", tc.name, h, got.Get(h))
			}
		}
		if got.Get("User-Agent") == "" || got.Get("Accept-Language") == "" {
			t.Errorf("%s: ordinary headers are gone: %v", tc.name, got)
		}
	}
}

// Regression: a colon anywhere in a piece started a new header, so a date or a
// list of URLs was cut up and sent as headers such as "15 Nov 2026 08".
func TestHeaderValueWithCommaAndColon(t *testing.T) {
	for name, value := range map[string]string{
		"Date":            "Tue, 15 Nov 2026 08:12:31 GMT",
		"Link":            `<https://a.example>; rel="next", <https://b.example>; rel="prev"`,
		"X-Urls":          "https://a.example/,https://b.example/",
		"X-Forwarded-For": "2001:db8::1, 2001:db8::2",
	} {
		c, err := New(Options{Headers: "X-One: a," + name + ": " + value + ",X-Two:b, Host: c:80"})
		if err != nil {
			t.Fatal(err)
		}
		headers, _ := c.Identity()
		if len(headers) != 4 || headers[name] != value || headers["X-One"] != "a" || headers["X-Two"] != "b" || headers["Host"] != "c:80" {
			t.Errorf("%s: got %q", name, headers)
		}
	}
}
