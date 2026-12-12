package client

import (
	"fmt"
	"net/http"
	"net/http/httptest"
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
