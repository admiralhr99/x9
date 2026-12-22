package fuzzer

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// -c is documented as concurrent requests, but one URL was tested one request
// at a time however high it was. It must also stay a hard limit across URLs,
// -e fetches and -diff baselines.
func TestConcurrencyIsPerRequest(t *testing.T) {
	var mu sync.Mutex
	inFlight, peak, total := 0, 0, 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		total++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(15 * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
	}))
	defer srv.Close()
	params := make([]string, 20)
	for i := range params {
		params[i] = fmt.Sprintf("p%d", i)
	}
	run := func(opts FuzzOptions, urls ...string) (int, int) {
		peak, total = 0, 0
		f, _ := newTestFuzzer(t, opts)
		f.FuzzURLs(urls, params, false)
		return peak, total
	}

	if p, n := run(FuzzOptions{VerifyInjection: true, ConcurrentScans: 5}, srv.URL+"/a"); p != 5 || n != 20 {
		t.Errorf("one URL: peak %d of 5, %d requests, want 20", p, n)
	}
	if p, _ := run(FuzzOptions{VerifyInjection: true, ConcurrentScans: 1}, srv.URL+"/a", srv.URL+"/b"); p != 1 {
		t.Errorf("-c 1: peak %d", p)
	}
	if p, _ := run(FuzzOptions{VerifyInjection: true, ConcurrentScans: 4, ExtractParams: true, DiffDetect: true, LearnRequests: 3},
		srv.URL+"/a", srv.URL+"/b", srv.URL+"/c", srv.URL+"/d", srv.URL+"/e", srv.URL+"/f"); p != 4 {
		t.Errorf("many URLs with -e and -diff: peak %d of 4", p)
	}
}

// Sending in parallel must not weaken the dead-host cutoff.
func TestDeadHostCutoffWithConcurrency(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		c, _, _ := w.(http.Hijacker).Hijack()
		c.(interface{ SetLinger(int) error }).SetLinger(0) // reset, not EOF
		c.Close()
	}))
	defer srv.Close()
	params := make([]string, 200)
	for i := range params {
		params[i] = fmt.Sprintf("p%d", i)
	}
	f, _ := newTestFuzzer(t, FuzzOptions{VerifyInjection: true, ConcurrentScans: 5})
	if err := f.FuzzURL(srv.URL+"/x", params, false); err == nil {
		t.Error("expected an error")
	}
	if got := n.Load(); got > 2*(maxConsecutiveErrors+5) {
		t.Errorf("%d requests sent to a dead host", got)
	}
}
