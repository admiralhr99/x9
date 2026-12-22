package client

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// maxResponseBodyBytes caps how much of a response body is read into memory.
const maxResponseBodyBytes = 10 << 20

// Options contains configuration for the HTTP client
type Options struct {
	Timeout         int
	FollowRedirects bool
	SkipSSLVerify   bool
	Proxy           string
	Headers         string
	Cookies         string
	UserAgent       string        // overrides the default User-Agent (-ua)
	RateLimit       int           // max requests per second across all workers, 0 = unlimited (-rl)
	Retries         int           // extra attempts after a network error (-r)
	RetryWait       time.Duration // pause between attempts (-rw)
}

// Client represents an HTTP client
type Client struct {
	client    *http.Client
	headers   map[string]string
	custom    []string // names of the headers given with -H
	cookies   string
	limiter   *limiter
	retries   int
	retryWait time.Duration
}

// limiter spaces requests evenly so the global rate never exceeds the limit.
type limiter struct {
	mu       sync.Mutex
	next     time.Time
	interval time.Duration
}

func (l *limiter) wait() {
	if l == nil {
		return
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.Before(now) {
		l.next = now
	}
	delay := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}
}

// New creates a new HTTP client with the given options
func New(options Options) (*Client, error) {
	// Initialize transport with custom settings
	transport := &http.Transport{
		// HTTP_PROXY/HTTPS_PROXY/NO_PROXY apply unless -x overrides them.
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: options.SkipSSLVerify},
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 20,
		IdleConnTimeout:     90 * time.Second,
	}

	// Configure proxy if specified
	if options.Proxy != "" {
		proxyURL, err := url.Parse(options.Proxy)
		if err != nil {
			return nil, fmt.Errorf("error parsing proxy URL: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	// Headers that can identify the user. Set below, before the first request.
	credentials := []string{"Authorization", "Cookie"}

	// Create HTTP client with custom settings
	httpClient := &http.Client{
		Transport: transport,
		Timeout:   time.Duration(options.Timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !options.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			if !keepsCredentials(via[0].URL, req.URL) {
				// net/http only does this for some headers, and not when a
				// redirect leaves https.
				for _, name := range credentials {
					req.Header.Del(name)
				}
			}
			return nil
		},
	}

	// Parse headers
	headers := make(map[string]string)
	headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36"
	headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"
	headers["Accept-Language"] = "en-US,en;q=0.5"

	if options.UserAgent != "" {
		headers["User-Agent"] = options.UserAgent
	}

	var custom []string
	if options.Headers != "" {
		// Headers are comma-separated, but values may hold commas too: a
		// piece without a colon continues the previous header's value.
		last := ""
		for _, piece := range strings.Split(options.Headers, ",") {
			name, value, ok := strings.Cut(piece, ":")
			switch {
			case strings.TrimSpace(piece) == "":
			case ok:
				last = strings.TrimSpace(name)
				headers[last] = strings.TrimSpace(value)
				custom = append(custom, last)
			case last != "":
				headers[last] += "," + strings.TrimRight(piece, " ")
			default:
				return nil, fmt.Errorf("invalid header %q, want \"Name: value\"", piece)
			}
		}
	}

	for _, name := range custom {
		switch http.CanonicalHeaderKey(name) {
		case "User-Agent", "Accept", "Accept-Language":
		default:
			credentials = append(credentials, name)
		}
	}

	c := &Client{
		client:    httpClient,
		headers:   headers,
		custom:    custom,
		cookies:   options.Cookies,
		retries:   options.Retries,
		retryWait: options.RetryWait,
	}
	if options.RateLimit > 0 {
		c.limiter = &limiter{interval: time.Second / time.Duration(options.RateLimit)}
	}
	return c, nil
}

// keepsCredentials reports whether a redirect may carry the user's headers and
// cookies: to the same host or a subdomain of it, and not from https to http.
func keepsCredentials(from, to *url.URL) bool {
	if from.Scheme == "https" && to.Scheme != "https" {
		return false
	}
	a, b := strings.ToLower(from.Hostname()), strings.ToLower(to.Hostname())
	return a == b || strings.HasSuffix(b, "."+a)
}

// setHeader sets a request header. Host has to go on req.Host: net/http
// ignores a "Host" entry in req.Header.
func setHeader(req *http.Request, key, value string) {
	if strings.EqualFold(key, "Host") {
		req.Host = value
		return
	}
	req.Header.Set(key, value)
}

// Get performs a GET request to the given URL.
func (c *Client) Get(urlStr string) (*http.Response, []byte, int, error) {
	return c.Do("GET", urlStr, "", "", nil)
}

// Do performs an HTTP request with an arbitrary method, body and extra headers.
// A non-empty contentType sets the Content-Type header; extraHeaders override
// the client defaults for this request only. It is used for body, JSON and
// header injection points. body is sent as-is.
func (c *Client) Do(method, urlStr, body, contentType string, extraHeaders map[string]string) (*http.Response, []byte, int, error) {
	if method == "" {
		method = "GET"
	}

	var lastErr error
	for attempt := 0; attempt <= c.retries; attempt++ {
		if attempt > 0 && c.retryWait > 0 {
			time.Sleep(c.retryWait)
		}

		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, urlStr, bodyReader)
		if err != nil {
			// A malformed request won't get better on retry.
			return nil, nil, 0, fmt.Errorf("error creating request: %w", err)
		}

		// Default headers first, then per-request overrides.
		for key, value := range c.headers {
			setHeader(req, key, value)
		}
		if c.cookies != "" {
			req.Header.Set("Cookie", c.cookies)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for key, value := range extraHeaders {
			setHeader(req, key, value)
		}

		c.limiter.wait()
		resp, err := c.client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("error making request: %w", err)
			continue
		}

		bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("error reading response: %w", err)
			continue
		}
		return resp, bodyBytes, resp.StatusCode, nil
	}
	return nil, nil, 0, lastErr
}

// Head performs a HEAD request to the given URL
func (c *Client) Head(urlStr string) (*http.Response, error) {
	// Create request
	req, err := http.NewRequest("HEAD", urlStr, nil)
	if err != nil {
		return nil, fmt.Errorf("error creating request: %w", err)
	}

	// Set headers
	for key, value := range c.headers {
		req.Header.Set(key, value)
	}

	// Set cookies if provided
	if c.cookies != "" {
		req.Header.Set("Cookie", c.cookies)
	}

	// Make the request
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("error making request: %w", err)
	}
	defer resp.Body.Close()

	return resp, nil
}

// Identity returns the user's own headers (-H) without the User-Agent, and the
// User-Agent, for requests made by other means (-headless).
func (c *Client) Identity() (headers map[string]string, userAgent string) {
	headers = make(map[string]string)
	for _, name := range c.custom {
		if strings.EqualFold(name, "User-Agent") {
			userAgent = c.headers[name]
		} else {
			headers[name] = c.headers[name]
		}
	}
	if userAgent == "" {
		userAgent = c.headers["User-Agent"]
	}
	return headers, userAgent
}

// Wait blocks until the rate limit (-rl) allows another request.
func (c *Client) Wait() { c.limiter.wait() }
