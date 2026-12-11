package client

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Options contains configuration for the HTTP client
type Options struct {
	Timeout         int
	FollowRedirects bool
	SkipSSLVerify   bool
	Proxy           string
	Headers         string
	Cookies         string
}

// Client represents an HTTP client
type Client struct {
	client  *http.Client
	headers map[string]string
	cookies string
}

// New creates a new HTTP client with the given options
func New(options Options) (*Client, error) {
	// Initialize transport with custom settings
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: options.SkipSSLVerify},
		MaxIdleConns:    100,
		IdleConnTimeout: 90 * time.Second,
	}

	// Configure proxy if specified
	if options.Proxy != "" {
		proxyURL, err := url.Parse(options.Proxy)
		if err != nil {
			return nil, fmt.Errorf("error parsing proxy URL: %w", err)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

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
			return nil
		},
	}

	// Parse headers
	headers := make(map[string]string)
	headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36"
	headers["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8"
	headers["Accept-Language"] = "en-US,en;q=0.5"
	headers["Connection"] = "close"

	if options.Headers != "" {
		headerPairs := strings.Split(options.Headers, ",")
		for _, header := range headerPairs {
			parts := strings.SplitN(header, ":", 2)
			if len(parts) == 2 {
				headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		}
	}

	return &Client{
		client:  httpClient,
		headers: headers,
		cookies: options.Cookies,
	}, nil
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
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, urlStr, bodyReader)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("error creating request: %w", err)
	}

	// Default headers first, then per-request overrides.
	for key, value := range c.headers {
		req.Header.Set(key, value)
	}
	if c.cookies != "" {
		req.Header.Set("Cookie", c.cookies)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for key, value := range extraHeaders {
		req.Header.Set(key, value)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("error making request: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, resp.StatusCode, fmt.Errorf("error reading response: %w", err)
	}
	return resp, bodyBytes, resp.StatusCode, nil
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
