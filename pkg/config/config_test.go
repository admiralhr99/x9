package config

import (
	"os"
	"slices"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// Regression: the default level hid warnings, so "Potential vulnerabilities
// found: N" was missing from the summary exactly when N was above zero.
func TestDefaultLogLevelShowsWarnings(t *testing.T) {
	if DefaultLogLevel < levels.LevelWarning {
		t.Errorf("default level %s hides warnings", DefaultLogLevel)
	}
	if DefaultLogLevel >= levels.LevelDebug {
		t.Errorf("default level %s shows debug output", DefaultLogLevel)
	}
}

func validConfig() Config {
	return Config{GenerationStrategy: "combine", ValueStrategy: "suffix", OutputFormat: "url", ParamTypes: "all", InjectPoint: "query", MaxDepth: 1,
		Concurrency: 10, RequestTimeout: 10, RetryCount: 1, RetryWaitTime: 2, LearnRequests: 6, DetectionSensitivity: 5, MaxSampleLength: 100, ChunkSize: 1}
}

// Regression: a mistyped value was accepted and changed the run silently: -vs
// typo dropped the original value, -pt typo tested nothing at all.
func TestValidate(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Config)
		ok   bool
	}{
		{"defaults", func(c *Config) {}, true},
		{"replace and add", func(c *Config) { c.GenerationStrategy, c.ValueStrategy = "add", "replace" }, true},
		{"type list with spaces", func(c *Config) { c.ParamTypes = "hidden, reusable,external" }, true},
		{"empty type list", func(c *Config) { c.ParamTypes = "" }, true},
		{"empty injection point", func(c *Config) { c.InjectPoint = "" }, true},
		{"raw format", func(c *Config) { c.OutputFormat = "raw" }, true},
		{"deep crawl", func(c *Config) { c.MaxDepth = 5 }, true},
		{"-gs typo", func(c *Config) { c.GenerationStrategy = "typo" }, false},
		{"-vs typo", func(c *Config) { c.ValueStrategy = "sufix" }, false},
		{"-fmt typo", func(c *Config) { c.OutputFormat = "jsn" }, false},
		{"-pt typo", func(c *Config) { c.ParamTypes = "hidden,hiden" }, false},
		{"-ip typo", func(c *Config) { c.InjectPoint = "cookie" }, false},
		{"browser path", func(c *Config) { c.Headless, c.BrowserPath = true, "/usr/bin/chromium" }, true},
		{"browser path without -headless", func(c *Config) { c.BrowserPath = "/usr/bin/chromium" }, false},
		{"no sandbox", func(c *Config) { c.Headless, c.NoSandbox = true, true }, true},
		{"no sandbox without -headless", func(c *Config) { c.NoSandbox = true }, false},
		{"depth 0", func(c *Config) { c.MaxDepth = 0 }, false},
		{"zero where it means none", func(c *Config) {
			c.RequestTimeout, c.RetryCount, c.RetryWaitTime, c.RateLimit, c.ChunkSize = 0, 0, 0, 0, 0
		}, true},
		{"most sensitive", func(c *Config) { c.DetectionSensitivity = 10 }, true},
		{"-c 0", func(c *Config) { c.Concurrency = 0 }, false},
		{"-c negative", func(c *Config) { c.Concurrency = -1 }, false},
		{"-t negative", func(c *Config) { c.RequestTimeout = -1 }, false},
		{"-r negative", func(c *Config) { c.RetryCount = -1 }, false},
		{"-rw negative", func(c *Config) { c.RetryWaitTime = -1 }, false},
		{"-rl negative", func(c *Config) { c.RateLimit = -1 }, false},
		{"-ck negative, which means 1", func(c *Config) { c.ChunkSize = -1 }, true},
		{"-lr 0", func(c *Config) { c.LearnRequests = 0 }, false},
		{"-ms 0", func(c *Config) { c.MaxSampleLength = 0 }, false},
		{"-sens 0", func(c *Config) { c.DetectionSensitivity = 0 }, false},
		{"-sens 11", func(c *Config) { c.DetectionSensitivity = 11 }, false},
	} {
		cfg := validConfig()
		c.edit(&cfg)
		if err := cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

// One -H may hold several headers. Values have commas and colons as well, so
// with more than one -H each is a header of its own and its value is exact.
func TestHeaders(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // goflags keeps a file there
	args, logger := os.Args, gologger.DefaultLogger
	defer func() { os.Args, gologger.DefaultLogger = args, logger }()
	for _, c := range []struct{ given, want []string }{
		{nil, nil},
		{[]string{""}, nil},
		{[]string{"X-One: a"}, []string{"X-One: a"}},
		{[]string{`X-One: a, X-Two: "b"`}, []string{"X-One: a", `X-Two: "b"`}},
		{[]string{"X-One:a,X-Two:b"}, []string{"X-One:a", "X-Two:b"}},
		// one header with a comma in its value
		{[]string{"X-Forwarded-For: 1.1.1.1, 2.2.2.2,X-Two: b"}, []string{"X-Forwarded-For: 1.1.1.1, 2.2.2.2", "X-Two: b"}},
		{[]string{"X-Forwarded-For: 1.1.1.1:80, 2.2.2.2:80"}, []string{"X-Forwarded-For: 1.1.1.1:80, 2.2.2.2:80"}},
		{[]string{"X-Forwarded-For: 2001:db8::1, fe80::1"}, []string{"X-Forwarded-For: 2001:db8::1, fe80::1"}},
		{[]string{"X-Forwarded-Host: a.example:80, b.example:80"}, []string{"X-Forwarded-Host: a.example:80, b.example:80"}},
		{[]string{"X-Urls: https://a.example/,https://b.example/"}, []string{"X-Urls: https://a.example/,https://b.example/"}},
		{[]string{"Date: Tue, 15 Nov 2026 08:12:31 GMT, X-Two: b"}, []string{"Date: Tue, 15 Nov 2026 08:12:31 GMT", "X-Two: b"}},
		{[]string{`Link: <https://a.example>; rel="next", <https://b.example>; rel="prev"`}, []string{`Link: <https://a.example>; rel="next", <https://b.example>; rel="prev"`}},
		// repeated
		{[]string{"X-Custom: a, b:c", "X-Two: d, e: f"}, []string{"X-Custom: a, b:c", "X-Two: d, e: f"}},
		{[]string{"X-One: a, X-Two: b", ""}, []string{"X-One: a", "X-Two: b"}},
	} {
		os.Args = []string{"x9", "-l", "urls.txt"}
		for _, h := range c.given {
			os.Args = append(os.Args, "-H", h)
		}
		cfg, err := Parse()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.Headers, c.want) {
			t.Errorf("%q: got %q, want %q", c.given, cfg.Headers, c.want)
		}
	}
}
