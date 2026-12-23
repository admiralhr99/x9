package config

import (
	"os"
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

// Regression: only the last of several -H was sent.
func TestRepeatedHeaders(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // goflags keeps a file there
	args, level := os.Args, gologger.DefaultLogger
	defer func() { os.Args, gologger.DefaultLogger = args, level }()
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"-H", "X-One: a", "-H", "Date: Tue, 15 Nov 2026 08:12:31 GMT"}, "X-One: a,Date: Tue, 15 Nov 2026 08:12:31 GMT"},
		{[]string{"-H", "X-One: a, X-Two: \"b\""}, "X-One: a, X-Two: \"b\""},
		{nil, ""},
	} {
		os.Args = append([]string{"x9", "-l", "urls.txt"}, c.args...)
		cfg, err := Parse()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Headers; got != c.want {
			t.Errorf("%q: got %q, want %q", c.args, got, c.want)
		}
	}
}
