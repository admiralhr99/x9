package config

import (
	"testing"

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
	return Config{GenerationStrategy: "combine", ValueStrategy: "suffix", OutputFormat: "url", ParamTypes: "all", InjectPoint: "query", MaxDepth: 1}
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
	} {
		cfg := validConfig()
		c.edit(&cfg)
		if err := cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok=%v", c.name, err, c.ok)
		}
	}
}
