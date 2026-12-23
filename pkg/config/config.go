package config

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// Config stores the application configuration
type Config struct {
	// Input options
	UrlList        string
	ParametersFile string

	// Fuzzing options
	FuzzValues           string
	GenerationStrategy   string
	ValueStrategy        string
	VerifyInjection      bool
	ExtractParams        bool
	MaxDepth             int
	Headless             bool
	BrowserPath          string
	NoSandbox            bool
	SmartInjection       bool
	ParamTypes           string
	DetectionSensitivity int
	InjectPoint          string
	Method               string
	DiffDetect           bool
	LearnRequests        int
	ReuseParams          bool
	ChunkSize            int

	// HTTP options
	Concurrency     int
	RequestTimeout  int
	FollowRedirects bool
	SkipSSLVerify   bool
	Proxy           string
	Headers         []string
	Cookies         string
	UserAgent       string

	// Output options
	OutputFile             string
	OutputFormat           string
	RawOutput              bool
	Verbose                bool
	IncludeOriginalUrls    bool
	Silent                 bool
	GenerateNucleiTemplate bool
	NoProgress             bool
	StatsOnly              bool

	// Advanced options
	DedupeEndpoints   bool
	DisabledChecks    goflags.StringSlice
	CustomPatterns    string
	MaxSampleLength   int
	IgnoreDuplicates  bool
	RateLimit         int
	RetryCount        int
	RetryWaitTime     int
	FilterStatusCodes string
}

// DefaultLogLevel shows info and warnings. gologger ranks Warning after Info,
// so a maximum of LevelInfo hid every warning, including the summary's
// "Potential vulnerabilities found".
const DefaultLogLevel = levels.LevelWarning

// list is the value of an option that takes a list. If the option is repeated,
// the lists are joined; with a plain string only the last one would count.
type list struct {
	to    *string // holds the default until the option is given
	sep   string
	given bool
}

func (l *list) String() string {
	if l.to == nil { // goflags compares with a zero list
		return ""
	}
	return *l.to
}

func (l *list) Set(value string) error {
	if before := strings.TrimRight(*l.to, l.sep); l.given && before != "" {
		value = before + l.sep + value
	}
	*l.to, l.given = value, true
	return nil
}

// Parse parses command line flags and returns a Config
func Parse() (*Config, error) {
	config := &Config{
		FuzzValues: `<b/admiralinjected,"admiralinjected",'admiralinjected'`,
		ParamTypes: "all",
	}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("X9 - Parameter Fuzzing Tool for Bug Bounty Hunters")

	// Input options
	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&config.UrlList, "list", "l", "", "File containing list of URLs or use - for stdin"),
		flagSet.StringVarP(&config.ParametersFile, "params", "p", "", "File containing list of parameters to test"),
	)

	// Fuzzing options
	flagSet.CreateGroup("fuzzing", "Fuzzing",
		flagSet.VarP(&list{to: &config.FuzzValues, sep: ","}, "values", "v", "Fuzz values separated by comma; can be repeated"),
		flagSet.StringVarP(&config.GenerationStrategy, "gen-strategy", "gs", "combine", "Generation strategy: combine, replace, add (same as combine)"),
		flagSet.StringVarP(&config.ValueStrategy, "val-strategy", "vs", "suffix", "Value strategy: suffix, prefix, replace"),
		flagSet.BoolVarP(&config.VerifyInjection, "verify", "vf", false, "Verify successful injections"),
		flagSet.BoolVarP(&config.ExtractParams, "extract", "e", false, "Extract parameters from URLs and HTML forms"),
		flagSet.IntVarP(&config.MaxDepth, "depth", "d", 1, "Crawl depth for -e: 1 reads only the page itself, 2 also the pages it links to on the same host, and so on"),
		flagSet.BoolVarP(&config.Headless, "headless", "hl", false, "Read pages for -e and -d in a headless Chrome/Chromium, after their JavaScript ran"),
		flagSet.StringVarP(&config.BrowserPath, "browser-path", "bp", "", "Browser to run for -headless (default: an installed Chrome, Chromium or Edge)"),
		flagSet.BoolVarP(&config.NoSandbox, "no-sandbox", "ns", false, "Run the -headless browser without its sandbox, for root and containers (less safe: the sandbox protects this machine from malicious pages)"),
		flagSet.BoolVarP(&config.SmartInjection, "smart", "sm", false, "Keep the default value of fields found with -e (payload added per -vs), and report hidden and reusable ones that are not reflected"),
		flagSet.VarP(&list{to: &config.ParamTypes, sep: ","}, "param-types", "pt", "Parameter types to test: normal, reusable, hidden, external (all -p names), all"),
		flagSet.BoolVarP(&config.ReuseParams, "reuse-params", "rp", false, "Also test each URL with the parameter names seen on other URLs of the same site"),
		flagSet.IntVarP(&config.ChunkSize, "chunk", "ck", 1, "Added parameters per request; a hit is re-tested one parameter at a time with -vf"),
		flagSet.IntVarP(&config.DetectionSensitivity, "sensitivity", "sens", 5, "Detection sensitivity (1-10)"),
		flagSet.StringVarP(&config.InjectPoint, "inject-point", "ip", "query", "Where to inject: query, body, json, header"),
		flagSet.StringVarP(&config.Method, "method", "X", "", "HTTP method override (default GET for query/header, POST for body/json)"),
		flagSet.BoolVarP(&config.DiffDetect, "diff-detect", "diff", false, "Flag params that change the response (status/length) even without reflection"),
		flagSet.IntVarP(&config.LearnRequests, "learn-requests", "lr", 6, "Baseline learning requests per URL for -diff"),
	)

	// HTTP options
	// See splitHeaders.
	var headers goflags.StringSlice
	flagSet.CreateGroup("http", "HTTP Options",
		flagSet.IntVarP(&config.Concurrency, "concurrency", "c", 10, "Number of concurrent requests"),
		flagSet.IntVarP(&config.RequestTimeout, "timeout", "t", 10, "Request timeout in seconds (0 for none)"),
		flagSet.BoolVarP(&config.FollowRedirects, "follow-redirects", "f", true, "Follow redirects"),
		flagSet.BoolVarP(&config.SkipSSLVerify, "insecure", "k", true, "Skip SSL certificate verification"),
		flagSet.StringVarP(&config.Proxy, "proxy", "x", "", "Proxy URL (e.g., http://127.0.0.1:8080)"),
		flagSet.StringSliceVarP(&headers, "headers", "H", nil, "Custom header as key:value; repeat it, or separate several by comma", goflags.StringSliceOptions),
		flagSet.VarP(&list{to: &config.Cookies, sep: "; "}, "cookies", "C", "Cookies as key=value separated by semicolon; can be repeated"),
		flagSet.StringVarP(&config.UserAgent, "user-agent", "ua", "", "Custom User-Agent string"),
		flagSet.IntVarP(&config.RateLimit, "rate-limit", "rl", 0, "Maximum requests per second (0 for unlimited)"),
		flagSet.IntVarP(&config.RetryCount, "retry", "r", 1, "Number of times to retry failed requests"),
		flagSet.IntVarP(&config.RetryWaitTime, "retry-wait", "rw", 2, "Seconds to wait between retries"),
		flagSet.VarP(&list{to: &config.FilterStatusCodes, sep: ","}, "filter-status", "fs", "Only output results with these response status codes (e.g., 200,301-399)"),
	)

	// Output options
	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&config.OutputFile, "output", "o", "", "Output file to save results"),
		flagSet.StringVarP(&config.OutputFormat, "format", "fmt", "url", "Output format: url, json, nuclei"),
		flagSet.BoolVarP(&config.RawOutput, "raw", "R", false, "Output only raw URLs (for direct piping to nuclei)"),
		flagSet.BoolVarP(&config.Verbose, "verbose", "V", false, "Verbose output"),
		flagSet.BoolVarP(&config.IncludeOriginalUrls, "include-original", "io", false, "Include original URLs in output"),
		flagSet.BoolVarP(&config.Silent, "silent", "s", false, "Silent mode, only output results"),
		flagSet.BoolVarP(&config.GenerateNucleiTemplate, "nuclei-template", "nt", false, "Generate Nuclei template for verification"),
		flagSet.BoolVarP(&config.NoProgress, "no-progress", "np", false, "Disable progress reporting"),
		flagSet.BoolVarP(&config.StatsOnly, "stats-only", "so", false, "Only show statistics, no detailed output"),
	)

	// Create a default empty StringSlice for disabled checks
	var defaultDisabledChecks goflags.StringSlice

	// Advanced options. -dc must split on commas: with an empty goflags.Options{}
	// "-dc template_literal,input_value" became one entry and disabled nothing.
	flagSet.CreateGroup("advanced", "Advanced Options",
		flagSet.StringSliceVarP(&config.DisabledChecks, "disable-checks", "dc", defaultDisabledChecks, "Disable specific checks (e.g., template_literal,input_value)", goflags.CommaSeparatedStringSliceOptions),
		flagSet.StringVarP(&config.CustomPatterns, "custom-patterns", "cp", "", "File of extra reflection contexts, one 'name: regex' per line, FUZZ marks the payload"),
		flagSet.BoolVarP(&config.DedupeEndpoints, "dedupe-endpoints", "de", false, "Test only the first URL per host, path and parameter names"),
		flagSet.IntVarP(&config.MaxSampleLength, "max-sample", "ms", 100, "Maximum length of reflection samples in output"),
		flagSet.BoolVarP(&config.IgnoreDuplicates, "ignore-duplicates", "id", true, "Ignore duplicate URLs in results"),
	)

	// Parse the flags
	if err := flagSet.Parse(); err != nil {
		return nil, err
	}
	config.Headers = splitHeaders(headers)

	// Configure logging based on verbosity
	if config.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if config.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	} else {
		gologger.DefaultLogger.SetMaxLevel(DefaultLogLevel)
	}

	return config, nil
}

// listedHeader matches the start of a further header in a comma-separated -H.
// Names could also start with a digit or have dots, but then "10.0.0.2:80" and
// "b.example:80" in a list of hosts would be headers.
var listedHeader = regexp.MustCompile(`^\s*[A-Za-z][\w-]*\s*:`)

// splitHeaders returns the headers given with -H. If it is used more than once,
// each is one header with an exact value. A single one can hold several headers
// separated by commas; a piece that is no header, such as a part of a date, a
// URL or an IPv6 address, continues the value before it.
func splitHeaders(given []string) []string {
	given = slices.DeleteFunc(given, func(h string) bool { return strings.TrimSpace(h) == "" })
	if len(given) != 1 {
		return given
	}
	var headers []string
	for _, piece := range strings.Split(given[0], ",") {
		name := listedHeader.FindString(piece)
		starts := name != "" && !strings.HasPrefix(piece[len(name):], "//") && net.ParseIP(strings.TrimSpace(piece)) == nil
		switch {
		case strings.TrimSpace(piece) == "":
		case starts || len(headers) == 0:
			headers = append(headers, strings.TrimSpace(piece))
		default:
			headers[len(headers)-1] += "," + piece
		}
	}
	return headers
}

// String returns a string representation of the config
func (c *Config) String() string {
	result := "Configuration:\n"

	// Input
	result += "  Input:\n"
	result += "    URL List: " + valueOrNone(c.UrlList) + "\n"
	result += "    Parameters File: " + valueOrNone(c.ParametersFile) + "\n"

	// Fuzzing
	result += "  Fuzzing:\n"
	result += "    Fuzz Values: " + valueOrNone(c.FuzzValues) + "\n"
	result += "    Generation Strategy: " + c.GenerationStrategy + "\n"
	result += "    Value Strategy: " + c.ValueStrategy + "\n"
	result += "    Verify Injection: " + boolToString(c.VerifyInjection) + "\n"
	result += "    Extract Parameters: " + boolToString(c.ExtractParams) + "\n"
	result += "    Smart Injection: " + boolToString(c.SmartInjection) + "\n"
	result += "    Parameter Types: " + c.ParamTypes + "\n"
	result += "    Detection Sensitivity: " + intToString(c.DetectionSensitivity) + "\n"

	// HTTP
	result += "  HTTP Options:\n"
	result += "    Concurrency: " + intToString(c.Concurrency) + "\n"
	result += "    Timeout: " + intToString(c.RequestTimeout) + " seconds\n"
	result += "    Follow Redirects: " + boolToString(c.FollowRedirects) + "\n"
	result += "    Skip SSL Verify: " + boolToString(c.SkipSSLVerify) + "\n"
	result += "    Proxy: " + valueOrNone(c.Proxy) + "\n"

	// Output
	result += "  Output:\n"
	result += "    Output File: " + valueOrNone(c.OutputFile) + "\n"
	result += "    Format: " + c.OutputFormat + "\n"
	result += "    Raw Output: " + boolToString(c.RawOutput) + "\n"
	result += "    Verbose: " + boolToString(c.Verbose) + "\n"
	result += "    Silent: " + boolToString(c.Silent) + "\n"

	return result
}

// Helper functions
func valueOrNone(s string) string {
	if s == "" {
		return "None"
	}
	return s
}

func boolToString(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func intToString(i int) string {
	return strconv.Itoa(i)
}

// Validate rejects option values that would otherwise be ignored or silently
// change the run, such as a mistyped strategy or parameter type.
func (c *Config) Validate() error {
	oneOf := func(flag, value string, allowed ...string) error {
		if slices.Contains(allowed, value) {
			return nil
		}
		return fmt.Errorf("invalid %s %q (use %s)", flag, value, strings.Join(allowed, ", "))
	}
	errs := []error{
		oneOf("-gen-strategy", c.GenerationStrategy, "combine", "replace", "add"),
		oneOf("-val-strategy", c.ValueStrategy, "suffix", "prefix", "replace"),
		oneOf("-format", c.OutputFormat, "url", "json", "nuclei", "raw"),
	}
	if c.InjectPoint != "" {
		errs = append(errs, oneOf("-inject-point", c.InjectPoint, "query", "body", "json", "header"))
	}
	for _, t := range strings.Split(c.ParamTypes, ",") {
		if t = strings.TrimSpace(t); t != "" {
			errs = append(errs, oneOf("-param-types", t, "normal", "reusable", "hidden", "external", "all"))
		}
	}
	for _, n := range []struct {
		flag       string
		value, min int
	}{
		{"-concurrency", c.Concurrency, 1},
		{"-timeout", c.RequestTimeout, 0},
		{"-retry", c.RetryCount, 0},
		{"-retry-wait", c.RetryWaitTime, 0},
		{"-rate-limit", c.RateLimit, 0},
		{"-learn-requests", c.LearnRequests, 1},
		{"-max-sample", c.MaxSampleLength, 1},
		{"-sensitivity", c.DetectionSensitivity, 1},
	} {
		if n.value < n.min {
			errs = append(errs, fmt.Errorf("invalid %s %d (at least %d)", n.flag, n.value, n.min))
		}
	}
	if c.DetectionSensitivity > 10 {
		errs = append(errs, fmt.Errorf("invalid -sensitivity %d (at most 10)", c.DetectionSensitivity))
	}
	if c.MaxDepth < 1 {
		errs = append(errs, fmt.Errorf("invalid -depth %d (1 is the page itself, 2 adds the pages it links to)", c.MaxDepth))
	}
	if c.BrowserPath != "" && !c.Headless {
		errs = append(errs, errors.New("-browser-path needs -headless"))
	}
	if c.NoSandbox && !c.Headless {
		errs = append(errs, errors.New("-no-sandbox needs -headless"))
	}
	return errors.Join(errs...)
}
