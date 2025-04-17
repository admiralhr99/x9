package config

import (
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
	FuzzValues         string
	GenerationStrategy string
	ValueStrategy      string
	VerifyInjection    bool
	ExtractParams      bool
	MaxDepth           int
	SmartInjection     bool
	ParamTypes         string

	// HTTP options
	Concurrency     int
	RequestTimeout  int
	FollowRedirects bool
	SkipSSLVerify   bool
	Proxy           string
	Headers         string
	Cookies         string

	// Output options
	OutputFile             string
	OutputFormat           string
	Verbose                bool
	IncludeOriginalUrls    bool
	Silent                 bool
	GenerateNucleiTemplate bool
}

// Parse parses command line flags and returns a Config
func Parse() (*Config, error) {
	config := &Config{}
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("X9 - Parameter Fuzzing Tool for Bug Bounty Hunters")

	// Input options
	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&config.UrlList, "list", "l", "", "File containing list of URLs or use - for stdin"),
		flagSet.StringVarP(&config.ParametersFile, "params", "p", "", "File containing list of parameters to test"),
	)

	// Fuzzing options
	flagSet.CreateGroup("fuzzing", "Fuzzing",
		flagSet.StringVarP(&config.FuzzValues, "values", "v", `<b/admiralinjected,"admiralinjected",'admiralinjected'`, "Fuzz values separated by comma"),
		flagSet.StringVarP(&config.GenerationStrategy, "gen-strategy", "gs", "combine", "Generation strategy: combine, replace, add"),
		flagSet.StringVarP(&config.ValueStrategy, "val-strategy", "vs", "suffix", "Value strategy: suffix, prefix, replace"),
		flagSet.BoolVarP(&config.VerifyInjection, "verify", "vf", false, "Verify successful injections"),
		flagSet.BoolVarP(&config.ExtractParams, "extract", "e", false, "Extract parameters from URLs and HTML forms"),
		flagSet.IntVarP(&config.MaxDepth, "depth", "d", 1, "Maximum crawl depth for parameter discovery"),
		flagSet.BoolVarP(&config.SmartInjection, "smart", "sm", false, "Use smart injection techniques based on parameter type"),
		flagSet.StringVarP(&config.ParamTypes, "param-types", "pt", "all", "Parameter types to test: hidden, reusable, normal, all"),
	)

	// HTTP options
	flagSet.CreateGroup("config", "Configuration",
		flagSet.IntVarP(&config.Concurrency, "concurrency", "c", 10, "Number of concurrent requests"),
		flagSet.IntVarP(&config.RequestTimeout, "timeout", "t", 10, "Request timeout in seconds"),
		flagSet.BoolVarP(&config.FollowRedirects, "follow-redirects", "f", true, "Follow redirects"),
		flagSet.BoolVarP(&config.SkipSSLVerify, "insecure", "k", true, "Skip SSL certificate verification"),
		flagSet.StringVarP(&config.Proxy, "proxy", "x", "", "Proxy URL (e.g., http://127.0.0.1:8080)"),
		flagSet.StringVarP(&config.Headers, "headers", "H", "", "Custom headers as key:value separated by comma"),
		flagSet.StringVarP(&config.Cookies, "cookies", "C", "", "Cookies as key=value separated by semicolon"),
	)

	// Output options
	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&config.OutputFile, "output", "o", "", "Output file to save results"),
		flagSet.StringVarP(&config.OutputFormat, "format", "fmt", "url", "Output format: url, json, nuclei"),
		flagSet.BoolVarP(&config.Verbose, "verbose", "V", false, "Verbose output"),
		flagSet.BoolVarP(&config.IncludeOriginalUrls, "include-original", "io", false, "Include original URLs in output"),
		flagSet.BoolVarP(&config.Silent, "silent", "s", false, "Silent mode, only output results"),
		flagSet.BoolVarP(&config.GenerateNucleiTemplate, "nuclei-template", "nt", false, "Generate Nuclei template for verification"),
	)

	// Parse the flags
	if err := flagSet.Parse(); err != nil {
		return nil, err
	}

	// Configure logging based on verbosity
	if config.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if config.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	} else {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	}

	return config, nil
}
