package main

import (
	"bufio"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/browser"
	"github.com/admiralhr99/x9/pkg/client"
	"github.com/admiralhr99/x9/pkg/config"
	"github.com/admiralhr99/x9/pkg/detector"
	"github.com/admiralhr99/x9/pkg/fuzzer"
	"github.com/admiralhr99/x9/pkg/input"
	"github.com/admiralhr99/x9/pkg/output"
	"github.com/admiralhr99/x9/pkg/templates"
)

// Version information
var (
	version     = "2.3.5"
	buildTime   = "unknown"
	buildNumber = "unknown"
	commitHash  = "unknown"
)

func main() {
	// Initialize logger with proper levels
	gologger.DefaultLogger.SetMaxLevel(config.DefaultLogLevel)

	// Parse configuration
	cfg, err := config.Parse()
	if err != nil {
		gologger.Fatal().Msgf("Could not parse configuration: %s", err)
		return
	}

	// Handle raw output format
	if cfg.RawOutput {
		// If raw output is selected, set the appropriate format
		cfg.OutputFormat = "raw"

		// When raw output is used, silence is implied unless verbose is explicitly set
		if !cfg.Verbose {
			cfg.Silent = true
		}
	}

	// Adjust logging level based on config
	if cfg.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if cfg.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
		gologger.Verbose().Msgf("Verbose logging enabled")
	}

	if err := cfg.Validate(); err != nil {
		gologger.Fatal().Msgf("Could not use the given options: %s", err)
		return
	}
	statusFilter, err := fuzzer.ParseStatusFilter(cfg.FilterStatusCodes)
	if err != nil {
		gologger.Fatal().Msgf("Invalid -filter-status: %s", err)
		return
	}

	// -diff needs responses to compare, so it implies -vf.
	if cfg.DiffDetect && !cfg.VerifyInjection {
		gologger.Info().Msg("-diff requires sending requests; enabling -verify")
		cfg.VerifyInjection = true
	}

	// Without -vf the generated URLs are printed unsent, but only a response
	// has a status.
	if len(statusFilter) > 0 && !cfg.VerifyInjection {
		gologger.Info().Msg("-filter-status requires sending requests; each generated URL will be requested")
	}
	if cfg.Headless && !cfg.ExtractParams {
		gologger.Info().Msg("-headless is for parameter extraction; enabling -extract")
		cfg.ExtractParams = true
	}
	if cfg.MaxDepth > 1 && !cfg.ExtractParams {
		gologger.Info().Msg("-depth is for parameter extraction; enabling -extract")
		cfg.ExtractParams = true
	}
	if cfg.ChunkSize < 1 {
		cfg.ChunkSize = 1
	}

	var customPatterns map[string]string
	if cfg.CustomPatterns != "" {
		f, err := os.Open(cfg.CustomPatterns)
		if err != nil {
			gologger.Fatal().Msgf("Error opening custom patterns file: %s", err)
			return
		}
		customPatterns, err = detector.ParseCustomPatterns(f)
		f.Close()
		if err != nil {
			gologger.Fatal().Msgf("Error in custom patterns file %s: %s", cfg.CustomPatterns, err)
			return
		}
		gologger.Info().Msgf("Loaded %d custom patterns", len(customPatterns))
	}
	if unknown := detector.UnknownChecks(cfg.DisabledChecks, customPatterns); len(unknown) > 0 {
		gologger.Fatal().Msgf("Unknown -disable-checks %s (use %s, or a -custom-patterns name)",
			strings.Join(unknown, ", "), strings.Join(detector.CheckNames, ", "))
		return
	}

	// Drop empty fuzz values (e.g. from a trailing comma): "" is contained in
	// every response and would mark every request as reflected.
	var fuzzValues []string
	for _, v := range strings.Split(cfg.FuzzValues, ",") {
		if v != "" {
			fuzzValues = append(fuzzValues, v)
		}
	}
	if len(fuzzValues) == 0 && cfg.UrlList != "" {
		gologger.Fatal().Msg("No fuzz values given (-v)")
		return
	}

	// Check for required arguments
	if cfg.UrlList == "" && !cfg.GenerateNucleiTemplate {
		gologger.Fatal().Msg("URL list file is required (-l) or use -nt to generate a template")
		return
	}

	// Generate Nuclei template if requested
	if cfg.GenerateNucleiTemplate {
		gologger.Info().Msg("Generating Nuclei templates...")
		// Templates follow -v: reflection payloads go into the injection
		// template, a URL value's host into the open-redirect one.
		templateGen := templates.New()
		payloads, redirectHost := templates.SplitValues(fuzzValues)
		if len(payloads) > 0 {
			if err := templateGen.GenerateInjectionTemplate("x9-injection-detection.yaml", payloads); err != nil {
				gologger.Fatal().Msgf("Error generating injection template: %s", err)
				return
			}
		} else {
			gologger.Info().Msg("No reflection payload in -v; skipping the injection template")
		}
		if redirectHost == "" {
			redirectHost = templates.DefaultRedirectHost
		}
		if err := templateGen.GenerateOpenRedirectTemplate("x9-open-redirect-detection.yaml", redirectHost); err != nil {
			gologger.Fatal().Msgf("Error generating open redirect template: %s", err)
			return
		}
		gologger.Info().Msg("Nuclei templates generated successfully")

		// Exit if only template generation was requested
		if cfg.UrlList == "" {
			return
		}
	}

	// Initialize output writer
	var writer output.Writer
	if cfg.OutputFile != "" {
		format := output.Format(cfg.OutputFormat)
		fileWriter, err := output.NewFileWriter(cfg.OutputFile, format, cfg.Verbose)
		if err != nil {
			gologger.Fatal().Msgf("Error creating output file: %s", err)
			return
		}
		defer fileWriter.Close()
		fileWriter.SetIgnoreDuplicates(cfg.IgnoreDuplicates)
		fileWriter.SetStatsOnly(cfg.StatsOnly)
		writer = fileWriter

		if !cfg.Silent && cfg.OutputFormat != "raw" {
			gologger.Info().Msgf("Writing output to %s", cfg.OutputFile)
		}
	} else {
		consoleWriter := output.NewConsoleWriter(cfg.Verbose)
		consoleWriter.SetFormat(output.Format(cfg.OutputFormat))
		consoleWriter.SetIgnoreDuplicates(cfg.IgnoreDuplicates)
		consoleWriter.SetStatsOnly(cfg.StatsOnly)
		defer consoleWriter.Close()

		writer = consoleWriter
	}

	// Initialize HTTP client
	gologger.Debug().Msg("Initializing HTTP client...")
	clientOptions := client.Options{
		Timeout:         cfg.RequestTimeout,
		FollowRedirects: cfg.FollowRedirects,
		SkipSSLVerify:   cfg.SkipSSLVerify,
		Proxy:           cfg.Proxy,
		Headers:         cfg.Headers,
		Cookies:         cfg.Cookies,
		UserAgent:       cfg.UserAgent,
		RateLimit:       cfg.RateLimit,
		Retries:         cfg.RetryCount,
		RetryWait:       time.Duration(cfg.RetryWaitTime) * time.Second,
	}
	httpClient, err := client.New(clientOptions)
	if err != nil {
		gologger.Fatal().Msgf("Error creating HTTP client: %s", err)
		return
	}

	// Load parameters if provided
	var parameters []string
	if cfg.ParametersFile != "" {
		gologger.Debug().Msgf("Loading parameters from %s", cfg.ParametersFile)
		parameters = loadParameters(cfg.ParametersFile)
		gologger.Debug().Msgf("Loaded %d parameters", len(parameters))
	}

	// Initialize statistics
	stats := models.NewStats()

	// The list is read twice, streaming: first to learn every site's
	// parameter names (hidden/reusable classification, -rp), then to fuzz.
	// Stdin and pipes are spooled to a temporary file so they can be too.
	listPath, removeList, err := input.Rereadable(cfg.UrlList)
	if err != nil {
		gologger.Fatal().Msgf("Error opening URL list: %s", err)
		return
	}
	if cfg.NoSandbox {
		gologger.Warning().Msg("-no-sandbox: pages run without the browser's sandbox; only read sites you trust")
	}
	var renderer fuzzer.Renderer
	cleanup := removeList
	if cfg.Headless {
		b, err := startBrowser(cfg, httpClient)
		if err != nil {
			removeList()
			gologger.Fatal().Msgf("Could not start the browser for -headless: %s", err)
			return
		}
		renderer = b
		cleanup = func() { b.Close(); removeList() }
	}
	defer cleanup()
	// Ctrl+C skips deferred calls; don't leave the browser or the spooled
	// list behind.
	interrupted := make(chan os.Signal, 1)
	signal.Notify(interrupted, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-interrupted
		cleanup()
		os.Exit(130)
	}()

	// Initialize fuzzer
	gologger.Debug().Msg("Initializing fuzzer...")
	fuzzOptions := fuzzer.FuzzOptions{
		FuzzValues:           fuzzValues,
		GenerationStrategy:   cfg.GenerationStrategy,
		ValueStrategy:        cfg.ValueStrategy,
		VerifyInjection:      cfg.VerifyInjection,
		ExtractParams:        cfg.ExtractParams,
		ParamTypes:           cfg.ParamTypes,
		SmartInjection:       cfg.SmartInjection,
		DetectionSensitivity: cfg.DetectionSensitivity,
		ConcurrentScans:      cfg.Concurrency,
		InjectPoint:          cfg.InjectPoint,
		Method:               cfg.Method,
		DiffDetect:           cfg.DiffDetect,
		LearnRequests:        cfg.LearnRequests,
		DisabledChecks:       cfg.DisabledChecks,
		MaxSampleLength:      cfg.MaxSampleLength,
		NoProgress:           cfg.NoProgress,
		ReuseParams:          cfg.ReuseParams,
		ChunkSize:            cfg.ChunkSize,
		CustomPatterns:       customPatterns,
		StatusFilter:         statusFilter,
		CrawlDepth:           cfg.MaxDepth,
		Renderer:             renderer,
	}
	fuzz := fuzzer.New(httpClient, writer, fuzzOptions, stats)

	// Print banner
	if !cfg.Silent && cfg.OutputFormat != "raw" {
		printBanner()
	}

	// Print configuration summary
	if cfg.Verbose && cfg.OutputFormat != "raw" {
		printConfig(cfg)
	}

	total := 0
	firstPass := input.NewEndpointSet()
	err = input.ForEach(listPath, func(u string) {
		if cfg.DedupeEndpoints && !firstPass.Add(u) {
			return
		}
		fuzz.ObserveURL(u)
		total++
	})
	if err != nil {
		cleanup()
		gologger.Fatal().Msgf("Error reading URL list: %s", err)
		return
	}
	gologger.Debug().Msgf("Loaded %d URLs", total)
	stats.TotalURLs = total

	// Start timer
	startTime := time.Now()

	// Run fuzzing
	gologger.Debug().Msg("Starting fuzzing process...")
	urlChan := make(chan string, cfg.Concurrency*2)
	go func() {
		defer close(urlChan)
		secondPass := input.NewEndpointSet()
		err := input.ForEach(listPath, func(u string) {
			if cfg.DedupeEndpoints && !secondPass.Add(u) {
				return
			}
			urlChan <- u
		})
		if err != nil {
			gologger.Error().Msgf("Error re-reading URL list: %s", err)
		}
	}()
	fuzz.FuzzStream(urlChan, total, parameters, cfg.IncludeOriginalUrls)

	// Calculate total duration
	duration := time.Since(startTime)

	// Print final statistics (skip for raw output)
	if !cfg.Silent && cfg.OutputFormat != "raw" {
		gologger.Info().Msgf("=== X9 Fuzzing Complete ===")
		gologger.Info().Msgf("Total URLs processed: %d", stats.ProcessedURLs)
		gologger.Info().Msgf("Unique domains scanned: %d", stats.GetUniqueDomainsCount())
		gologger.Info().Msgf("Unique parameters tested: %d", stats.GetUniqueParametersCount())
		gologger.Info().Msgf("Total injections: %d", stats.TotalInjections)

		// Use different formatting for vulnerabilities found
		if stats.VulnerableURLs > 0 {
			gologger.Warning().Msgf("Potential vulnerabilities found: %d", stats.VulnerableURLs)
		} else {
			gologger.Info().Msgf("Potential vulnerabilities found: %d", stats.VulnerableURLs)
		}

		gologger.Info().Msgf("Parameters with reflections: %d", stats.ReflectedURLs)
		if cfg.DiffDetect {
			if stats.ReactedURLs > 0 {
				gologger.Warning().Msgf("Parameters that changed the response (no reflection): %d", stats.ReactedURLs)
			} else {
				gologger.Info().Msgf("Parameters that changed the response (no reflection): %d", stats.ReactedURLs)
			}
		}
		gologger.Info().Msgf("Time taken: %s", duration)
		gologger.Info().Msg("Happy hunting!")
	}
}

const (
	// maxTabs bounds the browser's memory: every tab is a process of its own.
	maxTabs = 8
	// minRenderTime is the least time a page gets to finish, whatever -t says.
	minRenderTime = 15 * time.Second
)

// startBrowser starts the browser for -headless with the HTTP options of c.
func startBrowser(cfg *config.Config, c *client.Client) (*browser.Browser, error) {
	headers, userAgent := c.Identity()
	return browser.New(browser.Options{
		Path:          cfg.BrowserPath,
		Proxy:         cfg.Proxy,
		UserAgent:     userAgent,
		Headers:       headers,
		Cookies:       cfg.Cookies,
		SkipSSLVerify: cfg.SkipSSLVerify,
		NoSandbox:     cfg.NoSandbox,
		Timeout:       max(minRenderTime, time.Duration(cfg.RequestTimeout)*time.Second),
		MaxTabs:       min(max(cfg.Concurrency, 1), maxTabs),
		Throttle:      c.Wait,
	})
}

// maxLineSize caps a single input line (very long parameter names would
// otherwise exceed the scanner's 64KB default and abort the run).
const maxLineSize = 4 * 1024 * 1024

// Load parameters from file
func loadParameters(filename string) []string {
	file, err := os.Open(filename)
	if err != nil {
		gologger.Fatal().Msgf("Error opening parameters file: %s", err)
		return nil
	}
	defer file.Close()

	var parameters []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineSize)
	for scanner.Scan() {
		param := strings.TrimSpace(scanner.Text())
		if param != "" && !strings.HasPrefix(param, "#") {
			parameters = append(parameters, param)
		}
	}

	if err := scanner.Err(); err != nil {
		gologger.Fatal().Msgf("Error reading parameters file: %s", err)
		return nil
	}

	return parameters
}

// Print banner
func printBanner() {
	banner := `
  _  _  ___    ___ _   _ ___________ ___ 
 | || |/ _ \  | __| | | |_  /_  / __| _ \
 | __ | (_) | | _|| |_| |/ / / /| _||   /
 |_||_|\___/  |_|  \___//___/___|___|_|_\
 
 Parameter Fuzzing Tool for Bug Bounty Hunters
 v` + version + `
`
	// Banner goes to stderr; stdout carries results only.
	fmt.Fprintln(os.Stderr, banner)
	gologger.Info().Msgf("X9 version %s (build: %s, commit: %s, built: %s)", version, buildNumber, commitHash, buildTime)
}

// Print configuration summary
func printConfig(cfg *config.Config) {
	gologger.Info().Msg("=== Configuration ===")
	gologger.Info().Msgf("URL List: %s", cfg.UrlList)
	gologger.Info().Msgf("Concurrency: %d", cfg.Concurrency)
	gologger.Info().Msgf("Fuzz Values: %s", cfg.FuzzValues)
	gologger.Info().Msgf("Generation Strategy: %s", cfg.GenerationStrategy)
	gologger.Info().Msgf("Value Strategy: %s", cfg.ValueStrategy)
	gologger.Info().Msgf("Verify Injection: %v", cfg.VerifyInjection)
	gologger.Info().Msgf("Extract Parameters: %v", cfg.ExtractParams)
	gologger.Info().Msgf("Headless Browser: %v", cfg.Headless)
	gologger.Info().Msgf("Parameter Types: %s", cfg.ParamTypes)
	gologger.Info().Msgf("Output Format: %s", cfg.OutputFormat)

	if cfg.Proxy != "" {
		gologger.Info().Msgf("Proxy: %s", cfg.Proxy)
	}

	if len(cfg.Headers) > 0 {
		gologger.Info().Msgf("Custom Headers: Yes")
	}

	if cfg.Cookies != "" {
		gologger.Info().Msgf("Custom Cookies: Yes")
	}

	gologger.Info().Msg("====================")
}
