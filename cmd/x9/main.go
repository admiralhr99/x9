package main

import (
	"bufio"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/client"
	"github.com/admiralhr99/x9/pkg/config"
	"github.com/admiralhr99/x9/pkg/fuzzer"
	"github.com/admiralhr99/x9/pkg/output"
	"github.com/admiralhr99/x9/pkg/templates"
)

// Version information
var (
	version     = "2.1.0"
	buildTime   = "unknown"
	buildNumber = "unknown"
	commitHash  = "unknown"
)

func main() {
	// Initialize logger with proper levels
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)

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

	// Validate injection point
	switch cfg.InjectPoint {
	case "", "query", "body", "json", "header":
	default:
		gologger.Fatal().Msgf("Invalid -inject-point %q (use query, body, json or header)", cfg.InjectPoint)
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
		templateGen := templates.New()
		if err := templateGen.GenerateInjectionTemplate("x9-injection-detection.yaml"); err != nil {
			gologger.Fatal().Msgf("Error generating injection template: %s", err)
			return
		}
		if err := templateGen.GenerateOpenRedirectTemplate("x9-open-redirect-detection.yaml"); err != nil {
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
		writer = fileWriter

		if !cfg.Silent && cfg.OutputFormat != "raw" {
			gologger.Info().Msgf("Writing output to %s", cfg.OutputFile)
		}
	} else {
		consoleWriter := output.NewConsoleWriter(cfg.Verbose)

		// Set format for console writer if using raw output
		if cfg.OutputFormat == "raw" {
			consoleWriter.SetFormat(output.Format(cfg.OutputFormat))
		}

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

	// Initialize fuzzer
	gologger.Debug().Msg("Initializing fuzzer...")
	fuzzOptions := fuzzer.FuzzOptions{
		FuzzValues:           strings.Split(cfg.FuzzValues, ","),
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

	// Process URLs
	var urls []string
	if cfg.UrlList != "" {
		gologger.Debug().Msgf("Loading URLs from %s", cfg.UrlList)
		urls = loadUrls(cfg.UrlList)
		gologger.Debug().Msgf("Loaded %d URLs", len(urls))
	}

	stats.TotalURLs = len(urls)

	// Start timer
	startTime := time.Now()

	// Run fuzzing
	gologger.Debug().Msg("Starting fuzzing process...")
	fuzz.FuzzURLs(urls, parameters, cfg.IncludeOriginalUrls)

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

// Load URLs from file
func loadUrls(filename string) []string {
	var scanner *bufio.Scanner

	// Check if we should read from stdin
	if filename == "-" {
		gologger.Debug().Msg("Reading URLs from stdin")
		scanner = bufio.NewScanner(os.Stdin)
	} else {
		file, err := os.Open(filename)
		if err != nil {
			gologger.Fatal().Msgf("Error opening URL file: %s", err)
			return nil
		}
		defer file.Close()
		scanner = bufio.NewScanner(file)
	}

	var urls []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Skip empty lines and comments
		if line != "" && !strings.HasPrefix(line, "#") {
			// Handle URLs that might be wrapped in brackets or quotes
			line = strings.TrimPrefix(line, "<")
			line = strings.TrimSuffix(line, ">")
			line = strings.Trim(line, "\"'")

			// Add https:// prefix if no protocol is specified
			if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
				line = "https://" + line
			}

			urls = append(urls, line)
		}
	}

	if err := scanner.Err(); err != nil {
		gologger.Fatal().Msgf("Error reading URL file: %s", err)
		return nil
	}

	return urls
}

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
	gologger.Print().Msgf("%s", banner)
	gologger.Info().Msgf("X9 version %s (build: %s, commit: %s)", version, buildNumber, commitHash)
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
	gologger.Info().Msgf("Parameter Types: %s", cfg.ParamTypes)
	gologger.Info().Msgf("Output Format: %s", cfg.OutputFormat)

	if cfg.Proxy != "" {
		gologger.Info().Msgf("Proxy: %s", cfg.Proxy)
	}

	if cfg.Headers != "" {
		gologger.Info().Msgf("Custom Headers: Yes")
	}

	if cfg.Cookies != "" {
		gologger.Info().Msgf("Custom Cookies: Yes")
	}

	gologger.Info().Msg("====================")
}
