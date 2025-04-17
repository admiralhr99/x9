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

func main() {
	// Parse configuration
	cfg, err := config.Parse()
	if err != nil {
		gologger.Fatal().Msgf("Could not parse configuration: %s", err)
		return
	}

	// Check for required arguments
	if cfg.UrlList == "" && !cfg.GenerateNucleiTemplate {
		gologger.Fatal().Msg("URL list file is required (-l) or use -nt to generate a template")
		return
	}

	// Generate Nuclei template if requested
	if cfg.GenerateNucleiTemplate {
		templateGen := templates.New()
		if err := templateGen.GenerateInjectionTemplate("x9-injection-detection.yaml"); err != nil {
			gologger.Fatal().Msgf("Error generating injection template: %s", err)
			return
		}
		if err := templateGen.GenerateOpenRedirectTemplate("x9-open-redirect-detection.yaml"); err != nil {
			gologger.Fatal().Msgf("Error generating open redirect template: %s", err)
			return
		}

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
	} else {
		writer = output.NewConsoleWriter(cfg.Verbose)
	}

	// Initialize HTTP client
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
		parameters = loadParameters(cfg.ParametersFile)
	}

	// Initialize statistics
	stats := models.NewStats()

	// Initialize fuzzer
	fuzzOptions := fuzzer.FuzzOptions{
		FuzzValues:         strings.Split(cfg.FuzzValues, ","),
		GenerationStrategy: cfg.GenerationStrategy,
		ValueStrategy:      cfg.ValueStrategy,
		VerifyInjection:    cfg.VerifyInjection,
		ExtractParams:      cfg.ExtractParams,
		ParamTypes:         cfg.ParamTypes,
		SmartInjection:     cfg.SmartInjection,
	}
	fuzz := fuzzer.New(httpClient, writer, fuzzOptions, stats)

	// Print banner
	if !cfg.Silent {
		printBanner()
	}

	// Print configuration summary
	if cfg.Verbose {
		printConfig(cfg)
	}

	// Process URLs
	urls := loadUrls(cfg.UrlList)
	stats.TotalURLs = len(urls)

	// Start timer
	startTime := time.Now()

	// Run fuzzing
	fuzz.FuzzURLs(urls, parameters, cfg.IncludeOriginalUrls)

	// Calculate total duration
	duration := time.Since(startTime)

	// Print final statistics
	if !cfg.Silent {
		gologger.Info().Msgf("=== X9 Fuzzing Complete ===")
		gologger.Info().Msgf("Total URLs processed: %d", stats.ProcessedURLs)
		gologger.Info().Msgf("Unique domains scanned: %d", stats.GetUniqueDomainsCount())
		gologger.Info().Msgf("Unique parameters tested: %d", stats.GetUniqueParametersCount())
		gologger.Info().Msgf("Total injections: %d", stats.TotalInjections)
		gologger.Info().Msgf("Potential vulnerabilities found: %d", stats.VulnerableURLs)
		gologger.Info().Msgf("Parameters with reflections: %d", stats.ReflectedURLs)
		gologger.Info().Msgf("Time taken: %s", duration)
		gologger.Info().Msg("Happy hunting!")
	}
}

// Load URLs from file
func loadUrls(filename string) []string {
	var scanner *bufio.Scanner

	// Check if we should read from stdin
	if filename == "-" {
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
 v2.0.0
`
	gologger.Print().Msgf("%s", banner)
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
	gologger.Info().Msg("====================")
}
