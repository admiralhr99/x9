package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
)

// Configuration struct to store command line arguments
type Config struct {
	UrlList             string
	Concurrency         int
	FuzzValues          string
	GenerationStrategy  string
	ValueStrategy       string
	ParametersFile      string
	RequestTimeout      int
	OutputFile          string
	Verbose             bool
	FollowRedirects     bool
	IncludeOriginalUrls bool
	VerifyInjection     bool
	OutputFormat        string
	ExtractParams       bool
	Proxy               string
	Headers             string
	Cookies             string
	MaxDepth            int
	SkipSSLVerify       bool
	Silent              bool
}

// Global variables
var (
	config      Config
	client      *http.Client
	parameters  []string
	outputMutex sync.Mutex
	outputFile  *os.File
	stats       struct {
		totalURLs      int
		processedURLs  int
		vulnerableURLs int
		sync.Mutex
	}
)

func main() {
	// Initialize gologger
	gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)

	// Parse command line arguments using goflags
	flagSet := goflags.NewFlagSet()
	flagSet.SetDescription("X9 - Parameter Fuzzing Tool for Bug Bounty Hunters")

	flagSet.CreateGroup("input", "Input",
		flagSet.StringVarP(&config.UrlList, "list", "l", "", "File containing list of URLs or use - for stdin"),
		flagSet.StringVarP(&config.ParametersFile, "params", "p", "", "File containing list of parameters to test"),
	)

	flagSet.CreateGroup("fuzzing", "Fuzzing",
		flagSet.StringVarP(&config.FuzzValues, "values", "v", `<b/voorivexinjected,"voorivexinjected",'voorivexinjected'`, "Fuzz values separated by comma"),
		flagSet.StringVarP(&config.GenerationStrategy, "gen-strategy", "gs", "combine", "Generation strategy: combine, replace, add"),
		flagSet.StringVarP(&config.ValueStrategy, "val-strategy", "vs", "suffix", "Value strategy: suffix, prefix, replace"),
		flagSet.BoolVarP(&config.VerifyInjection, "verify", "vf", false, "Verify successful injections"),
		flagSet.BoolVarP(&config.ExtractParams, "extract", "e", false, "Extract parameters from URLs and HTML forms"),
		flagSet.IntVarP(&config.MaxDepth, "depth", "d", 1, "Maximum crawl depth for parameter discovery"),
	)

	flagSet.CreateGroup("config", "Configuration",
		flagSet.IntVarP(&config.Concurrency, "concurrency", "c", 10, "Number of concurrent requests"),
		flagSet.IntVarP(&config.RequestTimeout, "timeout", "t", 10, "Request timeout in seconds"),
		flagSet.BoolVarP(&config.FollowRedirects, "follow-redirects", "f", true, "Follow redirects"),
		flagSet.BoolVarP(&config.SkipSSLVerify, "insecure", "k", true, "Skip SSL certificate verification"),
		flagSet.StringVarP(&config.Proxy, "proxy", "x", "", "Proxy URL (e.g., http://127.0.0.1:8080)"),
		flagSet.StringVarP(&config.Headers, "headers", "H", "", "Custom headers as key:value separated by comma"),
		flagSet.StringVarP(&config.Cookies, "cookies", "C", "", "Cookies as key=value separated by semicolon"),
	)

	flagSet.CreateGroup("output", "Output",
		flagSet.StringVarP(&config.OutputFile, "output", "o", "", "Output file to save results"),
		flagSet.StringVarP(&config.OutputFormat, "format", "fmt", "url", "Output format: url, json, nuclei"),
		flagSet.BoolVarP(&config.Verbose, "verbose", "V", false, "Verbose output"),
		flagSet.BoolVarP(&config.IncludeOriginalUrls, "include-original", "io", false, "Include original URLs in output"),
		flagSet.BoolVarP(&config.Silent, "silent", "s", false, "Silent mode, only output results"),
	)

	// Parse the flags
	if err := flagSet.Parse(); err != nil {
		gologger.Fatal().Msgf("Could not parse flags: %s\n", err)
	}

	// Check for required arguments
	if config.UrlList == "" {
		gologger.Fatal().Msg("URL list file is required (-l)")
		return
	}

	// Configure gologger based on verbosity
	if config.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	} else if config.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	}

	// Configure output file if specified
	if config.OutputFile != "" {
		var err error
		outputFile, err = os.Create(config.OutputFile)
		if err != nil {
			gologger.Fatal().Msgf("Error creating output file: %s\n", err)
			return
		}
		defer outputFile.Close()
	}

	// Initialize HTTP client with custom configuration
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: config.SkipSSLVerify},
		MaxIdleConns:    100,
		IdleConnTimeout: 90 * time.Second,
	}

	// Setup proxy if specified
	if config.Proxy != "" {
		proxyURL, err := url.Parse(config.Proxy)
		if err != nil {
			gologger.Fatal().Msgf("Error parsing proxy URL: %s\n", err)
			return
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}

	client = &http.Client{
		Transport: transport,
		Timeout:   time.Duration(config.RequestTimeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !config.FollowRedirects {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	// Load custom parameters if provided
	if config.ParametersFile != "" {
		loadParameters(config.ParametersFile)
	}

	// Process URLs
	urls := loadUrls(config.UrlList)
	fuzzValues := strings.Split(config.FuzzValues, ",")

	// Update statistics
	stats.totalURLs = len(urls)

	// Print banner
	if !config.Silent {
		printBanner()
	}

	// Print configuration summary
	if config.Verbose {
		printConfig(fuzzValues)
	}

	// Initialize a channel for workers
	jobs := make(chan string, len(urls))
	var wg sync.WaitGroup

	// Start timer
	startTime := time.Now()

	// Start workers
	for i := 0; i < config.Concurrency; i++ {
		wg.Add(1)
		go worker(jobs, &wg, fuzzValues)
	}

	// Send jobs to workers
	for _, u := range urls {
		jobs <- u
	}
	close(jobs)

	// Print progress indicator if verbose
	if config.Verbose && !config.Silent {
		go func() {
			for {
				stats.Lock()
				processed := stats.processedURLs
				vulnerable := stats.vulnerableURLs
				stats.Unlock()

				if processed >= stats.totalURLs {
					break
				}

				gologger.Info().Msgf("Progress: [%d/%d] URLs processed | %d potential vulnerabilities found",
					processed, stats.totalURLs, vulnerable)
				time.Sleep(500 * time.Millisecond)
			}
		}()
	}

	wg.Wait()

	// Calculate total duration
	duration := time.Since(startTime)

	// Print final statistics
	if !config.Silent {
		stats.Lock()
		gologger.Info().Msgf("=== X9 Fuzzing Complete ===")
		gologger.Info().Msgf("Total URLs processed: %d", stats.processedURLs)
		gologger.Info().Msgf("Potential vulnerabilities found: %d", stats.vulnerableURLs)
		gologger.Info().Msgf("Time taken: %s", duration)
		stats.Unlock()

		gologger.Info().Msg("Happy hunting!")
	}
}

// Worker function to process URLs
func worker(jobs <-chan string, wg *sync.WaitGroup, fuzzValues []string) {
	defer wg.Done()

	for urlStr := range jobs {
		urlStr = strings.TrimSpace(urlStr)
		if urlStr == "" || !strings.HasPrefix(urlStr, "http") {
			continue
		}

		// Update processed URL count
		stats.Lock()
		stats.processedURLs++
		stats.Unlock()

		// Include original URL if requested
		if config.IncludeOriginalUrls {
			writeOutput(urlStr, "", "original")
		}

		// Parse URL
		parsedURL, err := url.Parse(urlStr)
		if err != nil {
			if config.Verbose {
				gologger.Warning().Msgf("Error parsing URL %s: %s", urlStr, err)
			}
			continue
		}

		// Extract additional parameters if configured
		var discoveredParams []string
		if config.ExtractParams {
			// Get the page content to extract forms and hidden inputs
			statusCode, body, err := makeRequest(urlStr)
			if err != nil {
				if config.Verbose {
					gologger.Warning().Msgf("Error fetching URL %s: %s", urlStr, err)
				}
				continue
			}

			if statusCode >= 200 && statusCode < 300 {
				extractedParams := extractParametersFromHTML(body)
				discoveredParams = append(discoveredParams, extractedParams...)

				// Extract potential reusable parameters from URLs in the page
				extractedURLParams := extractParametersFromURLs(body)
				discoveredParams = append(discoveredParams, extractedURLParams...)

				// Deduplicate parameters
				discoveredParams = uniqueSlice(discoveredParams)

				if config.Verbose && len(discoveredParams) > 0 {
					gologger.Info().Msgf("Discovered %d parameters from %s", len(discoveredParams), urlStr)
				}
			}
		}

		// Get existing parameters
		queryParams := parsedURL.Query()
		existingParams := make(map[string][]string)
		for k, v := range queryParams {
			existingParams[k] = v
		}

		// Add discovered parameters to our list
		for _, param := range discoveredParams {
			if _, exists := existingParams[param]; !exists {
				parameters = append(parameters, param)
			}
		}

		// Generate fuzzed URLs based on strategy
		var fuzzedURLs []string

		switch config.GenerationStrategy {
		case "combine":
			// Combine existing parameters with fuzz values
			for param, values := range existingParams {
				for _, value := range values {
					for _, fuzzValue := range fuzzValues {
						fuzzedValue := applyValueStrategy(value, fuzzValue, config.ValueStrategy)
						fuzzedURL := generateURL(parsedURL, param, fuzzedValue)
						fuzzedURLs = append(fuzzedURLs, fuzzedURL)
					}
				}
			}

			// Add hidden parameters if a parameter file is provided or discovered
			paramList := uniqueSlice(parameters)
			for _, param := range paramList {
				if _, exists := existingParams[param]; !exists {
					for _, fuzzValue := range fuzzValues {
						fuzzedURL := generateURL(parsedURL, param, fuzzValue)
						fuzzedURLs = append(fuzzedURLs, fuzzedURL)
					}
				}
			}

		case "replace":
			// Replace existing parameters with parameters from the file or discovered
			paramList := uniqueSlice(parameters)
			if len(paramList) > 0 {
				for _, param := range paramList {
					for _, fuzzValue := range fuzzValues {
						fuzzedURL := generateURL(parsedURL, param, fuzzValue)
						fuzzedURLs = append(fuzzedURLs, fuzzedURL)
					}
				}
			} else {
				// If no parameter file is provided, use existing parameters
				for param := range existingParams {
					for _, fuzzValue := range fuzzValues {
						fuzzedURL := generateURL(parsedURL, param, fuzzValue)
						fuzzedURLs = append(fuzzedURLs, fuzzedURL)
					}
				}
			}

		case "add":
			// Keep existing parameters and add new ones
			newParams := make(map[string]bool)
			paramList := uniqueSlice(parameters)
			if len(paramList) > 0 {
				for _, param := range paramList {
					newParams[param] = true
				}
			}

			// Generate URLs with all possible parameters
			allParams := make(map[string]bool)
			for param := range existingParams {
				allParams[param] = true
			}
			for param := range newParams {
				allParams[param] = true
			}

			for param := range allParams {
				for _, fuzzValue := range fuzzValues {
					fuzzedURL := generateURL(parsedURL, param, fuzzValue)
					fuzzedURLs = append(fuzzedURLs, fuzzedURL)
				}
			}
		}

		// Process fuzzed URLs
		for _, fuzzedURL := range fuzzedURLs {
			if config.VerifyInjection {
				// If verification is enabled, check if the injection was successful
				statusCode, body, err := makeRequest(fuzzedURL)
				if err != nil {
					if config.Verbose {
						gologger.Warning().Msgf("Error making request to %s: %s", fuzzedURL, err)
					}
					continue
				}

				_ = statusCode // Use the statusCode variable to avoid unused variable error

				// Check if any of the injected values appears in the response
				injectionFound := false
				for _, fuzzValue := range fuzzValues {
					if strings.Contains(body, fuzzValue) {
						injectionFound = true
						// Check for reflections in dangerous contexts
						if isReflectedInDangerousContext(body, fuzzValue) {
							writeOutput(fuzzedURL, body, "dangerous")

							// Update vulnerable URL count
							stats.Lock()
							stats.vulnerableURLs++
							stats.Unlock()
						} else {
							writeOutput(fuzzedURL, body, "reflected")
						}
						break
					}
				}

				if !injectionFound && config.Verbose {
					// No reflection found, but output URL if verbose mode
					writeOutput(fuzzedURL, "", "no-reflection")
				}
			} else {
				// No verification, just output the URL
				writeOutput(fuzzedURL, "", "fuzzed")
			}
		}
	}
}

// Function to make HTTP requests and check responses
func makeRequest(urlStr string) (int, string, error) {
	req, err := http.NewRequest("GET", urlStr, nil)
	if err != nil {
		return 0, "", err
	}

	// Set default headers
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Connection", "close")

	// Add custom headers if provided
	if config.Headers != "" {
		headers := strings.Split(config.Headers, ",")
		for _, header := range headers {
			parts := strings.SplitN(header, ":", 2)
			if len(parts) == 2 {
				req.Header.Set(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
	}

	// Add cookies if provided
	if config.Cookies != "" {
		req.Header.Set("Cookie", config.Cookies)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "", err
	}

	return resp.StatusCode, string(bodyBytes), nil
}

// Generate URL with fuzzed parameter
func generateURL(parsedURL *url.URL, param, value string) string {
	newURL := *parsedURL
	query := newURL.Query()
	query.Set(param, value)
	newURL.RawQuery = query.Encode()
	return newURL.String()
}

// Apply value strategy to generate fuzzed value
func applyValueStrategy(original, fuzzValue, strategy string) string {
	switch strategy {
	case "suffix":
		return original + fuzzValue
	case "prefix":
		return fuzzValue + original
	case "replace":
		return fuzzValue
	default:
		return fuzzValue
	}
}

// Check if the fuzz value is reflected in a dangerous context
func isReflectedInDangerousContext(body, fuzzValue string) bool {
	// Check for common dangerous contexts
	dangerousContexts := []struct {
		pattern string
		check   func(body, fuzzValue string) bool
	}{
		// Value reflected inside JavaScript string
		{
			pattern: "",
			check: func(body, fuzzValue string) bool {
				jsVarPattern := `var\s+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"]`
				jsVarRegex := regexp.MustCompile(jsVarPattern)
				return jsVarRegex.MatchString(body)
			},
		},
		// Value reflected inside HTML attribute
		{
			pattern: "",
			check: func(body, fuzzValue string) bool {
				attrPattern := `<\w+[^>]+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
				attrRegex := regexp.MustCompile(attrPattern)
				return attrRegex.MatchString(body)
			},
		},
		// Value reflected inside HTML tag
		{
			pattern: "",
			check: func(body, fuzzValue string) bool {
				if strings.Contains(fuzzValue, "<b/") {
					tagPattern := `<b>` + strings.TrimPrefix(fuzzValue, "<b/") + `</b>`
					return strings.Contains(body, tagPattern)
				}
				return false
			},
		},
		// Double quote reflection
		{
			pattern: "",
			check: func(body, fuzzValue string) bool {
				if strings.Contains(fuzzValue, `"voorivexinjected"`) {
					pattern := `["']voorivexinjected["']{2}`
					doubleQuoteRegex := regexp.MustCompile(pattern)
					return doubleQuoteRegex.MatchString(body)
				}
				return false
			},
		},
		// Single quote reflection
		{
			pattern: "",
			check: func(body, fuzzValue string) bool {
				if strings.Contains(fuzzValue, `'voorivexinjected'`) {
					pattern := `['"]voorivexinjected['"]'`
					singleQuoteRegex := regexp.MustCompile(pattern)
					return singleQuoteRegex.MatchString(body)
				}
				return false
			},
		},
	}

	for _, context := range dangerousContexts {
		if context.check(body, fuzzValue) {
			return true
		}
	}

	return false
}

// Extract parameters from HTML content (forms, inputs, etc.)
func extractParametersFromHTML(html string) []string {
	var params []string

	// Extract parameters from form elements
	formInputRegex := regexp.MustCompile(`<input[^>]+name=["']([^"']+)["'][^>]*>`)
	formSelectRegex := regexp.MustCompile(`<select[^>]+name=["']([^"']+)["'][^>]*>`)
	formTextareaRegex := regexp.MustCompile(`<textarea[^>]+name=["']([^"']+)["'][^>]*>`)

	// Find all matches
	inputMatches := formInputRegex.FindAllStringSubmatch(html, -1)
	selectMatches := formSelectRegex.FindAllStringSubmatch(html, -1)
	textareaMatches := formTextareaRegex.FindAllStringSubmatch(html, -1)

	// Extract parameters from input elements
	for _, match := range inputMatches {
		if len(match) > 1 {
			params = append(params, match[1])
		}
	}

	// Extract parameters from select elements
	for _, match := range selectMatches {
		if len(match) > 1 {
			params = append(params, match[1])
		}
	}

	// Extract parameters from textarea elements
	for _, match := range textareaMatches {
		if len(match) > 1 {
			params = append(params, match[1])
		}
	}

	return params
}

// Extract parameters from URLs found in HTML content
func extractParametersFromURLs(html string) []string {
	var params []string

	// Find all URLs in the HTML
	urlRegex := regexp.MustCompile(`(https?://[^\s"'<>]+)`)
	urlMatches := urlRegex.FindAllString(html, -1)

	// Extract parameters from each URL
	for _, urlMatch := range urlMatches {
		parsedURL, err := url.Parse(urlMatch)
		if err != nil {
			continue
		}

		// Extract query parameters
		queryParams := parsedURL.Query()
		for param := range queryParams {
			params = append(params, param)
		}
	}

	return params
}

// Write output to console and/or file
func writeOutput(urlStr, body, outputType string) {
	outputMutex.Lock()
	defer outputMutex.Unlock()

	var output string

	switch config.OutputFormat {
	case "json":
		// Simple JSON format
		output = fmt.Sprintf(`{"url": "%s", "type": "%s"}`, urlStr, outputType)
	case "nuclei":
		// Format suitable for Nuclei input
		output = urlStr
	default:
		// Default URL output
		if outputType == "dangerous" {
			output = fmt.Sprintf("[VULNERABLE] %s", urlStr)
		} else if outputType == "reflected" {
			output = fmt.Sprintf("[REFLECTED] %s", urlStr)
		} else {
			output = urlStr
		}
	}

	// Write to console
	if outputType == "dangerous" {
		gologger.Warning().Str("type", "vulnerable").Str("url", urlStr).Msg("")
	} else if outputType == "reflected" {
		gologger.Info().Str("type", "reflected").Str("url", urlStr).Msg("")
	} else if config.Verbose {
		gologger.Debug().Str("type", outputType).Str("url", urlStr).Msg("")
	}

	// Write to file if specified
	if outputFile != nil {
		fmt.Fprintln(outputFile, output)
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
	//scanner := bufio.NewScanner(file)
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
func loadParameters(filename string) {
	file, err := os.Open(filename)
	if err != nil {
		gologger.Fatal().Msgf("Error opening parameters file: %s", err)
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		param := strings.TrimSpace(scanner.Text())
		if param != "" && !strings.HasPrefix(param, "#") {
			parameters = append(parameters, param)
		}
	}

	if err := scanner.Err(); err != nil {
		gologger.Fatal().Msgf("Error reading parameters file: %s", err)
		return
	}
}

// Get unique items from a slice
func uniqueSlice(slice []string) []string {
	keys := make(map[string]bool)
	list := []string{}
	for _, entry := range slice {
		if _, value := keys[entry]; !value {
			keys[entry] = true
			list = append(list, entry)
		}
	}
	return list
}

// Print banner
func printBanner() {
	banner := `
  _  _  ___    ___ _   _ ___________ ___ 
 | || |/ _ \  | __| | | |_  /_  / __| _ \
 | __ | (_) | | _|| |_| |/ / / /| _||   /
 |_||_|\___/  |_|  \___//___/___|___|_|_\
 
 Parameter Fuzzing Tool for Bug Bounty Hunters
 v1.0.0
`
	gologger.Print().Msgf("%s", banner)
}

// Print configuration summary
func printConfig(fuzzValues []string) {
	gologger.Info().Msg("=== Configuration ===")
	gologger.Info().Msgf("URL List: %s", config.UrlList)
	gologger.Info().Msgf("Concurrency: %d", config.Concurrency)
	gologger.Info().Msgf("Fuzz Values: %s", strings.Join(fuzzValues, ", "))
	gologger.Info().Msgf("Generation Strategy: %s", config.GenerationStrategy)
	gologger.Info().Msgf("Value Strategy: %s", config.ValueStrategy)
	gologger.Info().Msgf("Verify Injection: %v", config.VerifyInjection)
	gologger.Info().Msgf("Extract Parameters: %v", config.ExtractParams)
	gologger.Info().Msg("====================")
}
