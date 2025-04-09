package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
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
}

// Global variables
var (
	config      Config
	client      *http.Client
	parameters  []string
	outputMutex sync.Mutex
	outputFile  *os.File
	stats       struct {
		totalURLs    int
		processedURLs int
		vulnerableURLs int
		sync.Mutex
	}
)

func main() {
	// Parse command line arguments
	flag.StringVar(&config.UrlList, "l", "", "File containing list of URLs")
	flag.IntVar(&config.Concurrency, "c", 10, "Number of concurrent requests")
	flag.StringVar(&config.FuzzValues, "v", "<b/voorivexinjected,\"voorivexinjected\",\'voorivexinjected\'", "Fuzz values separated by comma")
	flag.StringVar(&config.GenerationStrategy, "gs", "combine", "Generation strategy: combine, replace, add")
	flag.StringVar(&config.ValueStrategy, "vs", "suffix", "Value strategy: suffix, prefix, replace")
	flag.StringVar(&config.ParametersFile, "p", "", "File containing list of parameters to test")
	flag.IntVar(&config.RequestTimeout, "t", 10, "Request timeout in seconds")
	flag.StringVar(&config.OutputFile, "o", "", "Output file to save results")
	flag.BoolVar(&config.Verbose, "verbose", false, "Verbose output")
	flag.BoolVar(&config.FollowRedirects, "f", true, "Follow redirects")
	flag.BoolVar(&config.IncludeOriginalUrls, "include-original", false, "Include original URLs in output")
	flag.BoolVar(&config.VerifyInjection, "verify", false, "Verify successful injections")
	flag.StringVar(&config.OutputFormat, "format", "url", "Output format: url, json, nuclei")
	flag.BoolVar(&config.ExtractParams, "extract", false, "Extract parameters from URLs and HTML forms")
	flag.StringVar(&config.Proxy, "proxy", "", "Proxy URL (e.g., http://127.0.0.1:8080)")
	flag.StringVar(&config.Headers, "headers", "", "Custom headers as key:value separated by comma")
	flag.StringVar(&config.Cookies, "cookies", "", "Cookies as key=value separated by semicolon")
	flag.IntVar(&config.MaxDepth, "depth", 1, "Maximum crawl depth for parameter discovery")
	flag.BoolVar(&config.SkipSSLVerify, "k", true, "Skip SSL certificate verification")
	flag.Parse()

	// Check for required arguments
	if config.UrlList == "" {
		fmt.Println("Error: URL list file is required (-l)")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Configure output file if specified
	if config.OutputFile != "" {
		var err error
		outputFile, err = os.Create(config.OutputFile)
		if err != nil {
			fmt.Printf("Error creating output file: %s\n", err)
			os.Exit(1)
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
			fmt.Printf("Error parsing proxy URL: %s\n", err)
			os.Exit(1)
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
	printBanner()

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
	if config.Verbose {
		go func() {
			for {
				stats.Lock()
				processed := stats.processedURLs
				vulnerable := stats.vulnerableURLs
				stats.Unlock()

				if processed >= stats.totalURLs {
					break
				}

				fmt.Printf("\rProgress: [%d/%d] URLs processed | %d potential vulnerabilities found",
					processed, stats.totalURLs, vulnerable)
				time.Sleep(500 * time.Millisecond)
			}
		}()
	}

	wg.Wait()

	// Calculate total duration
	duration := time.Since(startTime)

	// Print final statistics
	stats.Lock()
	fmt.Printf("\n\n=== X9 Fuzzing Complete ===\n")
	fmt.Printf("Total URLs processed: %d\n", stats.processedURLs)
	fmt.Printf("Potential vulnerabilities found: %d\n", stats.vulnerableURLs)
	fmt.Printf("Time taken: %s\n", duration)
	stats.Unlock()

	fmt.Println("\nHappy hunting!")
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
				fmt.Printf("Error parsing URL %s: %s\n", urlStr, err)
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
					fmt.Printf("Error fetching URL %s: %s\n", urlStr, err)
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
					fmt.Printf("\nDiscovered %d parameters from %s\n", len(discoveredParams), urlStr)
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
					if outputType == "dangerous" || outputType == "reflected" || config.Verbose {
						fmt.Println(output)
					}

					// Write to file if specified
					if outputFile != nil {
						fmt.Fprintln(outputFile, output)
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
 Written by voorivex - v1.0.0
`
					fmt.Println(banner)
				}

				// Print configuration summary
				func printConfig(fuzzValues []string) {
					fmt.Println("=== Configuration ===")
					fmt.Printf("URL List: %s\n", config.UrlList)
					fmt.Printf("Concurrency: %d\n", config.Concurrency)
					fmt.Printf("Fuzz Values: %s\n", strings.Join(fuzzValues, ", "))
					fmt.Printf("Generation Strategy: %s\n", config.GenerationStrategy)
					fmt.Printf("Value Strategy: %s\n", config.ValueStrategy)
					fmt.Printf("Verify Injection: %v\n", config.VerifyInjection)
					fmt.Printf("Extract Parameters: %v\n", config.ExtractParams)
					fmt.Println("====================\n")
				}