package fuzzer

import (
	"net/url"
	"strings"
	"sync"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/client"
	"github.com/admiralhr99/x9/pkg/detector"
	"github.com/admiralhr99/x9/pkg/extractor"
	"github.com/admiralhr99/x9/pkg/output"
)

// FuzzOptions represents options for the fuzzer
type FuzzOptions struct {
	FuzzValues         []string
	GenerationStrategy string
	ValueStrategy      string
	VerifyInjection    bool
	ExtractParams      bool
	ParamTypes         string
	SmartInjection     bool
}

// Fuzzer represents a parameter fuzzer
type Fuzzer struct {
	client    *client.Client
	extractor *extractor.HTMLExtractor
	detector  *detector.Detector
	writer    output.Writer
	options   FuzzOptions
	stats     *models.Stats
}

// New creates a new Fuzzer
func New(httpClient *client.Client, writer output.Writer, options FuzzOptions, stats *models.Stats) *Fuzzer {
	return &Fuzzer{
		client:    httpClient,
		extractor: extractor.NewHTMLExtractor(),
		detector:  detector.New(),
		writer:    writer,
		options:   options,
		stats:     stats,
	}
}

// FuzzURL performs fuzzing on a single URL
func (f *Fuzzer) FuzzURL(urlStr string, parameters []string, includeOriginal bool) error {
	// Include original URL if requested
	if includeOriginal {
		f.writer.Write(models.FuzzResult{
			URL:  urlStr,
			Type: "original",
		})
	}

	// Parse URL
	parsedURL, err := url.Parse(urlStr)
	if err != nil {
		return err
	}

	// Track unique domain
	f.stats.AddUniqueDomain(parsedURL.Hostname())

	// Get existing parameters
	queryParams := parsedURL.Query()
	existingParams := make(map[string][]string)
	for k, v := range queryParams {
		existingParams[k] = v

		// Track parameters as "normal" initially
		f.stats.AddParameter(k, "normal", urlStr)
	}

	// Extract additional parameters if configured
	var discoveredParams []models.ParameterInfo
	if f.options.ExtractParams {
		// Get the page content to extract forms and hidden inputs
		_, body, statusCode, err := f.client.Get(urlStr)
		if err != nil {
			return err
		}

		if statusCode >= 200 && statusCode < 500 {
			// Extract hidden inputs
			hiddenParams := f.extractor.ExtractHiddenParameters(string(body), urlStr)
			for _, param := range hiddenParams {
				f.stats.AddParameter(param.Name, "hidden", urlStr)
				discoveredParams = append(discoveredParams, param)
			}

			// Extract all parameters
			allParams := f.extractor.ExtractParameters(string(body), urlStr)
			for _, param := range allParams {
				f.stats.AddParameter(param.Name, param.Type, urlStr)

				// Only add if not already in discovered params
				isDuplicate := false
				for _, existing := range discoveredParams {
					if existing.Name == param.Name {
						isDuplicate = true
						break
					}
				}

				if !isDuplicate {
					discoveredParams = append(discoveredParams, param)
				}
			}
		}
	}

	// Create list of parameters to fuzz
	var paramsToFuzz []models.ParameterInfo

	// Add existing parameters first
	for param, values := range existingParams {
		paramInfo := models.ParameterInfo{
			Name:      param,
			Type:      f.stats.ParameterTypes[param],
			SourceURL: urlStr,
		}

		// Use the first value if available
		if len(values) > 0 {
			paramInfo.Value = values[0]
		}

		paramsToFuzz = append(paramsToFuzz, paramInfo)
	}

	// Add discovered parameters if they aren't already in existingParams
	for _, param := range discoveredParams {
		if _, exists := existingParams[param.Name]; !exists {
			paramsToFuzz = append(paramsToFuzz, param)
		}
	}

	// Add external parameters from the parameters list
	for _, param := range parameters {
		// Check if parameter is already in our list
		exists := false
		for _, existingParam := range paramsToFuzz {
			if existingParam.Name == param {
				exists = true
				break
			}
		}

		if !exists {
			paramsToFuzz = append(paramsToFuzz, models.ParameterInfo{
				Name:      param,
				Type:      "external",
				SourceURL: "parameters-file",
			})
		}
	}

	// Filter parameters based on type if specified
	if f.options.ParamTypes != "all" {
		paramTypes := strings.Split(f.options.ParamTypes, ",")
		paramTypeMap := make(map[string]bool)
		for _, t := range paramTypes {
			paramTypeMap[t] = true
		}

		var filteredParams []models.ParameterInfo
		for _, param := range paramsToFuzz {
			if paramTypeMap[param.Type] {
				filteredParams = append(filteredParams, param)
			}
		}

		paramsToFuzz = filteredParams
	}

	// Generate fuzzed URLs based on strategy
	strategy := newStrategy(f.options.GenerationStrategy, f.options.ValueStrategy)
	fuzzedURLs := strategy.GenerateFuzzedURLs(parsedURL, paramsToFuzz, f.options.FuzzValues)

	// Update injection count
	f.stats.IncrementTotalInjections(len(fuzzedURLs))

	// Process fuzzed URLs
	for _, fuzzedURL := range fuzzedURLs {
		if f.options.VerifyInjection {
			// If verification is enabled, check if the injection was successful
			_, body, statusCode, err := f.client.Get(fuzzedURL.URL)
			if err != nil {
				continue
			}

			// Check for reflection
			reflected, fuzzValue := f.detector.DetectReflection(string(body), f.options.FuzzValues)
			if reflected {
				// Analyze the reflection
				reflectionContext := f.detector.AnalyzeReflection(string(body), fuzzValue)

				// Update result with reflection details
				fuzzedURL.StatusCode = statusCode
				fuzzedURL.ReflectionType = reflectionContext.Type

				if reflectionContext.IsDangerous {
					fuzzedURL.Type = "dangerous"
					f.stats.IncrementVulnerableURLs()
				} else {
					fuzzedURL.Type = "reflected"
					f.stats.IncrementReflectedURLs()
				}

				// Write the result
				f.writer.Write(fuzzedURL)
			} else if len(body) > 0 {
				// No reflection but we got a response
				fuzzedURL.Type = "no-reflection"
				fuzzedURL.StatusCode = statusCode
				f.writer.Write(fuzzedURL)
			}
		} else {
			// No verification, just output the URL
			fuzzedURL.Type = "fuzzed"
			f.writer.Write(fuzzedURL)
		}
	}

	return nil
}

// FuzzURLs performs fuzzing on multiple URLs
func (f *Fuzzer) FuzzURLs(urls []string, parameters []string, includeOriginal bool) {
	jobsChan := make(chan string, len(urls))
	var wg sync.WaitGroup

	// Set total URLs in stats
	f.stats.TotalURLs = len(urls)

	// Create worker pool
	for i := 0; i < 10; i++ { // Use appropriate concurrency level
		wg.Add(1)
		go func() {
			defer wg.Done()
			for urlStr := range jobsChan {
				err := f.FuzzURL(urlStr, parameters, includeOriginal)
				if err != nil {
					// Handle error if needed
				}
				f.stats.IncrementProcessedURLs()
			}
		}()
	}

	// Queue jobs
	for _, urlStr := range urls {
		jobsChan <- urlStr
	}
	close(jobsChan)

	// Wait for completion
	wg.Wait()
}
