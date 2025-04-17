package fuzzer

import (
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/client"
	"github.com/admiralhr99/x9/pkg/detector"
	"github.com/admiralhr99/x9/pkg/extractor"
	"github.com/admiralhr99/x9/pkg/output"
	"github.com/projectdiscovery/gologger"
)

// FuzzOptions represents options for the fuzzer
type FuzzOptions struct {
	FuzzValues           []string
	GenerationStrategy   string
	ValueStrategy        string
	VerifyInjection      bool
	ExtractParams        bool
	ParamTypes           string
	SmartInjection       bool
	DetectionSensitivity int // 1-10 scale for detection sensitivity
	ConcurrentScans      int // Number of concurrent scans
}

// Fuzzer represents a parameter fuzzer
type Fuzzer struct {
	client          *client.Client
	extractor       *extractor.HTMLExtractor
	detector        *detector.Detector
	writer          output.Writer
	options         FuzzOptions
	stats           *models.Stats
	parameterCache  map[string][]models.ParameterInfo // Cache discovered parameters
	concurrentLimit chan struct{}                     // Semaphore for limiting concurrency
	wg              sync.WaitGroup                    // WaitGroup for tracking goroutines
}

// New creates a new Fuzzer with default options
func New(httpClient *client.Client, writer output.Writer, options FuzzOptions, stats *models.Stats) *Fuzzer {
	// Set up detector with appropriate sensitivity
	detectorOptions := detector.DefaultDetectorOptions()
	if options.DetectionSensitivity > 0 {
		detectorOptions.Sensitivity = options.DetectionSensitivity
	}

	// Set up concurrency
	concurrentLimit := make(chan struct{}, 10) // Default to 10
	if options.ConcurrentScans > 0 {
		concurrentLimit = make(chan struct{}, options.ConcurrentScans)
	}

	return &Fuzzer{
		client:          httpClient,
		extractor:       extractor.NewHTMLExtractor(),
		detector:        detector.NewWithOptions(detectorOptions),
		writer:          writer,
		options:         options,
		stats:           stats,
		parameterCache:  make(map[string][]models.ParameterInfo),
		concurrentLimit: concurrentLimit,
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
		gologger.Warning().Msgf("Error parsing URL %s: %s", urlStr, err)
		return err
	}

	// Add trailing slash to path if it's missing and there's no query string yet
	// This ensures proper URL formatting for sites that expect a trailing slash
	if !strings.HasSuffix(parsedURL.Path, "/") && parsedURL.RawQuery == "" {
		parsedURL.Path += "/"
		// Update the URL string with the normalized path
		urlStr = parsedURL.String()
		gologger.Debug().Msgf("Added trailing slash to URL: %s", urlStr)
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

	// Check if we have cached parameters for this domain
	domainKey := parsedURL.Hostname()
	cachedParams, hasCached := f.parameterCache[domainKey]

	if f.options.ExtractParams {
		if hasCached {
			// Use cached parameters instead of making a new request
			discoveredParams = cachedParams
			gologger.Debug().Msgf("Using %d cached parameters for %s", len(cachedParams), domainKey)
		} else {
			// Get the page content to extract parameters
			_, body, statusCode, err := f.client.Get(urlStr)
			if err != nil {
				gologger.Warning().Msgf("Error fetching URL %s: %s", urlStr, err)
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

				// Cache the discovered parameters for this domain
				f.parameterCache[domainKey] = discoveredParams

				gologger.Debug().Msgf("Discovered and cached %d parameters from %s", len(discoveredParams), urlStr)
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

	// Apply smart injection if enabled
	if f.options.SmartInjection {
		paramsToFuzz = f.applySmartInjection(paramsToFuzz)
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
				gologger.Debug().Msgf("Error making request to %s: %s", fuzzedURL.URL, err)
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
			} else if len(body) > 0 && f.options.SmartInjection {
				// No reflection but might still be interesting for smart injection
				fuzzedURL.Type = "no-reflection"
				fuzzedURL.StatusCode = statusCode

				// For certain parameter types, we might want to log even without reflection
				if fuzzedURL.ParameterType == "hidden" || fuzzedURL.ParameterType == "reusable" {
					gologger.Debug().Msgf("No reflection for %s parameter: %s",
						fuzzedURL.ParameterType, fuzzedURL.Parameter)
					f.writer.Write(fuzzedURL)
				}
			}
		} else {
			// No verification, just output the URL
			fuzzedURL.Type = "fuzzed"
			f.writer.Write(fuzzedURL)
		}
	}

	return nil
}

// Apply smart injection strategies based on parameter types
func (f *Fuzzer) applySmartInjection(params []models.ParameterInfo) []models.ParameterInfo {
	// This would customize the injection strategy based on parameter type
	// For now, just keep the original parameters
	gologger.Debug().Msgf("Applying smart injection to %d parameters", len(params))
	return params
}

// FuzzURLs performs fuzzing on multiple URLs concurrently
func (f *Fuzzer) FuzzURLs(urls []string, parameters []string, includeOriginal bool) {
	// Create channel for distributing work
	urlChan := make(chan string, len(urls))

	// Fill the work channel
	for _, u := range urls {
		urlChan <- u
	}
	close(urlChan)

	// Create worker pool based on concurrency setting
	workerCount := cap(f.concurrentLimit)
	gologger.Info().Msgf("Starting %d concurrent workers", workerCount)

	// Progress tracking
	processedCount := 0
	totalCount := len(urls)
	var progressMutex sync.Mutex

	// Start progress reporting goroutine
	if totalCount > 10 {
		go func() {
			for {
				time.Sleep(2 * time.Second)

				progressMutex.Lock()
				current := processedCount
				progressMutex.Unlock()

				if current >= totalCount {
					break
				}

				percentage := float64(current) / float64(totalCount) * 100
				gologger.Info().Msgf("Progress: %.1f%% (%d/%d URLs processed)",
					percentage, current, totalCount)
			}
		}()
	}

	// Start workers
	for i := 0; i < workerCount; i++ {
		f.wg.Add(1)
		go func(id int) {
			defer f.wg.Done()

			for urlStr := range urlChan {
				// Acquire a slot in the concurrency limiter
				f.concurrentLimit <- struct{}{}

				// Process the URL
				err := f.FuzzURL(urlStr, parameters, includeOriginal)
				if err != nil {
					gologger.Debug().Msgf("Worker %d: Error processing %s: %s", id, urlStr, err)
				}

				// Update progress counter
				progressMutex.Lock()
				processedCount++
				f.stats.IncrementProcessedURLs()
				progressMutex.Unlock()

				// Release the concurrency slot
				<-f.concurrentLimit
			}
		}(i)
	}

	// Wait for all workers to complete
	f.wg.Wait()
	gologger.Debug().Msg("All URL processing complete")
}
