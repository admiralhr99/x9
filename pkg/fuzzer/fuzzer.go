package fuzzer

import (
	"errors"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/baseline"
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
	DetectionSensitivity int      // 1-10 scale for detection sensitivity
	ConcurrentScans      int      // Number of concurrent scans
	InjectPoint          string   // query, body, json, header
	Method               string   // HTTP method override
	DiffDetect           bool     // detect response changes without reflection
	LearnRequests        int      // baseline learning requests per URL
	DisabledChecks       []string // detector checks to skip (-dc)
	MaxSampleLength      int      // max reflection sample length (-ms)
	NoProgress           bool     // disable progress reporting (-np)
	ReuseParams          bool     // also test names seen on other URLs of the site (-rp)
	ChunkSize            int      // added parameters per request; <=1 means one (-ck)
	// CustomPatterns are extra detector contexts, name -> regex with FUZZ (-cp).
	CustomPatterns map[string]string
}

// maxConsecutiveErrors is how many back-to-back network failures end fuzzing
// of a URL, so an unreachable host doesn't tie up a worker for every
// param x value combination.
const maxConsecutiveErrors = 3

// Fuzzer represents a parameter fuzzer
type Fuzzer struct {
	client          *client.Client
	extractor       *extractor.HTMLExtractor
	detector        *detector.Detector
	writer          output.Writer
	options         FuzzOptions
	stats           *models.Stats
	parameterCache  map[string][]models.ParameterInfo // Cache discovered parameters
	cacheMu         sync.Mutex                        // Guards parameterCache (shared by workers)
	registry        *siteRegistry                     // parameter names seen per site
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
	if options.MaxSampleLength > 0 {
		detectorOptions.MaxSampleLength = options.MaxSampleLength
	}
	for _, c := range options.DisabledChecks {
		if c = strings.TrimSpace(c); c != "" {
			detectorOptions.DisabledChecks[c] = true
		}
	}
	for name, pattern := range options.CustomPatterns {
		detectorOptions.CustomPatterns[name] = pattern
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
		registry:        newSiteRegistry(),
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

	// Give a bare host a root path (https://t.com -> https://t.com/). Only an
	// empty path is touched: appending "/" to /search.php or /api/users would
	// hit a different (often 404/301) route.
	if parsedURL.Path == "" && parsedURL.Opaque == "" {
		parsedURL.Path = "/"
		// Update the URL string with the normalized path
		urlStr = parsedURL.String()
		gologger.Debug().Msgf("Added trailing slash to URL: %s", urlStr)
	}

	// Track unique domain
	f.stats.AddUniqueDomain(parsedURL.Hostname())
	site := siteKey(parsedURL)
	f.registry.observe(site, queryNames(parsedURL.RawQuery)...)

	// Get existing parameters
	queryParams := parsedURL.Query()
	existingParams := make(map[string][]string)
	for k, v := range queryParams {
		existingParams[k] = v

		// The URL's own parameters are normal for this page
		f.stats.AddParameter(k, TypeNormal, urlStr)
	}

	// Extract additional parameters if configured
	var discoveredParams []models.ParameterInfo

	// Check if we have cached parameters for this domain
	domainKey := parsedURL.Hostname()
	f.cacheMu.Lock()
	cachedParams, hasCached := f.parameterCache[domainKey]
	f.cacheMu.Unlock()

	if f.options.ExtractParams {
		if hasCached {
			// Use cached parameters instead of making a new request
			discoveredParams = cachedParams
			gologger.Debug().Msgf("Using %d cached parameters for %s", len(cachedParams), domainKey)
		} else {
			// Get the page content to extract parameters. A failed fetch only
			// skips extraction; the URL's own and wordlist params still run.
			_, body, statusCode, err := f.client.Get(urlStr)
			if err != nil {
				gologger.Warning().Msgf("Error fetching URL %s for extraction: %s", urlStr, err)
			} else if statusCode >= 200 && statusCode < 500 {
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
				f.cacheMu.Lock()
				f.parameterCache[domainKey] = discoveredParams
				f.cacheMu.Unlock()

				gologger.Debug().Msgf("Discovered and cached %d parameters from %s", len(discoveredParams), urlStr)
			}
		}
	}

	paramsToFuzz := f.buildParamList(parsedURL, existingParams, discoveredParams, parameters)

	// Apply smart injection if enabled
	if f.options.SmartInjection {
		paramsToFuzz = f.applySmartInjection(paramsToFuzz)
	}

	// Generate fuzzed requests based on the injection point (and -ck).
	byName := make(map[string]models.ParameterInfo, len(paramsToFuzz))
	for _, p := range paramsToFuzz {
		byName[p.Name] = p
	}
	fuzzedURLs := f.generate(parsedURL, paramsToFuzz)
	for i := range fuzzedURLs {
		if p, ok := byName[fuzzedURLs[i].Parameter]; ok {
			fuzzedURLs[i].ParameterSource = p.SourceType
		}
	}

	// Update injection count
	f.stats.IncrementTotalInjections(len(fuzzedURLs))

	// Learn a response baseline once per URL for diff detection.
	var base *baseline.Baseline
	if f.options.VerifyInjection && f.options.DiffDetect {
		if b, err := f.learnBaseline(parsedURL); err != nil {
			gologger.Debug().Msgf("Baseline learning failed for %s: %s", urlStr, err)
		} else {
			base = b
		}
	}

	// Process fuzzed requests
	consecutiveErrs := 0
	for _, fuzzedURL := range fuzzedURLs {
		if !f.options.VerifyInjection {
			fuzzedURL.Type = "fuzzed"
			f.writer.Write(fuzzedURL)
			continue
		}

		res, err := f.evaluate(fuzzedURL, base)
		if err != nil {
			gologger.Debug().Msgf("Error making request to %s: %s", fuzzedURL.URL, err)
			if isNetworkError(err) {
				consecutiveErrs++
				if consecutiveErrs >= maxConsecutiveErrors {
					gologger.Warning().Msgf("Skipping rest of %s after %d consecutive network errors: %s", urlStr, consecutiveErrs, err)
					return err
				}
			}
			continue
		}
		consecutiveErrs = 0

		if len(res.ChunkParams) > 1 && isFinding(res.Type) {
			f.splitChunk(parsedURL, res, byName, base)
			continue
		}
		if res.Type != "" {
			f.report(res)
		}
	}

	return nil
}

// evaluate sends one request and classifies the response: "dangerous" or
// "reflected" (payload came back), "reacted" (-diff: response changed without
// reflection), "no-reflection" (-sm), or "" when there is nothing to report.
func (f *Fuzzer) evaluate(r models.FuzzResult, base *baseline.Baseline) (models.FuzzResult, error) {
	_, body, statusCode, err := f.sendFuzz(r)
	if err != nil {
		return r, err
	}
	sb := string(body)
	r.StatusCode = statusCode
	r.ResponseSize = len(body)

	// Check for reflection first.
	if reflected, fuzzValue := f.detector.DetectReflection(sb, f.options.FuzzValues); reflected {
		ctx := f.detector.AnalyzeReflection(sb, fuzzValue)
		r.ReflectionType = ctx.Type
		r.Sample = ctx.Sample
		if ctx.IsDangerous {
			r.Type = "dangerous"
		} else {
			r.Type = "reflected"
		}
		return r, nil
	}

	// No reflection: diff detection can still flag an accepted parameter.
	if base != nil {
		echoed := len(body) - echoFreeLen(sb, r)
		if changed, reason := base.Compare(statusCode, len(body), echoed); changed {
			r.Type = "reacted"
			r.DiffReason = reason
			return r, nil
		}
	}

	// -sm reports silent hidden/reusable fields found on the site (-e), not
	// every wordlist or reused name, which would flood the output.
	if len(body) > 0 && f.options.SmartInjection &&
		(r.ParameterType == TypeHidden || r.ParameterType == TypeReusable) &&
		r.ParameterSource != sourceWordlist && r.ParameterSource != sourceSite {
		r.Type = "no-reflection"
		gologger.Debug().Msgf("No reflection for %s parameter: %s", r.ParameterType, r.Parameter)
		return r, nil
	}

	r.Type = ""
	return r, nil
}

func isFinding(t string) bool {
	return t == "dangerous" || t == "reflected" || t == "reacted"
}

// report counts a result in the stats and writes it.
func (f *Fuzzer) report(r models.FuzzResult) {
	switch r.Type {
	case "dangerous":
		f.stats.IncrementVulnerableURLs()
	case "reflected":
		f.stats.IncrementReflectedURLs()
	case "reacted":
		f.stats.IncrementReactedURLs()
	}
	f.writer.Write(r)
}

// splitChunk re-tests each parameter of a chunk that produced a finding, so
// results name the parameter responsible. If none does it alone (the effect
// needs several of them together), the chunk itself is reported.
func (f *Fuzzer) splitChunk(page *url.URL, chunk models.FuzzResult, byName map[string]models.ParameterInfo, base *baseline.Baseline) {
	found := false
	for _, name := range chunk.ChunkParams {
		p, ok := byName[name]
		if !ok {
			continue
		}
		singles := f.generateFor(page, []models.ParameterInfo{p}, []string{chunk.Payload})
		f.stats.IncrementTotalInjections(len(singles))
		for _, s := range singles {
			s.ParameterSource = p.SourceType
			res, err := f.evaluate(s, base)
			if err != nil {
				gologger.Debug().Msgf("Error re-testing %s from a chunk: %s", name, err)
				continue
			}
			if isFinding(res.Type) {
				f.report(res)
				found = true
			}
		}
	}
	if !found {
		f.report(chunk)
	}
}

// sendFuzz dispatches a generated request. A query injection (no Method) is a
// plain GET; body/json/header injections carry a method, body and headers.
func (f *Fuzzer) sendFuzz(r models.FuzzResult) (*http.Response, []byte, int, error) {
	if r.Method == "" && r.Body == "" && len(r.ExtraHeaders) == 0 {
		return f.client.Get(r.URL)
	}
	return f.client.Do(r.Method, r.URL, r.Body, r.ContentType, r.ExtraHeaders)
}

// learnBaseline probes the URL with distinct random unknown parameters so the
// detector knows how the endpoint reacts to an arbitrary parameter. Probes use
// the same injection point, method and query shape as the real fuzz requests;
// otherwise e.g. a POST body fuzz would be compared against a GET baseline and
// every request would look "reacted".
func (f *Fuzzer) learnBaseline(u *url.URL) (*baseline.Baseline, error) {
	n := f.options.LearnRequests
	if n <= 0 {
		n = 6
	}
	return baseline.Learn(n, func(i int) (baseline.Probe, error) {
		probe := f.probeRequest(u, randomParam())
		_, body, status, err := f.sendFuzz(probe)
		if err != nil {
			return baseline.Probe{}, err
		}
		return baseline.Probe{Status: status, BodyLen: echoFreeLen(string(body), probe)}, nil
	})
}

// echoFreeLen is the body length without the bytes that only echo the request
// back: its query string (pagination and sort links, form actions) and the
// injected name=value pair. Probes carry a 12-char random name and the value
// "1" while fuzz requests carry real names and payloads, so on any page that
// echoes its URL every parameter would otherwise "change the length".
func echoFreeLen(body string, r models.FuzzResult) int {
	var echoes []string // longest first, so a pair inside the query isn't counted twice
	if u, err := url.Parse(r.URL); err == nil && u.RawQuery != "" {
		echoes = append(echoes, u.RawQuery, strings.ReplaceAll(u.RawQuery, "&", "&amp;"))
		if r.InjectPoint == "" || r.InjectPoint == PointQuery {
			echoes = append(echoes, url.Values{r.Parameter: {u.Query().Get(r.Parameter)}}.Encode())
		}
	}
	if r.Body != "" { // form or JSON body injection
		echoes = append(echoes, r.Body)
	}
	for _, e := range echoes {
		body = strings.ReplaceAll(body, e, "")
	}
	return len(body)
}

// probeRequest builds a benign request carrying the unknown parameter name at
// the configured injection point.
func (f *Fuzzer) probeRequest(u *url.URL, name string) models.FuzzResult {
	switch f.options.InjectPoint {
	case "", PointQuery:
		probe := *u
		q := probe.Query()
		if f.options.GenerationStrategy == "replace" {
			// replace sends only the tested parameter
			q = url.Values{}
		}
		q.Set(name, "1")
		probe.RawQuery = q.Encode()
		return models.FuzzResult{URL: probe.String(), Method: f.options.Method, Parameter: name}
	default:
		reqs := generateInjectionRequests(u, []models.ParameterInfo{{Name: name}}, []string{"1"},
			f.options.InjectPoint, "replace", f.options.Method)
		if len(reqs) == 0 {
			return models.FuzzResult{URL: u.String(), Method: f.options.Method}
		}
		return reqs[0]
	}
}

// isNetworkError reports whether err came from the network (dial, DNS,
// connection reset, timeout) rather than from building the request.
func isNetworkError(err error) bool {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// randomParam returns an unlikely-to-exist parameter name.
func randomParam() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return "x9" + string(b)
}

// Apply smart injection strategies based on parameter types
func (f *Fuzzer) applySmartInjection(params []models.ParameterInfo) []models.ParameterInfo {
	// This would customize the injection strategy based on parameter type
	// For now, just keep the original parameters
	gologger.Debug().Msgf("Applying smart injection to %d parameters", len(params))
	return params
}

// FuzzURLs performs fuzzing on multiple URLs concurrently. Every URL's
// parameters are recorded first so they can be classified (and reused) across
// the whole list.
func (f *Fuzzer) FuzzURLs(urls []string, parameters []string, includeOriginal bool) {
	for _, u := range urls {
		f.ObserveURL(u)
	}
	urlChan := make(chan string, len(urls))
	for _, u := range urls {
		urlChan <- u
	}
	close(urlChan)
	f.FuzzStream(urlChan, len(urls), parameters, includeOriginal)
}

// FuzzStream fuzzes URLs from a channel until it is closed, so large inputs
// never have to sit in memory. total is only used for progress reporting.
// Call ObserveURL for every URL beforehand to classify parameters across the
// list.
func (f *Fuzzer) FuzzStream(urlChan <-chan string, total int, parameters []string, includeOriginal bool) {
	// Create worker pool based on concurrency setting
	workerCount := cap(f.concurrentLimit)
	gologger.Info().Msgf("Starting %d concurrent workers", workerCount)

	// Progress tracking
	processedCount := 0
	totalCount := total
	var progressMutex sync.Mutex

	// Start progress reporting goroutine; it also stops when the workers do,
	// in case fewer URLs arrive than counted.
	done := make(chan struct{})
	defer close(done)
	if totalCount > 10 && !f.options.NoProgress {
		go func() {
			ticker := time.NewTicker(2 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-ticker.C:
				}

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
