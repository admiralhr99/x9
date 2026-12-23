package fuzzer

import (
	"errors"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"slices"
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
	DetectionSensitivity int          // 1-10 scale for detection sensitivity
	ConcurrentScans      int          // Number of concurrent scans
	InjectPoint          string       // query, body, json, header
	Method               string       // HTTP method override
	DiffDetect           bool         // detect response changes without reflection
	LearnRequests        int          // baseline learning requests per URL
	DisabledChecks       []string     // detector checks to skip (-dc)
	MaxSampleLength      int          // max reflection sample length (-ms)
	NoProgress           bool         // disable progress reporting (-np)
	ReuseParams          bool         // also test names seen on other URLs of the site (-rp)
	ChunkSize            int          // added parameters per request; <=1 means one (-ck)
	StatusFilter         StatusFilter // response statuses to report; empty means all (-fs)
	CrawlDepth           int          // -e: 1 reads the page itself, 2 also the pages it links to (-d)
	Renderer             Renderer     // reads pages with a browser for -e (-headless); nil reads the plain HTML
	// CustomPatterns are extra detector contexts, name -> regex with FUZZ (-cp).
	CustomPatterns map[string]string
}

// maxConsecutiveErrors is how many back-to-back network failures end fuzzing
// of a URL, so an unreachable host doesn't tie up a worker for every
// param x value combination.
const maxConsecutiveErrors = 3

// Fuzzer represents a parameter fuzzer
type Fuzzer struct {
	client    *client.Client
	extractor *extractor.HTMLExtractor
	detector  *detector.Detector
	writer    output.Writer
	options   FuzzOptions
	stats     *models.Stats
	pages     *pageCache     // pages read by -e
	unstable  sync.Map       // pages confirm warned about
	registry  *siteRegistry  // parameter names seen per site
	slots     chan struct{}  // one per request in flight (-c)
	wg        sync.WaitGroup // WaitGroup for tracking goroutines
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
	slots := make(chan struct{}, 10) // Default to 10
	if options.ConcurrentScans > 0 {
		slots = make(chan struct{}, options.ConcurrentScans)
	}

	return &Fuzzer{
		client:    httpClient,
		extractor: extractor.NewHTMLExtractor(),
		detector:  detector.NewWithOptions(detectorOptions),
		writer:    writer,
		options:   options,
		stats:     stats,
		pages:     newPageCache(),
		registry:  newSiteRegistry(),
		slots:     slots,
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

	if f.options.ExtractParams {
		discoveredParams = f.discover(parsedURL)
	}

	paramsToFuzz := f.buildParamList(parsedURL, existingParams, discoveredParams, parameters)

	// Generate fuzzed requests based on the injection point (and -ck).
	byName := make(map[string]models.ParameterInfo, len(paramsToFuzz))
	added := 0
	for _, p := range paramsToFuzz {
		byName[p.Name] = p
		if _, own := existingParams[p.Name]; !own {
			added++
		}
	}
	size := f.options.ChunkSize
	if size > 1 && f.sendsRequests() {
		size = f.fitChunk(parsedURL, min(size, added))
	}
	fuzzedURLs := f.generate(parsedURL, paramsToFuzz, size)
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
		release := f.acquire()
		b, err := f.learnBaseline(parsedURL)
		release()
		if err != nil {
			gologger.Debug().Msgf("Baseline learning failed for %s: %s", urlStr, err)
		} else {
			base = b
		}
	}

	// Without -vf or -fs nothing needs a response: the URLs are the result.
	if !f.sendsRequests() {
		for _, fuzzedURL := range fuzzedURLs {
			fuzzedURL.Type = "fuzzed"
			f.writer.Write(fuzzedURL)
		}
		return nil
	}
	return f.sendAll(parsedURL, fuzzedURLs, byName, base)
}

// sendsRequests reports whether the generated requests are sent, not just listed.
func (f *Fuzzer) sendsRequests() bool {
	return f.options.VerifyInjection || len(f.options.StatusFilter) > 0
}

// acquire waits for a request slot and returns the function that frees it.
// Slots are what -c limits: requests in flight, across all URLs. Never acquire
// a second one while holding one.
func (f *Fuzzer) acquire() (release func()) {
	f.slots <- struct{}{}
	return func() { <-f.slots }
}

// sendAll sends a page's requests concurrently and reports the results. It
// stops early, returning the error, once maxConsecutiveErrors requests in a
// row fail on the network.
func (f *Fuzzer) sendAll(page *url.URL, requests []models.FuzzResult, byName map[string]models.ParameterInfo, base *baseline.Baseline) error {
	var (
		wg          sync.WaitGroup
		mu          sync.Mutex // guards the two below
		consecutive int
		fatal       error
	)
	for _, r := range requests {
		release := f.acquire()
		mu.Lock()
		stop := fatal != nil
		mu.Unlock()
		if stop {
			release()
			break
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			defer release()

			res, err := f.evaluate(page, r, byName, base)
			if err != nil {
				gologger.Debug().Msgf("Error making request to %s: %s", r.URL, err)
				if !isNetworkError(err) {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				consecutive++
				if consecutive >= maxConsecutiveErrors && fatal == nil {
					fatal = err
					gologger.Warning().Msgf("Skipping rest of %s after %d consecutive network errors: %s", page, consecutive, err)
				}
				return
			}
			mu.Lock()
			consecutive = 0
			mu.Unlock()

			if len(res.ChunkParams) > 1 && isFinding(res.Type) {
				f.splitChunk(page, res, byName, base)
			} else if res.Type != "" {
				f.report(res)
			}
		}()
	}
	wg.Wait()
	return fatal
}

// evaluate sends one request and classifies the response: "dangerous" or
// "reflected" (payload came back), "reacted" (-diff: response changed without
// reflection), "no-reflection" (-sm), "fuzzed" (only -fs needed the response),
// or "" when there is nothing to report.
func (f *Fuzzer) evaluate(page *url.URL, r models.FuzzResult, byName map[string]models.ParameterInfo, base *baseline.Baseline) (models.FuzzResult, error) {
	_, body, statusCode, err := f.sendFuzz(r)
	if err != nil {
		return r, err
	}
	sb := string(body)
	r.StatusCode = statusCode
	r.ResponseSize = len(body)
	if !f.options.VerifyInjection {
		r.Type = "fuzzed"
		return r, nil
	}

	// Check for reflection first. Only the value that was sent counts: another
	// -v value can be part of it, or left on the page by an earlier request.
	if reflected, fuzzValue := f.detector.DetectReflection(sb, []string{r.Payload}); reflected {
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
		if changed, reason := base.Compare(statusCode, len(body), echoed); changed && f.confirm(page, r, byName, base) {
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

// report counts a result in the stats and writes it, unless -fs drops it. The
// filter runs here, not on the raw response, because a chunk's status can
// differ from that of its parameters sent alone.
func (f *Fuzzer) report(r models.FuzzResult) {
	if !f.options.StatusFilter.Match(r.StatusCode) {
		return
	}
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
			res, err := f.evaluate(page, s, byName, base)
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
// injected name=value pairs. Probes carry a 12-char random name and the value
// "1" while fuzz requests carry real names and payloads, so on any page that
// echoes its URL every parameter would otherwise "change the length".
func echoFreeLen(body string, r models.FuzzResult) int {
	var echoes []string // longest first: a pair is part of the query, and a=1 of aa=1
	if u, err := url.Parse(r.URL); err == nil && u.RawQuery != "" {
		echoes = append(echoes, u.RawQuery, strings.ReplaceAll(u.RawQuery, "&", "&amp;"))
		if r.InjectPoint == "" || r.InjectPoint == PointQuery {
			names := r.ChunkParams
			if len(names) == 0 {
				names = []string{r.Parameter}
			}
			sent := u.Query()
			var pairs []string
			for _, n := range names {
				pairs = append(pairs, url.Values{n: {sent.Get(n)}}.Encode())
			}
			slices.SortFunc(pairs, func(a, b string) int { return len(b) - len(a) })
			echoes = append(echoes, pairs...)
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
func randomParam() string { return randomName(12) }

// randomName returns an unlikely-to-exist parameter name of length n, or of 3
// if n is less.
func randomName(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := []byte("x9")
	for len(b) < max(n, 3) {
		b = append(b, letters[rand.Intn(len(letters))])
	}
	return string(b)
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
	workerCount := cap(f.slots)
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
			}
		}(i)
	}

	// Wait for all workers to complete
	f.wg.Wait()
	gologger.Debug().Msg("All URL processing complete")
}
