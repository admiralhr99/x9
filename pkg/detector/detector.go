package detector

import (
	"hash/fnv"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/admiralhr99/x9/internal/models"
)

// DetectorOptions contains configuration options for the detector
type DetectorOptions struct {
	// Sensitivity controls how strict the reflection detection is (1-10)
	Sensitivity int
	// MaxSampleLength is the maximum length of context samples extracted
	MaxSampleLength int
	// CustomPatterns allows adding custom patterns for detection
	CustomPatterns map[string]string
	// DisabledChecks allows disabling specific reflection checks
	DisabledChecks map[string]bool
	// ContextSearchDepth defines how much context to analyze around reflections
	ContextSearchDepth int
}

// DefaultDetectorOptions returns default options for the detector
func DefaultDetectorOptions() *DetectorOptions {
	return &DetectorOptions{
		Sensitivity:        5,
		MaxSampleLength:    100,
		CustomPatterns:     make(map[string]string),
		DisabledChecks:     make(map[string]bool),
		ContextSearchDepth: 50,
	}
}

// maxReflectionCacheSize caps the reflection cache so large scans don't
// grow memory without bound.
const maxReflectionCacheSize = 10000

// Detector detects reflections and vulnerabilities in HTTP responses
type Detector struct {
	options *DetectorOptions
	// Cache for previously processed reflection analyses. The fuzzer shares
	// one Detector across all workers, so access is guarded by cacheMu.
	cacheMu         sync.Mutex
	reflectionCache map[string]models.ReflectionContext
}

// New creates a new Detector with default options
func New() *Detector {
	return NewWithOptions(DefaultDetectorOptions())
}

// NewWithOptions creates a new Detector with the given options
func NewWithOptions(options *DetectorOptions) *Detector {
	return &Detector{
		options:         options,
		reflectionCache: make(map[string]models.ReflectionContext),
	}
}

// DetectReflection checks if any of the fuzz values are reflected in the response
func (d *Detector) DetectReflection(body string, fuzzValues []string) (bool, string) {
	for _, fuzzValue := range fuzzValues {
		if strings.Contains(body, fuzzValue) {
			return true, fuzzValue
		}
	}
	return false, ""
}

// AnalyzeReflection analyzes where and how a value is reflected. It is safe
// for concurrent use.
func (d *Detector) AnalyzeReflection(body, fuzzValue string) models.ReflectionContext {
	// Check if we have a cached result
	cacheKey := fuzzValue + "|" + calculateBodyHash(body)
	d.cacheMu.Lock()
	cached, exists := d.reflectionCache[cacheKey]
	d.cacheMu.Unlock()
	if exists {
		return cached
	}

	context := d.analyzeReflection(body, fuzzValue)

	d.cacheMu.Lock()
	if len(d.reflectionCache) >= maxReflectionCacheSize {
		d.reflectionCache = make(map[string]models.ReflectionContext)
	}
	d.reflectionCache[cacheKey] = context
	d.cacheMu.Unlock()
	return context
}

// analyzeReflection does the uncached context analysis.
func (d *Detector) analyzeReflection(body, fuzzValue string) models.ReflectionContext {
	// Initialize the reflection context
	context := models.ReflectionContext{
		Type:        "body",
		IsDangerous: false,
	}

	// Check various contexts where the reflection could be dangerous
	if !d.isCheckDisabled("javascript") && d.isInJavaScriptContext(body, fuzzValue) {
		context.Type = "javascript"
		context.IsDangerous = true
		context.Location = "JavaScript variable or string"

		// Extract a sample of the reflection with context
		context.Sample = d.extractContextSample(body, fuzzValue, jsSampleRegex(fuzzValue))

		return context
	}

	if !d.isCheckDisabled("html_attribute") && d.isInHTMLAttributeContext(body, fuzzValue) {
		context.Type = "html_attribute"
		context.IsDangerous = true
		context.Location = "HTML attribute value"

		// Extract a sample
		context.Sample = d.extractContextSample(body, fuzzValue, htmlAttrSampleRegex(fuzzValue))

		return context
	}

	if !d.isCheckDisabled("html_tag") && d.isInHTMLTagContext(body, fuzzValue) {
		context.Type = "html_tag"
		context.IsDangerous = true
		context.Location = "HTML tag content"

		// Extract special HTML tag context; fall back to the text around the
		// raw `<b/marker` reflection.
		tagValue := strings.TrimPrefix(fuzzValue, "<b/")
		tagRegex := regexp.MustCompile(`(<b>` + regexp.QuoteMeta(tagValue) + `</b>)`)
		context.Sample = d.extractContextSample(body, fuzzValue, tagRegex)

		return context
	}

	if !d.isCheckDisabled("double_quote") && d.isInDoubleQuoteContext(body, fuzzValue) {
		context.Type = "double_quote"
		context.IsDangerous = true
		context.Location = "Broken string quotes"

		doubleQuoteRegex := regexp.MustCompile(`(["']` + regexp.QuoteMeta(markerCore(fuzzValue)) + `["']{2})`)
		matches := doubleQuoteRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = d.truncateSample(matches[0])
		}

		return context
	}

	if !d.isCheckDisabled("single_quote") && d.isInSingleQuoteContext(body, fuzzValue) {
		context.Type = "single_quote"
		context.IsDangerous = true
		context.Location = "Broken string quotes"

		singleQuoteRegex := regexp.MustCompile(`(['"]` + regexp.QuoteMeta(markerCore(fuzzValue)) + `['"]')`)
		matches := singleQuoteRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = d.truncateSample(matches[0])
		}

		return context
	}

	if !d.isCheckDisabled("template_literal") && d.isInTemplateLiteralContext(body, fuzzValue) {
		context.Type = "template_literal"
		context.IsDangerous = true
		context.Location = "JavaScript template literal"

		context.Sample = d.extractContextSample(body, fuzzValue, templateSampleRegex(fuzzValue))

		return context
	}

	if !d.isCheckDisabled("input_value") && d.isInInputValueContext(body, fuzzValue) {
		context.Type = "input_value"
		context.IsDangerous = true
		context.Location = "Input value attribute"

		context.Sample = d.extractContextSample(body, fuzzValue, inputSampleRegex(fuzzValue))

		return context
	}

	// Default case - reflection exists but is not in a dangerous context
	// Extract surrounding context for the reflection
	index := strings.Index(body, fuzzValue)
	if index >= 0 {
		start := max(0, index-d.options.ContextSearchDepth)
		end := min(len(body), index+len(fuzzValue)+d.options.ContextSearchDepth)
		context.Sample = d.truncateSample(body[start:end])
	}

	return context
}

// Helper methods to check different contexts

func (d *Detector) isInJavaScriptContext(body, fuzzValue string) bool {
	// Regular expression check
	jsVarPattern := `(?:var|let|const)\s+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"]`
	jsVarRegex := regexp.MustCompile(jsVarPattern)

	// Additional checks for JavaScript context based on sensitivity
	if d.options.Sensitivity > 7 {
		// More aggressive checks for higher sensitivity
		jsObjPattern := `[{,]\s*["'][\w-]+["']\s*:\s*["'].*` + regexp.QuoteMeta(fuzzValue) + `.*["']`
		jsObjRegex := regexp.MustCompile(jsObjPattern)
		return jsVarRegex.MatchString(body) || jsObjRegex.MatchString(body)
	}

	return jsVarRegex.MatchString(body)
}

func (d *Detector) isInHTMLAttributeContext(body, fuzzValue string) bool {
	attrPattern := `<\w+[^>]+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
	attrRegex := regexp.MustCompile(attrPattern)

	// Check for additional event handlers if sensitivity is high
	if d.options.Sensitivity > 6 {
		eventPattern := `<\w+[^>]+on\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
		eventRegex := regexp.MustCompile(eventPattern)
		return attrRegex.MatchString(body) || eventRegex.MatchString(body)
	}

	return attrRegex.MatchString(body)
}

func (d *Detector) isInHTMLTagContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, "<b/") {
		// The raw `<b/marker` coming back unencoded means '<' survived:
		// HTML injection. This is what an HTTP response actually contains;
		// `<b>marker</b>` is only seen when something re-serialises the DOM.
		if strings.Contains(body, fuzzValue) {
			return true
		}
		tagPattern := `<b>` + strings.TrimPrefix(fuzzValue, "<b/") + `</b>`
		return strings.Contains(body, tagPattern)
	}
	return false
}

func (d *Detector) isInDoubleQuoteContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, `"`) {
		pattern := `["']` + regexp.QuoteMeta(markerCore(fuzzValue)) + `["']{2}`
		return regexp.MustCompile(pattern).MatchString(body)
	}
	return false
}

func (d *Detector) isInSingleQuoteContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, `'`) {
		pattern := `['"]` + regexp.QuoteMeta(markerCore(fuzzValue)) + `['"]'`
		return regexp.MustCompile(pattern).MatchString(body)
	}
	return false
}

func (d *Detector) isInTemplateLiteralContext(body, fuzzValue string) bool {
	pattern := "`.*" + regexp.QuoteMeta(fuzzValue) + ".*`"
	templateRegex := regexp.MustCompile(pattern)
	return templateRegex.MatchString(body)
}

func (d *Detector) isInInputValueContext(body, fuzzValue string) bool {
	pattern := `<input[^>]+value\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
	inputRegex := regexp.MustCompile(pattern)
	return inputRegex.MatchString(body)
}

// Helper methods

func (d *Detector) isCheckDisabled(checkName string) bool {
	return d.options.DisabledChecks[checkName]
}

func (d *Detector) truncateSample(sample string) string {
	if len(sample) > d.options.MaxSampleLength {
		halfLength := d.options.MaxSampleLength / 2
		return sample[:halfLength] + "..." + sample[len(sample)-halfLength:]
	}
	return sample
}

func (d *Detector) extractContextSample(body, fuzzValue string, regex *regexp.Regexp) string {
	matches := regex.FindStringSubmatch(body)
	if len(matches) > 0 {
		return d.truncateSample(matches[0])
	}

	// Fallback: extract surrounding context
	index := strings.Index(body, fuzzValue)
	if index >= 0 {
		start := max(0, index-d.options.ContextSearchDepth)
		end := min(len(body), index+len(fuzzValue)+d.options.ContextSearchDepth)
		return d.truncateSample(body[start:end])
	}

	return ""
}

// AddCustomPattern adds a custom regex pattern for detection
func (d *Detector) AddCustomPattern(name, pattern string) {
	d.options.CustomPatterns[name] = pattern
}

// DisableCheck disables a specific vulnerability check
func (d *Detector) DisableCheck(checkName string) {
	d.options.DisabledChecks[checkName] = true
}

// EnableCheck enables a specific vulnerability check
func (d *Detector) EnableCheck(checkName string) {
	delete(d.options.DisabledChecks, checkName)
}

// SetSensitivity sets the detection sensitivity (1-10)
func (d *Detector) SetSensitivity(level int) {
	if level < 1 {
		level = 1
	} else if level > 10 {
		level = 10
	}
	d.options.Sensitivity = level
}

// CheckCustomPatterns checks for custom defined patterns
func (d *Detector) CheckCustomPatterns(body, fuzzValue string) (bool, string, string) {
	for name, pattern := range d.options.CustomPatterns {
		regex, err := regexp.Compile(strings.ReplaceAll(pattern, "FUZZ", regexp.QuoteMeta(fuzzValue)))
		if err != nil {
			continue
		}
		if matches := regex.FindStringSubmatch(body); len(matches) > 0 {
			return true, name, d.truncateSample(matches[0])
		}
	}
	return false, "", ""
}

// ClearCache clears the reflection analysis cache
func (d *Detector) ClearCache() {
	d.cacheMu.Lock()
	d.reflectionCache = make(map[string]models.ReflectionContext)
	d.cacheMu.Unlock()
}

// Helper functions
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// calculateBodyHash returns a collision-resistant key for the body so the
// reflection cache can't return another response's analysis.
func calculateBodyHash(body string) string {
	h := fnv.New64a()
	h.Write([]byte(body))
	return strconv.FormatUint(h.Sum64(), 16)
}

// markerCore strips the quoting or tag wrapper from a fuzz value, leaving the
// bare marker: `"foo"` -> foo, `'foo'` -> foo, `<b/foo` -> foo. It lets the
// detector work with any -v marker instead of a hard-coded one.
func markerCore(fuzz string) string {
	s := strings.TrimPrefix(fuzz, "<b/")
	return strings.Trim(s, `"'`)
}

func jsSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`(?:var|let|const)\s+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzz) + `.*['"]`)
}

func htmlAttrSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`<\w+[^>]+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzz) + `.*['"][^>]*>`)
}

func inputSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`<input[^>]+value\s*=\s*['"].*` + regexp.QuoteMeta(fuzz) + `.*['"][^>]*>`)
}

func templateSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile("`.*" + regexp.QuoteMeta(fuzz) + ".*`")
}
