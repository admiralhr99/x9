package detector

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"io"
	"regexp"
	"slices"
	"sort"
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
	// customRegex caches compiled custom patterns per name and fuzz value
	// (FUZZ is replaced by the value, so each pair is its own regex).
	customRegex sync.Map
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

	// User-defined contexts (-cp) are checked after the built-in ones.
	if ok, name, sample := d.CheckCustomPatterns(body, fuzzValue); ok {
		context.Type = "custom:" + name
		context.IsDangerous = true
		context.Location = "custom pattern " + name
		context.Sample = sample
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
	if jsSampleRegex(fuzzValue).MatchString(body) {
		return true
	}
	// More aggressive check (object literal values) at higher sensitivity
	return d.options.Sensitivity > 7 && jsObjectRegex(fuzzValue).MatchString(body)
}

func (d *Detector) isInHTMLAttributeContext(body, fuzzValue string) bool {
	if htmlAttrSampleRegex(fuzzValue).MatchString(body) {
		return true
	}
	// Event handlers are checked explicitly at higher sensitivity
	return d.options.Sensitivity > 6 && eventAttrRegex(fuzzValue).MatchString(body)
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
	return inputSampleRegex(fuzzValue).MatchString(body)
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

// CheckCustomPatterns reports the first custom pattern (by name, so results
// are stable) that matches body with FUZZ standing for fuzzValue, and the
// matched text as a sample. A pattern disabled with -dc is skipped.
func (d *Detector) CheckCustomPatterns(body, fuzzValue string) (bool, string, string) {
	if len(d.options.CustomPatterns) == 0 {
		return false, "", ""
	}
	names := make([]string, 0, len(d.options.CustomPatterns))
	for name := range d.options.CustomPatterns {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if d.isCheckDisabled(name) {
			continue
		}
		regex := d.customPattern(name, fuzzValue)
		if regex == nil {
			continue
		}
		if m := regex.FindString(body); m != "" {
			return true, name, d.truncateSample(m)
		}
	}
	return false, "", ""
}

func (d *Detector) customPattern(name, fuzzValue string) *regexp.Regexp {
	key := name + "\x00" + fuzzValue
	if r, ok := d.customRegex.Load(key); ok {
		return r.(*regexp.Regexp)
	}
	r, err := compileCustom(d.options.CustomPatterns[name], fuzzValue)
	if err != nil {
		return nil // LoadCustomPatterns rejects these up front
	}
	d.customRegex.Store(key, r)
	return r
}

func compileCustom(pattern, fuzzValue string) (*regexp.Regexp, error) {
	return regexp.Compile(strings.ReplaceAll(pattern, "FUZZ", regexp.QuoteMeta(fuzzValue)))
}

// ParseCustomPatterns reads -cp patterns: one "name: regex" per line, where
// FUZZ in the regex stands for the injected value. Blank lines and lines
// starting with # are skipped. Every pattern must contain FUZZ and compile.
// Example:
//
//	html_comment: <!--[^>]*FUZZ
//	css_value: <style[^>]*>[^<]*FUZZ
func ParseCustomPatterns(r io.Reader) (map[string]string, error) {
	patterns := make(map[string]string)
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, pattern, ok := strings.Cut(line, ":")
		name, pattern = strings.TrimSpace(name), strings.TrimSpace(pattern)
		switch {
		case !ok || name == "" || pattern == "":
			return nil, fmt.Errorf("line %d: want \"name: regex\"", n)
		case strings.ContainsAny(name, " \t,"):
			return nil, fmt.Errorf("line %d: name %q has spaces or commas", n, name)
		case !strings.Contains(pattern, "FUZZ"):
			return nil, fmt.Errorf("line %d: pattern %q has no FUZZ placeholder", n, name)
		}
		if _, err := compileCustom(pattern, "x9"); err != nil {
			return nil, fmt.Errorf("line %d: pattern %q: %w", n, name, err)
		}
		if _, dup := patterns[name]; dup {
			return nil, fmt.Errorf("line %d: pattern %q defined twice", n, name)
		}
		patterns[name] = pattern
	}
	return patterns, sc.Err()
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

// The context patterns pin the marker inside one construct: the string literal
// a variable is assigned, or one quoted attribute value of one tag. They used
// a bare `.*` there, which on minified (single-line) pages ran across tags and
// </script>, so a plain-text reflection anywhere after an unrelated `var a="`
// or `href="` was reported as dangerous.

// jsStringUpTo matches the opening quote of a JavaScript string literal and its
// content up to the marker (backslash escapes allowed, never past the line).
func jsStringUpTo(fuzz string) string {
	return `(?:"(?:[^"\\\n]|\\.)*|'(?:[^'\\\n]|\\.)*)` + regexp.QuoteMeta(fuzz) + `[^"'\n]*["']?`
}

// attrValueUpTo matches the opening quote of an attribute value and its content
// up to the marker without leaving the value or the tag, then the tag's rest.
func attrValueUpTo(fuzz string) string {
	return `(?:"[^">]*|'[^'>]*)` + regexp.QuoteMeta(fuzz) + `[^>]*>?`
}

// Context regexes that place a payload unencoded inside a JavaScript string
// or an HTML attribute value. Go's RE2 syntax is also what Nuclei uses, so the
// template generator embeds these to keep templates and detector in step.
func JSStringContextRegex(fuzz string) string {
	return `(?:var|let|const)\s+\w+\s*=\s*` + jsStringUpTo(fuzz)
}

func HTMLAttrContextRegex(fuzz string) string {
	return `<\w+[^>]+\w+\s*=\s*` + attrValueUpTo(fuzz)
}

func jsSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(JSStringContextRegex(fuzz))
}

func jsObjectRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`[{,]\s*["'][\w-]+["']\s*:\s*` + jsStringUpTo(fuzz))
}

func htmlAttrSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(HTMLAttrContextRegex(fuzz))
}

func eventAttrRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`<\w+[^>]+on\w+\s*=\s*` + attrValueUpTo(fuzz))
}

func inputSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile(`<input[^>]+value\s*=\s*` + attrValueUpTo(fuzz))
}

func templateSampleRegex(fuzz string) *regexp.Regexp {
	return regexp.MustCompile("`.*" + regexp.QuoteMeta(fuzz) + ".*`")
}

// CheckNames are the built-in checks that -dc can disable.
var CheckNames = []string{
	"javascript", "html_attribute", "html_tag", "double_quote",
	"single_quote", "template_literal", "input_value",
}

// UnknownChecks returns the names that match neither a built-in check nor a
// custom pattern.
func UnknownChecks(names []string, custom map[string]string) []string {
	var unknown []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if _, ok := custom[n]; n != "" && !ok && !slices.Contains(CheckNames, n) {
			unknown = append(unknown, n)
		}
	}
	return unknown
}
