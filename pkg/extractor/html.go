package extractor

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/admiralhr99/x9/internal/models"
)

// JavaScript and bare URLs are matched with regexes; HTML elements are read
// with a tokenizer (see elements).
var (
	jsParamRegex     = regexp.MustCompile(`['"]([\w\-\.]+)['"]:\s*['"]?([^'"\{\}\[\],\s]*)['"]?`)
	jsURLRegex       = regexp.MustCompile(`['"]([^'"\s<>]*\?[^'"\s<>]*=[^'"\s<>]*)['"]`)
	urlRegex         = regexp.MustCompile(`(https?://[^\s"'<>]+)`)
	urlParamRegex    = regexp.MustCompile(`[\?&]([^=&?]+)=`)
	likelyParamRegex = regexp.MustCompile(`^[a-zA-Z_\-\.][a-zA-Z0-9_\-\.]{0,39}$`)

	commonJSKeys = map[string]bool{
		"id": true, "class": true, "style": true, "type": true,
		"src": true, "href": true, "width": true, "height": true,
		"title": true, "alt": true, "name": true, "value": true,
		"data": true, "url": true, "method": true, "success": true,
		"error": true, "complete": true, "callback": true,
	}
)

// quoteUnescaper restores the ends of URLs in attributes that hold JSON, and
// the separators in them.
var quoteUnescaper = strings.NewReplacer(
	"&quot;", `"`, "&#34;", `"`, "&#x22;", `"`, "&apos;", "'", "&#39;", "'", "&#x27;", "'",
	"&lt;", "<", "&gt;", ">", `\u0026`, "&", `\u003d`, "=", `\u003D`, "=")

// maxObjectKeys separates configuration from data; see objectKeys.
const maxObjectKeys = 100

// HTMLExtractor extracts parameters from HTML content
type HTMLExtractor struct{}

// NewHTMLExtractor creates a new HTMLExtractor
func NewHTMLExtractor() *HTMLExtractor {
	return &HTMLExtractor{}
}

// ExtractParameters extracts parameters from HTML content
func (e *HTMLExtractor) ExtractParameters(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Extract parameters from different sources
	els := elements(html)
	params = append(params, formParams(els, sourceURL)...)
	params = append(params, linkParams(els, sourceURL)...)
	params = append(params, e.extractFromJavaScript(html, sourceURL)...)
	params = append(params, e.extractFromURLs(quoteUnescaper.Replace(html), sourceURL)...)

	return params
}

// ExtractHiddenParameters returns the <input type="hidden"> fields, one per name.
func (e *HTMLExtractor) ExtractHiddenParameters(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	seen := make(map[string]bool)
	for _, p := range formParams(elements(html), sourceURL) {
		if p.Type == "hidden" && !seen[p.Name] {
			seen[p.Name] = true
			params = append(params, p)
		}
	}
	return params
}

// Extract parameters from JavaScript code
func (e *HTMLExtractor) extractFromJavaScript(html, sourceURL string) []models.ParameterInfo {
	// URLs in script strings, and in attributes such as data-url
	markup, scripts := splitScripts(html)
	params := objectKeys(markup, sourceURL)
	for _, s := range scripts {
		js := html[s.from:s.to]
		params = append(params, objectKeys(js, sourceURL)...)
		params = append(params, e.ExtractScriptParameters(js, sourceURL)...)
	}
	for _, match := range jsURLRegex.FindAllStringSubmatch(quoteUnescaper.Replace(markup), -1) {
		for _, param := range e.extractParamsFromURLPattern(match[1]) {
			params = append(params, models.ParameterInfo{
				Name:       param,
				Type:       "reusable",
				SourceURL:  sourceURL,
				SourceType: "javascript_url",
			})
		}
	}

	return params
}

// objectKeys returns the keys of the objects in one inline script (or in the
// markup) that could be parameters. More than maxObjectKeys of them are the
// page's data, such as translations and module lists: none counts.
func objectKeys(js, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	seen := make(map[string]bool)
	for _, match := range jsParamRegex.FindAllStringSubmatch(js, -1) {
		name := match[1]
		if seen[name] || isCommonJSKey(name) || !isLikelyParameter(name) {
			continue
		}
		seen[name] = true
		if len(seen) > maxObjectKeys {
			return nil
		}
		params = append(params, models.ParameterInfo{
			Name:       name,
			Type:       "reusable", // Parameters found in JS are often reusable
			SourceURL:  sourceURL,
			SourceType: "javascript",
			Value:      match[2],
		})
	}
	return params
}

// ExtractQueryParameters returns the query parameters of one URL.
func (e *HTMLExtractor) ExtractQueryParameters(rawURL, sourceURL string) []models.ParameterInfo {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	return queryParams(u.RawQuery, sourceURL)
}

// Extract parameters from URLs found in HTML content
func (e *HTMLExtractor) extractFromURLs(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Find all URLs in the HTML
	urlMatches := urlRegex.FindAllString(html, -1)

	// Extract parameters from each URL
	for _, urlMatch := range urlMatches {
		parsedURL, err := url.Parse(unescapeAmp(urlMatch))
		if err != nil {
			continue
		}
		params = append(params, queryParams(parsedURL.RawQuery, sourceURL)...)
	}

	return params
}

// Extract parameters from a URL pattern string
func (e *HTMLExtractor) extractParamsFromURLPattern(pattern string) []string {
	var params []string

	// Look for parameter patterns like param=value or param=
	matches := urlParamRegex.FindAllStringSubmatch(unescapeAmp(pattern), -1)

	for _, match := range matches {
		if len(match) > 1 && isUsableName(match[1]) {
			params = append(params, match[1])
		}
	}

	return params
}

// Helper function to filter out common JS object keys
func isCommonJSKey(key string) bool {
	return commonJSKeys[key]
}

// Helper function to determine if a string is likely to be a parameter
func isLikelyParameter(s string) bool {
	// Numbers, IDs such as 0EqsmfZ and very long keys are data
	return likelyParamRegex.MatchString(s)
}
