package extractor

import (
	"net/url"
	"regexp"

	"github.com/admiralhr99/x9/internal/models"
)

// Regexes are compiled once; HTML tag/attribute matching is case-insensitive.
// Attribute names must follow whitespace (`\sname=`): a bare `name=` also
// matched data-name=/ng-name=, and the greedy `[^>]+` picked the last one, so
// <input name="q" data-name="x"> yielded "x" instead of "q".
var (
	hiddenInputRegex          = regexp.MustCompile(`(?i)<input[^>]*\stype=["']hidden["'][^>]*\sname=["']([^"']+)["']([^>]*\svalue=["']([^"']*)["'])?[^>]*>`)
	hiddenInputNameFirstRegex = regexp.MustCompile(`(?i)<input[^>]*\sname=["']([^"']+)["'][^>]*\stype=["']hidden["']([^>]*\svalue=["']([^"']*)["'])?[^>]*>`)
	hiddenTypeRegex           = regexp.MustCompile(`(?i)\stype=["']hidden["']`)
	formInputRegex            = regexp.MustCompile(`(?i)<input[^>]*\sname=["']([^"']+)["']([^>]*\svalue=["']([^"']*)["'])?[^>]*>`)
	formSelectRegex           = regexp.MustCompile(`(?i)<select[^>]*\sname=["']([^"']+)["'][^>]*>`)
	formTextareaRegex         = regexp.MustCompile(`(?i)<textarea[^>]*\sname=["']([^"']+)["'][^>]*>`)
	jsParamRegex              = regexp.MustCompile(`['"]([\w\-\.]+)['"]:\s*['"]?([^'"\{\}\[\],\s]*)['"]?`)
	jsURLRegex                = regexp.MustCompile(`['"]([^'"]*\?[^'"]*=)['"]`)
	urlRegex                  = regexp.MustCompile(`(https?://[^\s"'<>]+)`)
	urlParamRegex             = regexp.MustCompile(`[\?&]([^=&]+)=`)
	likelyParamRegex          = regexp.MustCompile(`^[a-zA-Z0-9_\-\.]+$`)

	commonJSKeys = map[string]bool{
		"id": true, "class": true, "style": true, "type": true,
		"src": true, "href": true, "width": true, "height": true,
		"title": true, "alt": true, "name": true, "value": true,
		"data": true, "url": true, "method": true, "success": true,
		"error": true, "complete": true, "callback": true,
	}
)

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
	params = append(params, e.extractFromForms(html, sourceURL)...)
	params = append(params, e.extractFromJavaScript(html, sourceURL)...)
	params = append(params, e.extractFromURLs(html, sourceURL)...)

	return params
}

// Extract hidden input parameters
func (e *HTMLExtractor) ExtractHiddenParameters(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Extract hidden input fields (type before or after name)
	hiddenMatches := hiddenInputRegex.FindAllStringSubmatch(html, -1)
	hiddenMatches = append(hiddenMatches, hiddenInputNameFirstRegex.FindAllStringSubmatch(html, -1)...)

	seen := make(map[string]bool)
	for _, match := range hiddenMatches {
		if len(match) > 1 && !seen[match[1]] {
			seen[match[1]] = true
			param := models.ParameterInfo{
				Name:       match[1],
				Type:       "hidden",
				SourceURL:  sourceURL,
				SourceType: "form",
			}

			// Extract value if available (match group 3)
			if len(match) > 3 && match[3] != "" {
				param.Value = match[3]
			}

			params = append(params, param)
		}
	}

	return params
}

// Extract parameters from form elements
func (e *HTMLExtractor) extractFromForms(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Find all matches
	inputMatches := formInputRegex.FindAllStringSubmatch(html, -1)
	selectMatches := formSelectRegex.FindAllStringSubmatch(html, -1)
	textareaMatches := formTextareaRegex.FindAllStringSubmatch(html, -1)

	// Process input elements
	for _, match := range inputMatches {
		if len(match) > 1 {
			// Hidden input? (data-type="hidden" doesn't count)
			paramType := "normal"
			if hiddenTypeRegex.MatchString(match[0]) {
				paramType = "hidden"
			}

			param := models.ParameterInfo{
				Name:       match[1],
				Type:       paramType,
				SourceURL:  sourceURL,
				SourceType: "form",
			}

			// Extract value if available (match group 3)
			if len(match) > 3 && match[3] != "" {
				param.Value = match[3]
			}

			params = append(params, param)
		}
	}

	// Process select elements
	for _, match := range selectMatches {
		if len(match) > 1 {
			params = append(params, models.ParameterInfo{
				Name:       match[1],
				Type:       "normal",
				SourceURL:  sourceURL,
				SourceType: "form",
			})
		}
	}

	// Process textarea elements
	for _, match := range textareaMatches {
		if len(match) > 1 {
			params = append(params, models.ParameterInfo{
				Name:       match[1],
				Type:       "normal",
				SourceURL:  sourceURL,
				SourceType: "form",
			})
		}
	}

	return params
}

// Extract parameters from JavaScript code
func (e *HTMLExtractor) extractFromJavaScript(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Look for potential parameters in JavaScript code
	// This is a simple approach and might need refinement
	jsMatches := jsParamRegex.FindAllStringSubmatch(html, -1)

	for _, match := range jsMatches {
		if len(match) > 1 {
			// Filter out common JS object keys that aren't likely to be parameters
			if !isCommonJSKey(match[1]) && isLikelyParameter(match[1]) {
				params = append(params, models.ParameterInfo{
					Name:       match[1],
					Type:       "reusable", // Parameters found in JS are often reusable
					SourceURL:  sourceURL,
					SourceType: "javascript",
					Value:      match[2],
				})
			}
		}
	}

	// Also look for URL parameters in JavaScript code
	jsURLMatches := jsURLRegex.FindAllStringSubmatch(html, -1)

	for _, match := range jsURLMatches {
		if len(match) > 1 {
			// Extract parameters from the URL pattern
			urlParams := e.extractParamsFromURLPattern(match[1])
			for _, param := range urlParams {
				params = append(params, models.ParameterInfo{
					Name:       param,
					Type:       "reusable",
					SourceURL:  sourceURL,
					SourceType: "javascript_url",
				})
			}
		}
	}

	return params
}

// Extract parameters from URLs found in HTML content
func (e *HTMLExtractor) extractFromURLs(html, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo

	// Find all URLs in the HTML
	urlMatches := urlRegex.FindAllString(html, -1)

	// Extract parameters from each URL
	for _, urlMatch := range urlMatches {
		parsedURL, err := url.Parse(urlMatch)
		if err != nil {
			continue
		}

		// Extract query parameters
		queryParams := parsedURL.Query()
		for param, values := range queryParams {
			paramInfo := models.ParameterInfo{
				Name:       param,
				Type:       "reusable", // Parameters in URLs are typically reusable
				SourceURL:  sourceURL,
				SourceType: "url",
			}

			// Use the first value if available
			if len(values) > 0 {
				paramInfo.Value = values[0]
			}

			params = append(params, paramInfo)
		}
	}

	return params
}

// Extract parameters from a URL pattern string
func (e *HTMLExtractor) extractParamsFromURLPattern(pattern string) []string {
	var params []string

	// Look for parameter patterns like param=value or param=
	matches := urlParamRegex.FindAllStringSubmatch(pattern, -1)

	for _, match := range matches {
		if len(match) > 1 {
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
	// Parameters are typically all lowercase or camelCase and don't contain special chars
	return likelyParamRegex.MatchString(s)
}
