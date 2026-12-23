package fuzzer

import (
	"net/url"

	"github.com/admiralhr99/x9/internal/models"
)

// Strategy defines the interface for URL generation strategies
type Strategy interface {
	GenerateFuzzedURLs(*url.URL, []models.ParameterInfo, []string) []models.FuzzResult
}

// newStrategy creates a new strategy based on the strategy name
func newStrategy(strategyName, valueStrategy string) Strategy {
	switch strategyName {
	case "replace":
		return &ReplaceStrategy{ValueStrategy: valueStrategy}
	default: // "combine", "add"
		return &CombineStrategy{ValueStrategy: valueStrategy}
	}
}

// applyValueStrategy applies a value strategy to generate a fuzzed value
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

// generateURL generates a URL with the given parameter and value
func generateURL(parsedURL *url.URL, param, value string) string {
	newURL := *parsedURL
	query := newURL.Query()
	query.Set(param, value)
	newURL.RawQuery = query.Encode()
	return newURL.String()
}

// CombineStrategy fuzzes the existing and the new parameters, one at a time, and
// keeps the rest of the URL's query. It is what both "combine" and "add" do.
type CombineStrategy struct {
	ValueStrategy string
}

// GenerateFuzzedURLs implements the Strategy interface for CombineStrategy. The
// results are in the order of params, and the URL's own parameters are only
// fuzzed if they are in it, so the -pt filter applies to them too.
func (s *CombineStrategy) GenerateFuzzedURLs(parsedURL *url.URL, params []models.ParameterInfo, fuzzValues []string) []models.FuzzResult {
	var results []models.FuzzResult
	query := parsedURL.Query()
	for _, param := range params {
		original := param.Value
		if v := query[param.Name]; len(v) > 0 {
			original = v[0]
		}
		for _, fuzzValue := range fuzzValues {
			results = append(results, models.FuzzResult{
				URL:           generateURL(parsedURL, param.Name, applyValueStrategy(original, fuzzValue, s.ValueStrategy)),
				Parameter:     param.Name,
				ParameterType: param.Type,
				Payload:       fuzzValue,
			})
		}
	}
	return results
}

// ReplaceStrategy replaces existing parameters with new ones
type ReplaceStrategy struct {
	ValueStrategy string
}

// GenerateFuzzedURLs implements the Strategy interface for ReplaceStrategy.
// The URL's existing query is dropped: each request carries only the tested
// parameter. If that parameter was in the original query, the value strategy
// is applied to its original value.
func (s *ReplaceStrategy) GenerateFuzzedURLs(parsedURL *url.URL, params []models.ParameterInfo, fuzzValues []string) []models.FuzzResult {
	var results []models.FuzzResult

	original := parsedURL.Query()
	base := *parsedURL
	base.RawQuery = ""

	// Fuzz all parameters, whether they exist or not
	for _, param := range params {
		for _, fuzzValue := range fuzzValues {
			value := applyValueStrategy(param.Value, fuzzValue, s.ValueStrategy)
			if v, ok := original[param.Name]; ok && len(v) > 0 {
				value = applyValueStrategy(v[0], fuzzValue, s.ValueStrategy)
			}
			fuzzedURL := generateURL(&base, param.Name, value)
			results = append(results, models.FuzzResult{
				URL:           fuzzedURL,
				Parameter:     param.Name,
				ParameterType: param.Type,
				Payload:       fuzzValue,
			})
		}
	}

	return results
}
