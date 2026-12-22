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
	case "combine":
		return &CombineStrategy{ValueStrategy: valueStrategy}
	case "replace":
		return &ReplaceStrategy{ValueStrategy: valueStrategy}
	case "add":
		return &AddStrategy{ValueStrategy: valueStrategy}
	default:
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

// CombineStrategy combines existing parameters with fuzz values and adds new parameters
type CombineStrategy struct {
	ValueStrategy string
}

// GenerateFuzzedURLs implements the Strategy interface for CombineStrategy
func (s *CombineStrategy) GenerateFuzzedURLs(parsedURL *url.URL, params []models.ParameterInfo, fuzzValues []string) []models.FuzzResult {
	var results []models.FuzzResult

	// Keep track of which parameters are existing vs. new
	existingParams := make(map[string]string)
	query := parsedURL.Query()
	for k, v := range query {
		if len(v) > 0 {
			existingParams[k] = v[0]
		} else {
			existingParams[k] = ""
		}
	}

	// Fuzz existing parameters. Only those still in params are fuzzed, so the
	// -pt filter applies to the URL's own parameters too.
	for param, value := range existingParams {
		paramType, ok := "", false
		for _, p := range params {
			if p.Name == param {
				paramType, ok = p.Type, true
				break
			}
		}
		if !ok {
			continue
		}

		for _, fuzzValue := range fuzzValues {
			fuzzedValue := applyValueStrategy(value, fuzzValue, s.ValueStrategy)
			fuzzedURL := generateURL(parsedURL, param, fuzzedValue)

			results = append(results, models.FuzzResult{
				URL:           fuzzedURL,
				Parameter:     param,
				ParameterType: paramType,
				Payload:       fuzzValue,
			})
		}
	}

	// Add new parameters
	for _, param := range params {
		if _, exists := existingParams[param.Name]; !exists {
			for _, fuzzValue := range fuzzValues {
				fuzzedURL := generateURL(parsedURL, param.Name, applyValueStrategy(param.Value, fuzzValue, s.ValueStrategy))
				results = append(results, models.FuzzResult{
					URL:           fuzzedURL,
					Parameter:     param.Name,
					ParameterType: param.Type,
					Payload:       fuzzValue,
				})
			}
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

// AddStrategy keeps existing parameters and adds new ones
type AddStrategy struct {
	ValueStrategy string
}

// GenerateFuzzedURLs implements the Strategy interface for AddStrategy
func (s *AddStrategy) GenerateFuzzedURLs(parsedURL *url.URL, params []models.ParameterInfo, fuzzValues []string) []models.FuzzResult {
	var results []models.FuzzResult

	// Create a map of all parameters to fuzz
	allParams := make(map[string]models.ParameterInfo)
	for _, param := range params {
		allParams[param.Name] = param
	}

	// Get existing query parameters
	query := parsedURL.Query()

	// Create a new URL that keeps existing parameters
	newURL := *parsedURL

	// Fuzz each parameter individually
	for paramName, param := range allParams {
		for _, fuzzValue := range fuzzValues {
			// Start with existing query
			newQuery := parsedURL.Query()

			// Set the fuzzed parameter
			if existingValue, exists := query[paramName]; exists && len(existingValue) > 0 {
				fuzzedValue := applyValueStrategy(existingValue[0], fuzzValue, s.ValueStrategy)
				newQuery.Set(paramName, fuzzedValue)
			} else {
				newQuery.Set(paramName, applyValueStrategy(param.Value, fuzzValue, s.ValueStrategy))
			}

			// Apply the query to the URL
			newURL.RawQuery = newQuery.Encode()

			results = append(results, models.FuzzResult{
				URL:           newURL.String(),
				Parameter:     paramName,
				ParameterType: param.Type,
				Payload:       fuzzValue,
			})
		}
	}

	return results
}
