package models

// FuzzResult represents the result of a fuzzing operation
type FuzzResult struct {
	URL            string `json:"url"`
	Type           string `json:"type"` // dangerous, reflected, no-reflection, fuzzed, original
	Parameter      string `json:"parameter"`
	ParameterType  string `json:"parameter_type"` // hidden, reusable, normal
	ReflectionType string `json:"reflection_type,omitempty"`
	StatusCode     int    `json:"status_code,omitempty"`
	ResponseSize   int    `json:"response_size,omitempty"`
}

// ReflectionContext contains information about where and how a value was reflected
type ReflectionContext struct {
	Type        string // javascript, html_attribute, html_tag, etc.
	IsDangerous bool
	Location    string // Where in the document it was found
	Sample      string // Small sample of the context
}

// ParameterInfo contains information about a parameter
type ParameterInfo struct {
	Name       string
	Type       string // hidden, reusable, normal
	SourceURL  string // URL where the parameter was discovered
	SourceType string // form, url, javascript, etc.
	Value      string // Original value if available
}
