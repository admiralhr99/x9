package models

// FuzzResult represents the result of a fuzzing operation
type FuzzResult struct {
	URL           string `json:"url"`
	Type          string `json:"type"` // dangerous, reflected, no-reflection, fuzzed, original
	Parameter     string `json:"parameter"`
	ParameterType string `json:"parameter_type"` // hidden, reusable, normal (or mixed for a chunk)
	// ParameterSource is where the name came from: query, form, javascript,
	// url, wordlist (-p) or site (another URL of the site, -rp).
	ParameterSource string `json:"parameter_source,omitempty"`
	// Payload is the -v value injected, before any -vs suffix/prefix.
	Payload string `json:"payload,omitempty"`
	// ChunkParams lists the parameters sent together in one request (-ck);
	// Parameter then holds them comma-joined.
	ChunkParams    []string `json:"chunk_params,omitempty"`
	ReflectionType string   `json:"reflection_type,omitempty"`
	// Sample is the response text around the reflection, capped by -ms.
	Sample       string `json:"sample,omitempty"`
	StatusCode   int    `json:"status_code,omitempty"`
	ResponseSize int    `json:"response_size,omitempty"`

	// How the request was sent. Empty Method means a GET with the payload in
	// the query string (the default); these describe body/header injection.
	Method       string            `json:"method,omitempty"`
	Body         string            `json:"body,omitempty"`
	ContentType  string            `json:"content_type,omitempty"`
	InjectHeader string            `json:"inject_header,omitempty"`
	ExtraHeaders map[string]string `json:"-"`
	// InjectPoint is query, body, json or header.
	InjectPoint string `json:"inject_point,omitempty"`
	// DiffReason explains why diff detection flagged this request (e.g.
	// "status 200->500" or "length 1200 outside [900,1000]").
	DiffReason string `json:"diff_reason,omitempty"`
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
