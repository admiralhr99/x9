package models

import "sync"

// Stats tracks the statistics during a fuzzing session
type Stats struct {
	TotalURLs        int
	ProcessedURLs    int
	VulnerableURLs   int
	ReflectedURLs    int
	ReactedURLs      int
	TotalInjections  int
	UniqueParameters map[string]bool
	UniqueDomains    map[string]bool
	ParameterTypes   map[string]string // Maps parameter names to their types
	ParameterSources map[string]string // Maps parameter names to where they were found
	Mutex            sync.Mutex
}

// NewStats creates a new Stats instance
func NewStats() *Stats {
	return &Stats{
		UniqueParameters: make(map[string]bool),
		UniqueDomains:    make(map[string]bool),
		ParameterTypes:   make(map[string]string),
		ParameterSources: make(map[string]string),
	}
}

// IncrementProcessedURLs increments the count of processed URLs
func (s *Stats) IncrementProcessedURLs() {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.ProcessedURLs++
}

// IncrementVulnerableURLs increments the count of vulnerable URLs
func (s *Stats) IncrementVulnerableURLs() {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.VulnerableURLs++
}

// IncrementReflectedURLs increments the count of URLs with reflections
func (s *Stats) IncrementReflectedURLs() {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.ReflectedURLs++
}

// IncrementReactedURLs increments the count of parameters that changed the
// response without reflecting (diff detection).
func (s *Stats) IncrementReactedURLs() {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.ReactedURLs++
}

// IncrementTotalInjections increments the count of injections
func (s *Stats) IncrementTotalInjections(count int) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.TotalInjections += count
}

// AddUniqueDomain adds a domain to the unique domains map
func (s *Stats) AddUniqueDomain(domain string) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.UniqueDomains[domain] = true
}

// AddParameter adds a parameter with its type to the tracking maps
func (s *Stats) AddParameter(name, paramType, source string) {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	s.UniqueParameters[name] = true

	// Only update parameter type if it's not already set or if
	// we're upgrading from a less specific type
	currentType, exists := s.ParameterTypes[name]
	if !exists || (currentType == "normal" && (paramType == "hidden" || paramType == "reusable")) {
		s.ParameterTypes[name] = paramType
	}

	// Remember where we found this parameter
	if _, exists := s.ParameterSources[name]; !exists {
		s.ParameterSources[name] = source
	}
}

// GetParameterType returns the recorded type of a parameter ("" if unknown).
// ParameterTypes is written concurrently by AddParameter, so reads must go
// through the mutex too.
func (s *Stats) GetParameterType(name string) string {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	return s.ParameterTypes[name]
}

// GetUniqueParametersCount returns the count of unique parameters
func (s *Stats) GetUniqueParametersCount() int {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	return len(s.UniqueParameters)
}

// GetUniqueDomainsCount returns the count of unique domains
func (s *Stats) GetUniqueDomainsCount() int {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()
	return len(s.UniqueDomains)
}

// GetParametersByType returns parameters of a specific type
func (s *Stats) GetParametersByType(paramType string) []string {
	s.Mutex.Lock()
	defer s.Mutex.Unlock()

	var result []string
	for param, pType := range s.ParameterTypes {
		if pType == paramType || paramType == "all" {
			result = append(result, param)
		}
	}

	return result
}
