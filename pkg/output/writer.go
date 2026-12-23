package output

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"sync"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/projectdiscovery/gologger"
)

// Writer interface for writing fuzzing results
type Writer interface {
	Write(result models.FuzzResult)
	Close()
}

// Format represents the output format
type Format string

const (
	// FormatURL outputs URLs with type and parameter information
	FormatURL Format = "url"

	// FormatJSON outputs JSON
	FormatJSON Format = "json"

	// FormatNuclei outputs in Nuclei compatible format
	FormatNuclei Format = "nuclei"

	// FormatRaw outputs only raw URLs without any additional information
	FormatRaw Format = "raw"
)

// counts are the results a writer has written, for the summary at its end.
type counts struct {
	dangerous, reflected, reacted, total int
}

func (c *counts) add(resultType string) {
	c.total++
	switch resultType {
	case "dangerous":
		c.dangerous++
	case "reflected":
		c.reflected++
	case "reacted":
		c.reacted++
	}
}

// print logs the summary, except in raw mode, or if there is nothing to tell.
func (c *counts) print(format Format, verbose bool) {
	if format == FormatRaw || (!verbose && c.dangerous+c.reflected+c.reacted == 0) {
		return
	}
	gologger.Info().Msgf("Output Summary: %d results", c.total)
	if c.dangerous > 0 {
		gologger.Info().Msgf("Found %d potentially vulnerable parameters", c.dangerous)
	}
	if c.reflected > 0 {
		gologger.Info().Msgf("Found %d parameters with reflections", c.reflected)
	}
	if c.reacted > 0 {
		gologger.Info().Msgf("Found %d parameters that changed the response", c.reacted)
	}
}

// FileWriter writes results to a file and/or console
type FileWriter struct {
	file          *os.File
	format        Format
	verbose       bool
	mutex         sync.Mutex
	uniqueResults *seenSet
	allowDupes    bool // -id=false
	statsOnly     bool // -so: no per-result console lines
	stats         counts
}

// SetIgnoreDuplicates controls whether repeated results are dropped (default true).
func (w *FileWriter) SetIgnoreDuplicates(ignore bool) {
	w.mutex.Lock()
	w.allowDupes = !ignore
	w.mutex.Unlock()
}

// SetStatsOnly suppresses per-result console lines; the file is still written.
func (w *FileWriter) SetStatsOnly(statsOnly bool) {
	w.mutex.Lock()
	w.statsOnly = statsOnly
	w.mutex.Unlock()
}

// NewFileWriter creates a new FileWriter
func NewFileWriter(filename string, format Format, verbose bool) (*FileWriter, error) {
	var file *os.File
	var err error

	if filename != "" {
		file, err = os.Create(filename)
		if err != nil {
			return nil, fmt.Errorf("error creating output file: %w", err)
		}
	}

	return &FileWriter{
		file:          file,
		format:        format,
		verbose:       verbose,
		uniqueResults: newSeenSet(maxSeenResults),
	}, nil
}

// Write writes a result to the file and/or console
func (w *FileWriter) Write(result models.FuzzResult) {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	// Skip duplicates. Query injections differ by URL; body/header/json
	// injections share a URL, so the key also covers the injection point,
	// parameter, body and header.
	if !w.allowDupes {
		if !w.uniqueResults.add(dedupeKey(result)) {
			return
		}
	}
	w.stats.add(result.Type)

	output := formatResult(result, w.format)

	// Write to console based on result type and verbosity
	// Skip console output for raw format unless verbose is enabled
	if (w.format != FormatRaw || w.verbose) && !w.statsOnly {
		switch result.Type {
		case "dangerous":
			if result.StatusCode != 0 {
				gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, Status: %d, URL: %s",
					result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
			} else {
				gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, URL: %s",
					result.Parameter, result.ReflectionType, result.URL)
			}
		case "reflected":
			if result.StatusCode != 0 {
				gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, Status: %d, URL: %s",
					result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
			} else {
				gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, URL: %s",
					result.Parameter, result.ReflectionType, result.URL)
			}
		case "reacted":
			gologger.Warning().Msgf("Type: reacted, Param: %s, Point: %s, Status: %d, %s, URL: %s",
				result.Parameter, injectPointOrQuery(result.InjectPoint), result.StatusCode, result.DiffReason, result.URL)
		default:
			if w.verbose {
				if result.StatusCode != 0 {
					gologger.Debug().Msgf("Type: %s, Param: %s, Status: %d, URL: %s",
						result.Type, result.Parameter, result.StatusCode, result.URL)
				} else {
					gologger.Debug().Msgf("Type: %s, Param: %s, URL: %s",
						result.Type, result.Parameter, result.URL)
				}
			}
		}
	}

	// In raw format, only output to console if no file is specified
	if w.format == FormatRaw && w.file == nil {
		fmt.Println(output)
	} else if w.file != nil {
		// Write to file if specified
		fmt.Fprintln(w.file, output)
	}
}

// formatResult renders one result line in the requested format.
func formatResult(result models.FuzzResult, format Format) string {
	var output string

	switch format {
	case FormatJSON:
		// JSON format with details
		jsonData, err := json.Marshal(result)
		if err != nil {
			gologger.Warning().Msgf("Error marshaling JSON: %s", err)
			output = result.URL // Fallback
		} else {
			output = string(jsonData)
		}

	case FormatNuclei:
		// Format suitable for Nuclei input
		output = result.URL

	case FormatRaw:
		// Just the raw URL, nothing else
		output = result.URL

	default:
		// Default URL output with parameter info
		switch result.Type {
		case "dangerous":
			if result.ReflectionType != "" {
				output = fmt.Sprintf("[VULNERABLE] [%s] [%s] %s", result.Parameter, result.ReflectionType, result.URL)
			} else {
				output = fmt.Sprintf("[VULNERABLE] [%s] %s", result.Parameter, result.URL)
			}
		case "reflected":
			if result.ReflectionType != "" {
				output = fmt.Sprintf("[REFLECTED] [%s] [%s] %s", result.Parameter, result.ReflectionType, result.URL)
			} else {
				output = fmt.Sprintf("[REFLECTED] [%s] %s", result.Parameter, result.URL)
			}
		case "reacted":
			output = fmt.Sprintf("[REACTED] [%s] [%s] [%s] %s", result.Parameter, injectPointOrQuery(result.InjectPoint), result.DiffReason, result.URL)
		default:
			if result.Parameter != "" {
				output = fmt.Sprintf("[%s] [%s] %s", result.Type, result.Parameter, result.URL)
			} else {
				output = fmt.Sprintf("[%s] %s", result.Type, result.URL)
			}
		}
	}

	return output
}

// Close closes the file and prints summary statistics
func (w *FileWriter) Close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	w.stats.print(w.format, w.verbose)

	if w.file != nil {
		if err := w.file.Close(); err != nil {
			gologger.Error().Msgf("Error closing output file: %s", err)
		} else if w.stats.total > 0 && w.format != FormatRaw {
			gologger.Info().Msgf("Results saved to %s", w.file.Name())
		}
	}
}

// ConsoleWriter writes results to the console only
type ConsoleWriter struct {
	verbose       bool
	format        Format
	mutex         sync.Mutex
	uniqueResults *seenSet
	allowDupes    bool // -id=false
	statsOnly     bool // -so
	stats         counts
}

// NewConsoleWriter creates a new ConsoleWriter
func NewConsoleWriter(verbose bool) *ConsoleWriter {
	return &ConsoleWriter{
		verbose:       verbose,
		format:        FormatURL, // Default format
		uniqueResults: newSeenSet(maxSeenResults),
	}
}

// SetIgnoreDuplicates controls whether repeated results are dropped (default true).
func (w *ConsoleWriter) SetIgnoreDuplicates(ignore bool) {
	w.mutex.Lock()
	w.allowDupes = !ignore
	w.mutex.Unlock()
}

// SetStatsOnly counts results without printing them.
func (w *ConsoleWriter) SetStatsOnly(statsOnly bool) {
	w.mutex.Lock()
	w.statsOnly = statsOnly
	w.mutex.Unlock()
}

// SetFormat sets the output format
func (w *ConsoleWriter) SetFormat(format Format) {
	w.mutex.Lock()
	w.format = format
	w.mutex.Unlock()
}

// Write writes a result to stdout in the configured format. Results go to
// stdout (pipeable, and still shown with -silent); logs stay on stderr.
func (w *ConsoleWriter) Write(result models.FuzzResult) {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	if !w.allowDupes {
		if !w.uniqueResults.add(dedupeKey(result)) {
			return
		}
	}

	w.stats.add(result.Type)
	if w.statsOnly {
		return
	}
	fmt.Println(formatResult(result, w.format))
}

// Close prints summary statistics for the console writer
func (w *ConsoleWriter) Close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	w.stats.print(w.format, w.verbose)
}

// dedupeKey distinguishes results. For query injection (the default) the URL
// already encodes the parameter, so the URL alone is the key; for body, json
// and header injection the URL is shared, so the point, parameter, body,
// header and payload are added. (Header injection keeps the payload only in
// headers, so without it every -v value after the first was dropped.)
func dedupeKey(r models.FuzzResult) string {
	if r.InjectPoint == "" || r.InjectPoint == "query" {
		return r.URL
	}
	return r.URL + "|" + r.InjectPoint + "|" + r.Parameter + "|" + r.Body + "|" + r.InjectHeader + "|" + r.Payload
}

// injectPointOrQuery returns the injection point, defaulting to "query".
func injectPointOrQuery(p string) string {
	if p == "" {
		return "query"
	}
	return p
}

// maxSeenResults caps the duplicate filter. Each entry is an 8-byte hash, so a
// full set is a few tens of MB however long the URLs are.
const maxSeenResults = 2_000_000

// seenSet remembers 64-bit hashes of result keys. When it reaches its cap it
// starts over: a result repeated across that boundary is written again, which
// beats growing without bound on very large runs.
type seenSet struct {
	max  int
	seen map[uint64]struct{}
}

func newSeenSet(max int) *seenSet {
	return &seenSet{max: max, seen: make(map[uint64]struct{})}
}

// add reports whether key is new, recording it. Callers hold the writer lock.
func (s *seenSet) add(key string) bool {
	h := fnv.New64a()
	h.Write([]byte(key))
	sum := h.Sum64()
	if _, ok := s.seen[sum]; ok {
		return false
	}
	if len(s.seen) >= s.max {
		s.seen = make(map[uint64]struct{})
	}
	s.seen[sum] = struct{}{}
	return true
}
