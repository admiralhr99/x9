package output

import (
	"encoding/json"
	"fmt"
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
	// FormatURL outputs URLs only
	FormatURL Format = "url"

	// FormatJSON outputs JSON
	FormatJSON Format = "json"

	// FormatNuclei outputs in Nuclei compatible format
	FormatNuclei Format = "nuclei"
)

// FileWriter writes results to a file and/or console
type FileWriter struct {
	file          *os.File
	format        Format
	verbose       bool
	mutex         sync.Mutex
	uniqueResults map[string]bool
	stats         struct {
		dangerous int
		reflected int
		total     int
	}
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
		uniqueResults: make(map[string]bool),
	}, nil
}

// Write writes a result to the file and/or console
func (w *FileWriter) Write(result models.FuzzResult) {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	// Skip duplicates if they have the same URL (can be configured to allow duplicates with different parameters)
	key := result.URL
	if w.uniqueResults[key] {
		return
	}
	w.uniqueResults[key] = true
	w.stats.total++

	var output string

	switch w.format {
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
		default:
			if result.Parameter != "" {
				output = fmt.Sprintf("[%s] [%s] %s", result.Type, result.Parameter, result.URL)
			} else {
				output = fmt.Sprintf("[%s] %s", result.Type, result.URL)
			}
		}
	}

	// Write to console based on result type and verbosity
	switch result.Type {
	case "dangerous":
		w.stats.dangerous++
		if result.StatusCode != 0 {
			gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, Status: %d, URL: %s",
				result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
		} else {
			gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, URL: %s",
				result.Parameter, result.ReflectionType, result.URL)
		}
	case "reflected":
		w.stats.reflected++
		if result.StatusCode != 0 {
			gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, Status: %d, URL: %s",
				result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
		} else {
			gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, URL: %s",
				result.Parameter, result.ReflectionType, result.URL)
		}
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

	// Write to file if specified
	if w.file != nil {
		fmt.Fprintln(w.file, output)
	}
}

// Close closes the file and prints summary statistics
func (w *FileWriter) Close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	// Print summary if not in silent mode
	if w.verbose || w.stats.dangerous > 0 || w.stats.reflected > 0 {
		gologger.Info().Msgf("Output Summary: %d total URLs processed", w.stats.total)

		if w.stats.dangerous > 0 {
			gologger.Info().Msgf("Found %d potentially vulnerable parameters", w.stats.dangerous)
		}

		if w.stats.reflected > 0 {
			gologger.Info().Msgf("Found %d parameters with reflections", w.stats.reflected)
		}
	}

	if w.file != nil {
		if err := w.file.Close(); err != nil {
			gologger.Error().Msgf("Error closing output file: %s", err)
		} else if w.stats.total > 0 {
			gologger.Info().Msgf("Results saved to %s", w.file.Name())
		}
	}
}

// ConsoleWriter writes results to the console only
type ConsoleWriter struct {
	verbose bool
	mutex   sync.Mutex
	stats   struct {
		dangerous int
		reflected int
		total     int
	}
}

// NewConsoleWriter creates a new ConsoleWriter
func NewConsoleWriter(verbose bool) *ConsoleWriter {
	return &ConsoleWriter{
		verbose: verbose,
	}
}

// Write writes a result to the console
func (w *ConsoleWriter) Write(result models.FuzzResult) {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	w.stats.total++

	switch result.Type {
	case "dangerous":
		w.stats.dangerous++
		if result.StatusCode != 0 {
			gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, Status: %d, URL: %s",
				result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
		} else {
			gologger.Warning().Msgf("Type: vulnerable, Param: %s, Context: %s, URL: %s",
				result.Parameter, result.ReflectionType, result.URL)
		}
	case "reflected":
		w.stats.reflected++
		if result.StatusCode != 0 {
			gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, Status: %d, URL: %s",
				result.Parameter, result.ReflectionType, result.StatusCode, result.URL)
		} else {
			gologger.Info().Msgf("Type: reflected, Param: %s, Context: %s, URL: %s",
				result.Parameter, result.ReflectionType, result.URL)
		}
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

// Close prints summary statistics for the console writer
func (w *ConsoleWriter) Close() {
	w.mutex.Lock()
	defer w.mutex.Unlock()

	// Print summary if not in silent mode
	if w.verbose || w.stats.dangerous > 0 || w.stats.reflected > 0 {
		gologger.Info().Msgf("Output Summary: %d total URLs processed", w.stats.total)

		if w.stats.dangerous > 0 {
			gologger.Info().Msgf("Found %d potentially vulnerable parameters", w.stats.dangerous)
		}

		if w.stats.reflected > 0 {
			gologger.Info().Msgf("Found %d parameters with reflections", w.stats.reflected)
		}
	}
}
