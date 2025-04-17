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

	// Skip duplicates
	if w.uniqueResults[result.URL] {
		return
	}
	w.uniqueResults[result.URL] = true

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
			output = fmt.Sprintf("[VULNERABLE] [%s] %s", result.Parameter, result.URL)
		case "reflected":
			output = fmt.Sprintf("[REFLECTED] [%s] %s", result.Parameter, result.URL)
		default:
			output = result.URL
		}
	}

	// Write to console based on result type and verbosity
	switch result.Type {
	case "dangerous":
		gologger.Warning().Str("type", "vulnerable").Str("param", result.Parameter).Str("url", result.URL).Msg("")
	case "reflected":
		gologger.Info().Str("type", "reflected").Str("param", result.Parameter).Str("url", result.URL).Msg("")
	default:
		if w.verbose {
			gologger.Debug().Str("type", result.Type).Str("param", result.Parameter).Str("url", result.URL).Msg("")
		}
	}

	// Write to file if specified
	if w.file != nil {
		fmt.Fprintln(w.file, output)
	}
}

// Close closes the file
func (w *FileWriter) Close() {
	if w.file != nil {
		w.file.Close()
	}
}

// ConsoleWriter writes results to the console only
type ConsoleWriter struct {
	verbose bool
	mutex   sync.Mutex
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

	switch result.Type {
	case "dangerous":
		gologger.Warning().Str("type", "vulnerable").Str("param", result.Parameter).Str("url", result.URL).Msg("")
	case "reflected":
		gologger.Info().Str("type", "reflected").Str("param", result.Parameter).Str("url", result.URL).Msg("")
	default:
		if w.verbose {
			gologger.Debug().Str("type", result.Type).Str("param", result.Parameter).Str("url", result.URL).Msg("")
		}
	}
}

// Close does nothing for ConsoleWriter
func (w *ConsoleWriter) Close() {
	// Nothing to close
}
