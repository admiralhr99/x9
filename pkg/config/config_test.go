package config

import (
	"testing"

	"github.com/projectdiscovery/gologger/levels"
)

// Regression: the default level hid warnings, so "Potential vulnerabilities
// found: N" was missing from the summary exactly when N was above zero.
func TestDefaultLogLevelShowsWarnings(t *testing.T) {
	if DefaultLogLevel < levels.LevelWarning {
		t.Errorf("default level %s hides warnings", DefaultLogLevel)
	}
	if DefaultLogLevel >= levels.LevelDebug {
		t.Errorf("default level %s shows debug output", DefaultLogLevel)
	}
}
