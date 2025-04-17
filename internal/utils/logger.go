package utils

import (
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
)

// Logger extends gologger with additional log levels
type Logger struct {
	// Embed the standard gologger
	*gologger.DefaultLogger
}

// CustomLogger is the global instance of the custom logger
var CustomLogger *Logger

// Initialize the custom logger
func init() {
	CustomLogger = &Logger{
		DefaultLogger: gologger.DefaultLogger,
	}
}

// Success logs a message with success level (using the Info level with a custom prefix)
func (l *Logger) Success() gologger.Logger {
	return &CustomLevel{
		logger:    l.DefaultLogger,
		level:     levels.LevelInfo,
		prefix:    "SUCCESS",
		formatter: formatter.NewCLI(true),
	}
}

// CustomLevel represents a custom logging level
type CustomLevel struct {
	logger    *gologger.DefaultLogger
	level     levels.Level
	prefix    string
	formatter formatter.Formatter
}

// Msg logs a message at the custom level
func (c *CustomLevel) Msg(message string) {
	if c.logger.MaxLevel >= c.level {
		c.formatter.Format(c.prefix, message, nil)
	}
}

// Msgf logs a formatted message at the custom level
func (c *CustomLevel) Msgf(format string, args ...interface{}) {
	if c.logger.MaxLevel >= c.level {
		c.formatter.Format(c.prefix, format, args)
	}
}

// Label adds a label to the log entry
func (c *CustomLevel) Label(key, value string) gologger.Logger {
	return c
}

// Str adds a string label to the log entry
func (c *CustomLevel) Str(key, value string) gologger.Logger {
	return c
}

// EnableCustomLevels initializes custom logging levels
func EnableCustomLevels() {
	// Register any custom levels here if needed
}

// Success is a helper function to log a success message
func Success() gologger.Logger {
	return CustomLogger.Success()
}
