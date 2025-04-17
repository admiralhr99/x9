package detector

import (
	"regexp"
	"strings"

	"github.com/admiralhr99/x9/internal/models"
)

// Detector detects reflections and vulnerabilities in HTTP responses
type Detector struct {
	// Add any configuration options here
}

// New creates a new Detector
func New() *Detector {
	return &Detector{}
}

// DetectReflection checks if any of the fuzz values are reflected in the response
func (d *Detector) DetectReflection(body string, fuzzValues []string) (bool, string) {
	for _, fuzzValue := range fuzzValues {
		if strings.Contains(body, fuzzValue) {
			return true, fuzzValue
		}
	}
	return false, ""
}

// AnalyzeReflection analyzes where and how a value is reflected
func (d *Detector) AnalyzeReflection(body, fuzzValue string) models.ReflectionContext {
	// Initialize the reflection context
	context := models.ReflectionContext{
		Type:        "body",
		IsDangerous: false,
	}

	// Check various contexts where the reflection could be dangerous
	if d.isInJavaScriptContext(body, fuzzValue) {
		context.Type = "javascript"
		context.IsDangerous = true
		context.Location = "JavaScript variable or string"

		// Extract a sample of the reflection
		jsRegex := regexp.MustCompile(`(var\s+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"])`)
		matches := jsRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	if d.isInHTMLAttributeContext(body, fuzzValue) {
		context.Type = "html_attribute"
		context.IsDangerous = true
		context.Location = "HTML attribute value"

		// Extract a sample
		attrRegex := regexp.MustCompile(`(<\w+[^>]+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>)`)
		matches := attrRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	if d.isInHTMLTagContext(body, fuzzValue) {
		context.Type = "html_tag"
		context.IsDangerous = true
		context.Location = "HTML tag content"

		if strings.Contains(fuzzValue, "<b/") {
			tagValue := strings.TrimPrefix(fuzzValue, "<b/")
			tagRegex := regexp.MustCompile(`(<b>` + regexp.QuoteMeta(tagValue) + `</b>)`)
			matches := tagRegex.FindStringSubmatch(body)
			if len(matches) > 0 {
				context.Sample = matches[0]
			}
		}

		return context
	}

	if d.isInDoubleQuoteContext(body, fuzzValue) {
		context.Type = "double_quote"
		context.IsDangerous = true
		context.Location = "Broken string quotes"

		doubleQuoteRegex := regexp.MustCompile(`(["']admiralinjected["']{2})`)
		matches := doubleQuoteRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	if d.isInSingleQuoteContext(body, fuzzValue) {
		context.Type = "single_quote"
		context.IsDangerous = true
		context.Location = "Broken string quotes"

		singleQuoteRegex := regexp.MustCompile(`(['"]admiralinjected['"]')`)
		matches := singleQuoteRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	if d.isInTemplateLiteralContext(body, fuzzValue) {
		context.Type = "template_literal"
		context.IsDangerous = true
		context.Location = "JavaScript template literal"

		templateRegex := regexp.MustCompile("(`.*" + regexp.QuoteMeta(fuzzValue) + ".*`)")
		matches := templateRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	if d.isInInputValueContext(body, fuzzValue) {
		context.Type = "input_value"
		context.IsDangerous = true
		context.Location = "Input value attribute"

		inputRegex := regexp.MustCompile(`(<input[^>]+value\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>)`)
		matches := inputRegex.FindStringSubmatch(body)
		if len(matches) > 0 {
			context.Sample = matches[0]
		}

		return context
	}

	// Default case - reflection exists but is not in a dangerous context
	bodyRegex := regexp.MustCompile(`(.{0,20}` + regexp.QuoteMeta(fuzzValue) + `.{0,20})`)
	matches := bodyRegex.FindStringSubmatch(body)
	if len(matches) > 0 {
		context.Sample = strings.TrimSpace(matches[0])
	}

	return context
}

// Helper methods to check different contexts

func (d *Detector) isInJavaScriptContext(body, fuzzValue string) bool {
	jsVarPattern := `var\s+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"]`
	jsVarRegex := regexp.MustCompile(jsVarPattern)
	return jsVarRegex.MatchString(body)
}

func (d *Detector) isInHTMLAttributeContext(body, fuzzValue string) bool {
	attrPattern := `<\w+[^>]+\w+\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
	attrRegex := regexp.MustCompile(attrPattern)
	return attrRegex.MatchString(body)
}

func (d *Detector) isInHTMLTagContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, "<b/") {
		tagPattern := `<b>` + strings.TrimPrefix(fuzzValue, "<b/") + `</b>`
		return strings.Contains(body, tagPattern)
	}
	return false
}

func (d *Detector) isInDoubleQuoteContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, `"admiralinjected"`) {
		pattern := `["']admiralinjected["']{2}`
		doubleQuoteRegex := regexp.MustCompile(pattern)
		return doubleQuoteRegex.MatchString(body)
	}
	return false
}

func (d *Detector) isInSingleQuoteContext(body, fuzzValue string) bool {
	if strings.Contains(fuzzValue, `'admiralinjected'`) {
		pattern := `['"]admiralinjected['"]'`
		singleQuoteRegex := regexp.MustCompile(pattern)
		return singleQuoteRegex.MatchString(body)
	}
	return false
}

func (d *Detector) isInTemplateLiteralContext(body, fuzzValue string) bool {
	pattern := "`.*" + regexp.QuoteMeta(fuzzValue) + ".*`"
	templateRegex := regexp.MustCompile(pattern)
	return templateRegex.MatchString(body)
}

func (d *Detector) isInInputValueContext(body, fuzzValue string) bool {
	pattern := `<input[^>]+value\s*=\s*['"].*` + regexp.QuoteMeta(fuzzValue) + `.*['"][^>]*>`
	inputRegex := regexp.MustCompile(pattern)
	return inputRegex.MatchString(body)
}
