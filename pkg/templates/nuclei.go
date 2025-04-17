package templates

import (
	"os"
	"path/filepath"

	"github.com/projectdiscovery/gologger"
)

// NucleiTemplate represents a template for Nuclei
type NucleiTemplate struct {
	ID          string
	Name        string
	Author      string
	Description string
	Tags        []string
	Severity    string
}

// Generator generates Nuclei templates
type Generator struct{}

// New creates a new template generator
func New() *Generator {
	return &Generator{}
}

// GenerateInjectionTemplate generates a template for detecting parameter injections
func (g *Generator) GenerateInjectionTemplate(filename string) error {
	template := `id: x9-parameter-injection-detection

info:
  name: X9 Parameter Injection Detection
  author: admiral
  severity: medium
  description: Detects successful parameter injections reflected in dangerous contexts
  tags: xss,injection,x9

requests:
  - method: GET
    path:
      - "{{BaseURL}}"
    
    matchers-condition: or
    matchers:
      # HTML tag injection
      - type: word
        words:
          - "<b>admiralinjected</b>"
          - "<b/admiralinjected"
        part: body
        condition: or
      
      # Javascript variable context
      - type: regex
        regex:
          - "var\\s+\\w+\\s*=\\s*['\"].*admiralinjected.*['\"]"
          - "\\w+\\s*=\\s*['\"].*admiralinjected.*['\"]"
        part: body
        condition: or
      
      # HTML attribute context
      - type: regex
        regex:
          - "<\\w+[^>]+\\w+\\s*=\\s*['\"].*admiralinjected.*['\"][^>]*>"
        part: body
      
      # Double quote reflection
      - type: word
        words:
          - "\"admiralinjected\"\""
          - "'admiralinjected''"
        part: body
        condition: or
      
      # Input value reflection
      - type: regex
        regex:
          - "<input[^>]+value\\s*=\\s*['\"].*admiralinjected.*['\"][^>]*>"
        part: body

    extractors:
      - type: regex
        name: reflected_parameter
        regex:
          - "\\?[^=]+=(.*admiralinjected[^&]*)"
        part: request`

	err := os.WriteFile(filename, []byte(template), 0644)
	if err != nil {
		return err
	}

	absPath, _ := filepath.Abs(filename)
	gologger.Info().Msgf("Nuclei template generated: %s", absPath)

	return nil
}

// GenerateOpenRedirectTemplate generates a template for detecting open redirects
func (g *Generator) GenerateOpenRedirectTemplate(filename string) error {
	template := `id: x9-open-redirect-detection

info:
  name: X9 Open Redirect Detection
  author: admiral
  severity: medium
  description: Detects parameters vulnerable to open redirect
  tags: redirect,open-redirect,x9

requests:
  - method: GET
    path:
      - "{{BaseURL}}"
    
    matchers-condition: or
    matchers:
      # Location header redirect
      - type: regex
        part: header
        regex:
          - "(?i)Location: *https?://admiral\\.com.*"
      
      # Meta refresh redirect
      - type: regex
        part: body
        regex:
          - "(?i)<meta\\s+http-equiv=[\"']?refresh[\"']?\\s+content=[\"']?\\d+;\\s*url=https?://admiral\\.com.*"
      
      # JavaScript redirect
      - type: regex
        part: body
        regex:
          - "(?i)window\\.location.*=.*[\"']https?://admiral\\.com.*[\"']"
          - "(?i)location\\.href.*=.*[\"']https?://admiral\\.com.*[\"']"
          - "(?i)location\\.replace\\([\"']https?://admiral\\.com.*[\"']\\)"
        condition: or

    extractors:
      - type: regex
        name: redirect_parameter
        regex:
          - "\\?[^=]+=(https?%3A%2F%2Fadmiral\\.com[^&]*)"
          - "\\?[^=]+=(https?://admiral\\.com[^&]*)"
        part: request
        condition: or`

	err := os.WriteFile(filename, []byte(template), 0644)
	if err != nil {
		return err
	}

	absPath, _ := filepath.Abs(filename)
	gologger.Info().Msgf("Open Redirect template generated: %s", absPath)

	return nil
}

// GenerateSSRFTemplate generates a template for detecting SSRF
func (g *Generator) GenerateSSRFTemplate(filename string) error {
	template := `id: x9-ssrf-detection

info:
  name: X9 SSRF Detection
  author: admiral
  severity: high
  description: Detects parameters vulnerable to SSRF
  tags: ssrf,x9

requests:
  - raw:
      - |
        GET {{BaseURL}} HTTP/1.1
        Host: {{Hostname}}
        Accept: */*
        User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.114 Safari/537.36

    matchers-condition: or
    matchers:
      - type: word
        words:
          - "admiral-ssrf-canary"
        part: body

    extractors:
      - type: regex
        name: ssrf_parameter
        regex:
          - "\\?[^=]+=(https?%3A%2F%2Fadmiral\\.com[^&]*)"
          - "\\?[^=]+=(https?://admiral\\.com[^&]*)"
        part: request
        condition: or`

	err := os.WriteFile(filename, []byte(template), 0644)
	if err != nil {
		return err
	}

	absPath, _ := filepath.Abs(filename)
	gologger.Info().Msgf("SSRF template generated: %s", absPath)

	return nil
}
