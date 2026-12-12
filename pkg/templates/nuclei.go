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
  description: Detects successful parameter injections reflected in dangerous contexts including client-side rendering
  tags: xss,injection,x9,headless

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
          wait_for_navigation: true
          timeout: 5

      - action: waitload

      # Wait for any asynchronous content to load
      - action: sleep
        args:
          duration: 2

      # Search the fully rendered DOM for reflections. nuclei's "script"
      # action takes a function expression and stores its return value
      # (a string) under "name": "" when nothing is found, otherwise
      # "x9-reflected|<pattern>|<context>".
      - action: script
        name: dom_search
        args:
          code: |
            () => {
              function getReflectionContext(pattern) {
                // Try to determine the context of reflection
                const htmlElements = document.querySelectorAll('*');
                for (const el of htmlElements) {
                  // Check attributes
                  for (const attr of el.attributes) {
                    if (attr.value.includes(pattern)) {
                      return 'html_attribute (' + el.tagName.toLowerCase() + '.' + attr.name + ')';
                    }
                  }

                  // Check text content
                  if (el.textContent.includes(pattern) && el.children.length === 0) {
                    return 'text_node (' + el.tagName.toLowerCase() + ')';
                  }
                }

                // Default to body if specific context not found
                return 'body';
              }

              // Check for reflected values in rendered DOM
              const bodyContent = document.documentElement.innerHTML;
              const patterns = [
                'admiralinjected',
                '<b>admiralinjected</b>',
                '<b/admiralinjected',
                '"admiralinjected"',
                "'admiralinjected'"
              ];

              for (const pattern of patterns) {
                if (bodyContent.includes(pattern)) {
                  return 'x9-reflected|' + pattern + '|' + getReflectionContext(pattern);
                }
              }

              // Check JavaScript context via properties defined in the window object
              const jsVars = Object.keys(window).filter(key => {
                try {
                  const value = window[key];
                  return typeof value === 'string' && value.includes('admiralinjected');
                } catch (e) {
                  return false;
                }
              });

              if (jsVars.length > 0) {
                return 'x9-reflected|admiralinjected|javascript (' + jsVars.join(',') + ')';
              }

              return '';
            }

    matchers:
      - type: word
        name: reflected-in-dom
        part: dom_search
        words:
          - "x9-reflected|"

    extractors:
      - type: regex
        name: reflection-pattern
        part: dom_search
        group: 1
        regex:
          - "x9-reflected\\|([^|]*)\\|"

      - type: regex
        name: reflection-context
        part: dom_search
        group: 1
        regex:
          - "x9-reflected\\|[^|]*\\|(.*)"

# Also check HTTP response directly for cases where headless might miss something
http:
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
      
      # JSON reflection
      - type: regex
        regex:
          - "\"[^\"]*admiralinjected[^\"]*\""
        part: body

    extractors:
      - type: regex
        name: reflected_parameter
        group: 1
        regex:
          - "[?&]([^=&\\s]+=[^&\\s]*admiralinjected[^&\\s]*)"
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

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
          wait_for_navigation: true

      - action: waitload

      # Check whether the browser ended up on our domain. Compare the
      # hostname, not the full URL: the URL still carries the injected
      # https://admiral.com in its query string when no redirect happened.
      - action: script
        name: redirect_check
        args:
          code: |
            () => {
              const host = window.location.hostname;
              if (host === 'admiral.com' || host.endsWith('.admiral.com')) {
                return 'x9-redirected|' + window.location.href;
              }
              return '';
            }

    matchers:
      - type: word
        part: redirect_check
        words:
          - "x9-redirected|"

    extractors:
      - type: regex
        name: redirect_url
        part: redirect_check
        group: 1
        regex:
          - "x9-redirected\\|(.*)"

# Also check standard HTTP methods for redirects
http:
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
        group: 1
        regex:
          - "[?&]([^=&\\s]+=https?%3A%2F%2Fadmiral\\.com[^&\\s]*)"
          - "[?&]([^=&\\s]+=https?://admiral\\.com[^&\\s]*)"
        part: request`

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

http:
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
        group: 1
        regex:
          - "[?&]([^=&\\s]+=https?%3A%2F%2Fadmiral\\.com[^&\\s]*)"
          - "[?&]([^=&\\s]+=https?://admiral\\.com[^&\\s]*)"
        part: request`

	err := os.WriteFile(filename, []byte(template), 0644)
	if err != nil {
		return err
	}

	absPath, _ := filepath.Abs(filename)
	gologger.Info().Msgf("SSRF template generated: %s", absPath)

	return nil
}
