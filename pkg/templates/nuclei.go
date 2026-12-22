package templates

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/admiralhr99/x9/pkg/detector"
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

// SplitValues separates -v values into reflection payloads and the host of
// the first URL-shaped value (an open-redirect target), if any.
func SplitValues(values []string) (payloads []string, redirectHost string) {
	for _, v := range values {
		if strings.Contains(v, "://") {
			if u, err := url.Parse(v); err == nil {
				if host := strings.ToLower(u.Hostname()); hostRegex.MatchString(host) {
					if redirectHost == "" {
						redirectHost = host
					}
					continue
				}
			}
		}
		payloads = append(payloads, v)
	}
	return payloads, redirectHost
}

// DefaultRedirectHost is used when no -v value is a URL. example.com is
// reserved (RFC 2606), so the template never points at a real third party.
const DefaultRedirectHost = "example.com"

var (
	hostRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	wordRun   = regexp.MustCompile(`\w+`)
)

// markers returns the core word of each payload (its longest run of word
// characters, lowercased as the HTML parser lowercases attribute names), so
// <b/admiralinjected and "admiralinjected" both give admiralinjected.
func markers(payloads []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range payloads {
		best := ""
		for _, w := range wordRun.FindAllString(p, -1) {
			if len(w) > len(best) {
				best = w
			}
		}
		best = strings.ToLower(best)
		if len(best) >= 3 && !seen[best] {
			seen[best] = true
			out = append(out, best)
		}
	}
	return out
}

// yamlQuote writes s as a single-quoted YAML scalar (only ' needs escaping).
func yamlQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// InjectionTemplate builds the reflection template for the given payloads
// (the -v values). The HTTP matchers are the detector's own context regexes,
// so Nuclei confirms the same hits x9 reports; the headless check looks for
// what a payload that broke out of its context leaves in the rendered DOM:
// an element or attribute named after the marker.
func InjectionTemplate(payloads []string) (string, error) {
	marks := markers(payloads)
	if len(marks) == 0 {
		return "", fmt.Errorf("no payload with a marker word (3+ letters/digits) in -v")
	}
	marksJSON, _ := json.Marshal(marks) // []string always marshals

	var tagWords, jsRegex, attrRegex []string
	for _, p := range payloads {
		if strings.HasPrefix(p, "<") {
			tagWords = append(tagWords, p)
		}
		jsRegex = append(jsRegex, detector.JSStringContextRegex(p))
		attrRegex = append(attrRegex, detector.HTMLAttrContextRegex(p))
	}
	list := func(items []string, indent string) string {
		var b strings.Builder
		for _, it := range items {
			b.WriteString(indent + "- " + yamlQuote(it) + "\n")
		}
		return b.String()
	}

	var b strings.Builder
	fmt.Fprintf(&b, `id: x9-parameter-injection-detection

info:
  name: X9 Parameter Injection Detection
  author: admiral
  severity: medium
  description: Detects x9 payloads (%s) reflected unencoded into an HTML tag, attribute or JavaScript string, in the response or the rendered DOM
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

      # A payload that broke out of its context (<b/MARKER, or a quote that
      # closed an attribute) leaves an element or attribute named after the
      # marker. An encoded reflection leaves neither. The script returns ""
      # or "x9-reflected|<marker>|<context>".
      - action: script
        name: dom_search
        args:
          code: |
            () => {
              const markers = %s;
              for (const el of document.querySelectorAll('*')) {
                const tag = el.tagName.toLowerCase();
                for (const m of markers) {
                  if (tag.includes(m)) {
                    return 'x9-reflected|' + m + '|element (' + tag + ')';
                  }
                  for (const a of el.attributes) {
                    if (a.name.includes(m)) {
                      return 'x9-reflected|' + m + '|attribute name (' + tag + ')';
                    }
                  }
                }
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
        name: reflection-marker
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

# The raw response, checked with the same context regexes as x9's detector.
http:
  - method: GET
    path:
      - "{{BaseURL}}"

    matchers-condition: or
    matchers:
`, strings.Join(payloads, " "), marksJSON)

	if len(tagWords) > 0 {
		b.WriteString("      - type: word\n        name: html-tag\n        part: body\n        words:\n")
		b.WriteString(list(tagWords, "          "))
		b.WriteString("\n")
	}
	b.WriteString("      - type: regex\n        name: javascript-string\n        part: body\n        regex:\n")
	b.WriteString(list(jsRegex, "          "))
	b.WriteString("\n      - type: regex\n        name: html-attribute\n        part: body\n        regex:\n")
	b.WriteString(list(attrRegex, "          "))
	return b.String(), nil
}

// GenerateInjectionTemplate writes InjectionTemplate(payloads) to filename.
func (g *Generator) GenerateInjectionTemplate(filename string, payloads []string) error {
	tmpl, err := InjectionTemplate(payloads)
	if err != nil {
		return err
	}
	return writeTemplate(filename, tmpl, "Nuclei template")
}

// OpenRedirectTemplate builds the open-redirect template for host: the
// domain given to x9 as a -v value, which a vulnerable parameter sends the
// browser to.
func OpenRedirectTemplate(host string) (string, error) {
	host = strings.ToLower(host)
	if !hostRegex.MatchString(host) {
		return "", fmt.Errorf("invalid redirect host %q", host)
	}
	re := regexp.QuoteMeta(host)
	return fmt.Sprintf(`id: x9-open-redirect-detection

info:
  name: X9 Open Redirect Detection
  author: admiral
  severity: medium
  description: Detects parameters that redirect to %[1]s (the URL given to x9 with -v)
  tags: redirect,open-redirect,x9

headless:
  - steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
          wait_for_navigation: true

      - action: waitload

      # Check whether the browser ended up on the target domain. Compare the
      # hostname, not the full URL: the URL still carries the injected
      # https://%[1]s in its query string when no redirect happened.
      - action: script
        name: redirect_check
        args:
          code: |
            () => {
              const host = window.location.hostname;
              if (host === '%[1]s' || host.endsWith('.%[1]s')) {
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

# Also check the raw response for a redirect, without following it
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    redirects: false

    matchers-condition: or
    matchers:
      # Location header redirect
      - type: regex
        part: header
        regex:
          - %[2]s

      # Meta refresh redirect
      - type: regex
        part: body
        regex:
          - %[3]s

      # JavaScript redirect
      - type: regex
        part: body
        regex:
          - %[4]s
`, host,
		yamlQuote(`(?im)^location:\s*(?:https?:)?//(?:[\w-]+\.)*`+re+`(?:[:/?#]|\s*$)`),
		yamlQuote(`(?i)<meta[^>]+http-equiv=["']?refresh["']?[^>]+url=["']?(?:https?:)?//(?:[\w-]+\.)*`+re+`(?:[:/?#"'\s>]|$)`),
		yamlQuote(`(?i)(?:window\.|document\.)?location(?:\.href)?\s*=\s*["'](?:https?:)?//(?:[\w-]+\.)*`+re+`(?:[:/?#"'])`),
	), nil
}

// GenerateOpenRedirectTemplate writes OpenRedirectTemplate(host) to filename.
func (g *Generator) GenerateOpenRedirectTemplate(filename, host string) error {
	tmpl, err := OpenRedirectTemplate(host)
	if err != nil {
		return err
	}
	return writeTemplate(filename, tmpl, "Open Redirect template")
}

func writeTemplate(filename, content, what string) error {
	if err := os.WriteFile(filename, []byte(content), 0644); err != nil {
		return err
	}
	absPath, _ := filepath.Abs(filename)
	gologger.Info().Msgf("%s generated: %s", what, absPath)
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
