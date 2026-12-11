package fuzzer

import (
	"net/url"
	"strings"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return u
}

func TestBodyInjection(t *testing.T) {
	u := mustURL(t, "https://t.com/login?lang=en")
	params := []models.ParameterInfo{{Name: "redirect", Type: "external"}}
	got := generateInjectionRequests(u, params, []string{`"<b/mark`}, PointBody, "replace", "")
	if len(got) != 1 {
		t.Fatalf("got %d requests, want 1", len(got))
	}
	r := got[0]
	if r.Method != "POST" {
		t.Errorf("method = %q, want POST", r.Method)
	}
	if r.ContentType != "application/x-www-form-urlencoded" {
		t.Errorf("content-type = %q", r.ContentType)
	}
	if r.URL != "https://t.com/login?lang=en" {
		t.Errorf("URL lost its query: %q", r.URL)
	}
	// Body carries the param, value url-encoded.
	if !strings.HasPrefix(r.Body, "redirect=") || !strings.Contains(r.Body, "%22%3Cb%2Fmark") {
		t.Errorf("body = %q", r.Body)
	}
	if r.InjectPoint != PointBody {
		t.Errorf("inject point = %q", r.InjectPoint)
	}
}

func TestJSONInjection(t *testing.T) {
	u := mustURL(t, "https://t.com/api")
	params := []models.ParameterInfo{{Name: "role", Type: "external"}}
	got := generateInjectionRequests(u, params, []string{`admin"x`}, PointJSON, "replace", "")
	r := got[0]
	if r.Method != "POST" || r.ContentType != "application/json" {
		t.Fatalf("json method/ct wrong: %q %q", r.Method, r.ContentType)
	}
	// Value must be valid JSON-escaped.
	if r.Body != `{"role":"admin\"x"}` {
		t.Errorf("json body = %q", r.Body)
	}
}

func TestHeaderInjection(t *testing.T) {
	u := mustURL(t, "https://t.com/")
	params := []models.ParameterInfo{{Name: "X-Forwarded-Host", Type: "external"}}
	got := generateInjectionRequests(u, params, []string{"evil.com"}, PointHeader, "replace", "")
	r := got[0]
	if r.Method != "GET" {
		t.Errorf("header injection method = %q, want GET", r.Method)
	}
	if r.InjectHeader != "X-Forwarded-Host" || r.ExtraHeaders["X-Forwarded-Host"] != "evil.com" {
		t.Errorf("header not set: %q %v", r.InjectHeader, r.ExtraHeaders)
	}
	if r.Body != "" {
		t.Errorf("header injection should have no body, got %q", r.Body)
	}
}

func TestMethodOverride(t *testing.T) {
	u := mustURL(t, "https://t.com/")
	params := []models.ParameterInfo{{Name: "x", Type: "external"}}
	got := generateInjectionRequests(u, params, []string{"v"}, PointBody, "replace", "PUT")
	if got[0].Method != "PUT" {
		t.Errorf("method override ignored: %q", got[0].Method)
	}
}

func TestValueStrategyInInjection(t *testing.T) {
	u := mustURL(t, "https://t.com/?id=42")
	params := []models.ParameterInfo{{Name: "id", Type: "normal"}}
	got := generateInjectionRequests(u, params, []string{"X"}, PointBody, "suffix", "")
	// Existing query value 42 + payload X.
	if !strings.Contains(got[0].Body, "id=42X") {
		t.Errorf("suffix strategy not applied: %q", got[0].Body)
	}
}

func TestMultipleParamsAndValues(t *testing.T) {
	u := mustURL(t, "https://t.com/")
	params := []models.ParameterInfo{{Name: "a"}, {Name: "b"}}
	got := generateInjectionRequests(u, params, []string{"1", "2"}, PointHeader, "replace", "")
	if len(got) != 4 {
		t.Fatalf("got %d, want 4 (2 params x 2 values)", len(got))
	}
}
