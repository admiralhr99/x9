package detector

import (
	"strings"
	"testing"
)

func TestDetectReflection(t *testing.T) {
	detector := New()

	tests := []struct {
		name       string
		body       string
		fuzzValues []string
		want       bool
		wantValue  string
	}{
		{
			name:       "No reflection",
			body:       "<html><body>No reflection here</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       false,
			wantValue:  "",
		},
		{
			name:       "Simple reflection",
			body:       "<html><body>Has <b/voorivexinjected reflection</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       true,
			wantValue:  "<b/voorivexinjected",
		},
		{
			name:       "Double quote reflection",
			body:       "<html><body>Has \"voorivexinjected\" reflection</body></html>",
			fuzzValues: []string{"<b/voorivexinjected", "\"voorivexinjected\""},
			want:       true,
			wantValue:  "\"voorivexinjected\"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotValue := detector.DetectReflection(tt.body, tt.fuzzValues)
			if got != tt.want {
				t.Errorf("DetectReflection() got = %v, want %v", got, tt.want)
			}
			if gotValue != tt.wantValue {
				t.Errorf("DetectReflection() gotValue = %v, want %v", gotValue, tt.wantValue)
			}
		})
	}
}

func TestAnalyzeReflection(t *testing.T) {
	detector := New()

	tests := []struct {
		name       string
		body       string
		fuzzValue  string
		wantType   string
		wantDanger bool
	}{
		{
			name:       "Body reflection (safe)",
			body:       "<html><body>Plain voorivexinjected reflection</body></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "body",
			wantDanger: false,
		},
		{
			name:       "JavaScript reflection (dangerous)",
			body:       "<html><script>var test = 'voorivexinjected';</script></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "javascript",
			wantDanger: true,
		},
		{
			name:       "HTML attribute reflection (dangerous)",
			body:       "<html><body><a href=\"voorivexinjected\">Link</a></body></html>",
			fuzzValue:  "voorivexinjected",
			wantType:   "html_attribute",
			wantDanger: true,
		},
		{
			name:       "HTML tag injection (dangerous)",
			body:       "<html><body><b>voorivexinjected</b></body></html>",
			fuzzValue:  "<b/voorivexinjected",
			wantType:   "html_tag",
			wantDanger: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			context := detector.AnalyzeReflection(tt.body, tt.fuzzValue)
			if context.Type != tt.wantType {
				t.Errorf("AnalyzeReflection() type = %v, want %v", context.Type, tt.wantType)
			}
			if context.IsDangerous != tt.wantDanger {
				t.Errorf("AnalyzeReflection() isDangerous = %v, want %v", context.IsDangerous, tt.wantDanger)
			}
		})
	}
}

// Regression: the detector must work with a custom -v marker, not only the
// built-in one. The quote-context checks used to hard-code "admiralinjected".
// JavaScript context is checked first, so these bodies deliberately avoid a
// `var x = ...` assignment to exercise the quote branches.
func TestCustomMarkerQuoteContexts(t *testing.T) {
	d := New()
	cases := []struct {
		name      string
		body      string
		fuzzValue string
		wantType  string
	}{
		{"double-quote break", `resp = ""mymarker123"";`, `"mymarker123"`, "double_quote"},
		{"single-quote break", `resp = ''mymarker123'';`, `'mymarker123'`, "single_quote"},
		{"js var custom", `<script>var y = 'mymarker123';</script>`, "mymarker123", "javascript"},
		{"html tag custom", `<body><b>mymarker123</b></body>`, "<b/mymarker123", "html_tag"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := d.AnalyzeReflection(c.body, c.fuzzValue)
			if ctx.Type != c.wantType || !ctx.IsDangerous {
				t.Errorf("type=%q dangerous=%v, want type=%q dangerous=true", ctx.Type, ctx.IsDangerous, c.wantType)
			}
		})
	}
}

// Two different bodies that share their first, middle and last 30 bytes (and
// length) collided under the old sampling-based cache key, returning one
// body's analysis for the other. The fnv-based key must keep them distinct.
func TestCacheNoCollision(t *testing.T) {
	d := New()
	head := strings.Repeat("H", 40)
	tail := strings.Repeat("T", 40)
	mid := strings.Repeat("M", 40)
	pad := func(s string, n int) string { return s + strings.Repeat(" ", n-len(s)) }
	xa := pad("<script>var zz='marker';</script>", 100)
	xb := pad("plain marker text here", 100)
	ya := strings.Repeat("a", 100)
	yb := strings.Repeat("a", 100)
	bodyA := head + xa + mid + ya + tail
	bodyB := head + xb + mid + yb + tail
	if len(bodyA) != len(bodyB) {
		t.Fatalf("bodies must be equal length: %d vs %d", len(bodyA), len(bodyB))
	}
	a := d.AnalyzeReflection(bodyA, "marker")
	b := d.AnalyzeReflection(bodyB, "marker")
	if a.Type != "javascript" {
		t.Errorf("bodyA type = %q, want javascript", a.Type)
	}
	if b.Type != "body" {
		t.Errorf("bodyB type = %q, want body (cache collision would return javascript)", b.Type)
	}
}
