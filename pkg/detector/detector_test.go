package detector

import (
	"strconv"
	"strings"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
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

// Regression: a raw `<b/marker` reflection (what an HTTP response actually
// contains when '<' is not encoded) must be flagged as an HTML tag injection.
func TestRawTagReflectionIsDangerous(t *testing.T) {
	d := New()
	body := `<html><body><p>Results for <b/admiralinjected</p></body></html>`
	ctx := d.AnalyzeReflection(body, "<b/admiralinjected")
	if ctx.Type != "html_tag" || !ctx.IsDangerous {
		t.Fatalf("type=%q dangerous=%v, want html_tag/true", ctx.Type, ctx.IsDangerous)
	}
	if !strings.Contains(ctx.Sample, "<b/admiralinjected") {
		t.Errorf("sample %q does not show the reflection", ctx.Sample)
	}
	// Encoded reflection stays a plain (non-dangerous) body reflection.
	enc := d.AnalyzeReflection(`<p>Results for &lt;b/admiralinjected admiralinjected</p>`, "admiralinjected")
	if enc.IsDangerous {
		t.Errorf("encoded reflection flagged dangerous: %+v", enc)
	}
}

// Regression: a reflection at offset 0 used to produce an empty sample.
func TestSampleAtStartOfBody(t *testing.T) {
	d := New()
	ctx := d.AnalyzeReflection("mymarker plain text", "mymarker")
	if ctx.Sample == "" {
		t.Fatal("empty sample for reflection at index 0")
	}
}

// Regression: quote-break samples used a hard-coded marker.
func TestQuoteSampleCustomMarker(t *testing.T) {
	d := New()
	ctx := d.AnalyzeReflection(`resp = ""mymarker123"";`, `"mymarker123"`)
	if ctx.Type != "double_quote" || !strings.Contains(ctx.Sample, "mymarker123") {
		t.Fatalf("type=%q sample=%q", ctx.Type, ctx.Sample)
	}
}

// The fuzzer shares one Detector across workers; run with -race.
func TestAnalyzeReflectionConcurrent(t *testing.T) {
	d := New()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 50; j++ {
				d.AnalyzeReflection(strings.Repeat("x", i*j)+"<b/m", "<b/m")
			}
		}(i)
	}
	for i := 0; i < 8; i++ {
		<-done
	}
}

// Single-quote samples come from the same pattern the context check uses.
func TestSingleQuoteSample(t *testing.T) {
	d := New()
	ctx := d.AnalyzeReflection(`x = ''mymarker7'';`, `'mymarker7'`)
	if ctx.Type != "single_quote" || !strings.Contains(ctx.Sample, "mymarker7") {
		t.Fatalf("type=%q sample=%q", ctx.Type, ctx.Sample)
	}
}

func TestJSContextLetConst(t *testing.T) {
	d := New()
	for _, kw := range []string{"var", "let", "const"} {
		ctx := d.AnalyzeReflection(`<script>`+kw+` q = "<b/zz9";</script>`, "<b/zz9")
		if ctx.Type != "javascript" || !ctx.IsDangerous || ctx.Sample == "" {
			t.Errorf("%s: type=%q dangerous=%v sample=%q", kw, ctx.Type, ctx.IsDangerous, ctx.Sample)
		}
	}
}

func TestReflectionCacheBounded(t *testing.T) {
	d := New()
	for i := 0; i < maxReflectionCacheSize; i++ {
		d.reflectionCache[strconv.Itoa(i)] = models.ReflectionContext{}
	}
	d.AnalyzeReflection("body <b/m", "<b/m")
	if n := len(d.reflectionCache); n > maxReflectionCacheSize {
		t.Fatalf("cache size %d exceeds cap %d", n, maxReflectionCacheSize)
	}
}

func TestCustomPatternInvalidRegexNoPanic(t *testing.T) {
	d := New()
	d.options.CustomPatterns = map[string]string{"bad": `(FUZZ`, "good": `id=FUZZ`}
	ok, name, _ := d.CheckCustomPatterns("id=m1", "m1")
	if !ok || name != "good" {
		t.Fatalf("ok=%v name=%q", ok, name)
	}
}
