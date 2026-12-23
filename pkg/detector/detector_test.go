package detector

import (
	"os"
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
		{
			name:       "An empty value is in every page",
			body:       "<html><body>anything</body></html>",
			fuzzValues: []string{""},
			want:       false,
			wantValue:  "",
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
	// The first one is not broken, so it is not the sample.
	ctx := d.AnalyzeReflection(`a 'mymarker7' x = ''mymarker7'';`, `'mymarker7'`)
	if ctx.Type != "single_quote" || ctx.Sample != "'mymarker7''" {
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

// Regression: the context regexes used a greedy `.*` around the marker, so on
// minified (single-line) HTML a reflection in plain text was reported as a
// dangerous javascript/html_attribute context just because an unrelated
// `var a="` or `href="` appeared earlier on the line and a quote later.
func TestMinifiedTextReflectionNotDangerous(t *testing.T) {
	d := New()
	bodies := map[string]string{
		"js var before": `<script>var cfg="x";</script><p>You searched for "admiralinjected"</p><a href="/about">About</a>`,
		"attr before":   `<a href="/">Home</a><p>You searched for "admiralinjected"</p><a href="/about">About</a>`,
		"input before":  `<input value="x"><p>for "admiralinjected"</p><a href="/about">About</a>`,
		"js object":     `<script>x={"k":"v"};</script><p>"admiralinjected"</p><a href="/">`,
	}
	d.SetSensitivity(10) // also exercise the event-handler and JS object patterns
	for name, body := range bodies {
		ctx := d.AnalyzeReflection(body, `"admiralinjected"`)
		if ctx.IsDangerous {
			t.Errorf("%s: text reflection flagged dangerous as %q (sample %q)", name, ctx.Type, ctx.Sample)
		}
	}
}

// The bounded patterns must still catch real breakouts on a single line.
func TestMinifiedRealContextsStillDangerous(t *testing.T) {
	d := New()
	cases := []struct{ name, body, fuzz, want string }{
		{"attr breakout", `<a href="/">Home</a><input name="q" value="foo"admiralinjected""><a href="/x">`, `"admiralinjected"`, "html_attribute"},
		{"js string breakout", `<p>hi</p><script>var q="foo"admiralinjected"";</script><a href="/x">`, `"admiralinjected"`, "javascript"},
		{"js string with other quote", `<script>let s="it's <b/zz9";</script>`, "<b/zz9", "javascript"},
		{"attr with other quote", `<img alt="it's 'zz9'">`, "'zz9'", "html_attribute"},
	}
	for _, c := range cases {
		ctx := d.AnalyzeReflection(c.body, c.fuzz)
		if ctx.Type != c.want || !ctx.IsDangerous {
			t.Errorf("%s: type=%q dangerous=%v, want %q", c.name, ctx.Type, ctx.IsDangerous, c.want)
		}
		if !strings.Contains(ctx.Sample, c.fuzz) {
			t.Errorf("%s: sample %q does not show the reflection", c.name, ctx.Sample)
		}
	}
}

func TestParseCustomPatterns(t *testing.T) {
	good := "# comment\n\njson_value: \"[\\w-]+\"\\s*:\\s*\"[^\"]*FUZZ\n data_attr : data-[\\w-]+=\"[^\"]*FUZZ\n"
	p, err := ParseCustomPatterns(strings.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 2 || p["data_attr"] != `data-[\w-]+="[^"]*FUZZ` {
		t.Errorf("patterns = %q", p)
	}
	for name, bad := range map[string]string{
		"no colon":    "json_value FUZZ",
		"no FUZZ":     "x: <div",
		"bad regex":   "x: (FUZZ",
		"space name":  "a b: FUZZ",
		"duplicate":   "x: aFUZZ\nx: bFUZZ",
		"empty regex": "x:   ",
	} {
		if _, err := ParseCustomPatterns(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: %q accepted", name, bad)
		}
	}
}

// Custom patterns mark a reflection the built-in checks call plain body text.
func TestCustomPatternContext(t *testing.T) {
	body := `<p>hi</p><!-- debug q=x9mark -->`
	if ctx := New().AnalyzeReflection(body, "x9mark"); ctx.IsDangerous {
		t.Fatalf("built-in checks already flag the comment: %+v", ctx)
	}

	opts := DefaultDetectorOptions()
	opts.CustomPatterns = map[string]string{
		"html_comment": `<!--[^>]*FUZZ`,
		"z_any":        `FUZZ`, // also matches; html_comment wins by name order
	}
	ctx := NewWithOptions(opts).AnalyzeReflection(body, "x9mark")
	if ctx.Type != "custom:html_comment" || !ctx.IsDangerous || ctx.Sample != "<!-- debug q=x9mark" {
		t.Errorf("ctx = %+v", ctx)
	}

	opts2 := DefaultDetectorOptions()
	opts2.CustomPatterns = map[string]string{"html_comment": `<!--[^>]*FUZZ`}
	opts2.DisabledChecks["html_comment"] = true
	if ctx := NewWithOptions(opts2).AnalyzeReflection(body, "x9mark"); ctx.IsDangerous {
		t.Errorf("-dc html_comment ignored: %+v", ctx)
	}
}

// Regression: a mistyped -dc name disabled nothing and said nothing.
func TestUnknownChecks(t *testing.T) {
	custom := map[string]string{"mine": "x=FUZZ"}
	if got := UnknownChecks([]string{"template_literal", " input_value ", "mine", ""}, custom); len(got) != 0 {
		t.Errorf("valid names reported: %v", got)
	}
	if got := UnknownChecks([]string{"javascript", "templte_literal"}, custom); len(got) != 1 || got[0] != "templte_literal" {
		t.Errorf("got %v", got)
	}
	// Every name in CheckNames must really switch a check off.
	src, err := os.ReadFile("detector.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range CheckNames {
		if !strings.Contains(string(src), `isCheckDisabled("`+name+`")`) {
			t.Errorf("%q is listed but never checked", name)
		}
	}
	if n := strings.Count(string(src), `isCheckDisabled("`); n != len(CheckNames) {
		t.Errorf("%d checks in the detector, %d listed", n, len(CheckNames))
	}
}

// Regression: the sample of an object value (sensitivity 8 and up) was the text
// around the payload, not the match.
func TestObjectValueSample(t *testing.T) {
	d := New()
	d.SetSensitivity(8)
	got := d.AnalyzeReflection(strings.Repeat("a", 200)+`{"name": "x9mark"}`, "x9mark")
	if got.Type != "javascript" || got.Sample != `{"name": "x9mark"` {
		t.Errorf("got %s %q", got.Type, got.Sample)
	}
}

// Regression: any two backticks on the line made a template literal, and one of
// several lines was missed.
func TestTemplateLiteralContext(t *testing.T) {
	const page = "<html><p>Don't</p><script>%s</script><p>it's `</p></html>"
	in := func(js string) string { return strings.Replace(page, "%s", js, 1) }
	for _, c := range []struct{ name, body, value, want string }{
		{"one line", in("x = `a x9mark b`;"), "x9mark", "template_literal"},
		{"nothing else in the literal", in("x = `x9mark`;"), "x9mark", "template_literal"},
		{"several lines", in("x = `a\n x9mark\n b`;"), "x9mark", "template_literal"},
		{"code in a literal", in("x = `a ${f(x9mark)} b`;"), "x9mark", "template_literal"},
		{"literal in a literal", in("x = `a ${f(`b\nx9mark`)}`;"), "x9mark", "template_literal"},
		{"after a literal in a literal", in("x = `a ${f(`b`)}\nx9mark`;"), "x9mark", "template_literal"},
		{"value closes the literal", in("x = `a `x9mark b`;"), "`x9mark", "template_literal"},
		{"value opens code", in("x = `a ${x9mark b`;"), "${x9mark", "template_literal"},
		{"value ends the script", in("x = `a </script>x9mark b`;"), "</script>x9mark", "template_literal"},
		{"second reflection", in("x = 1; // x9mark\ny = `\nx9mark`;"), "x9mark", "template_literal"},
		{"second script", "<script>x = 1</script><SCRIPT type=module>y = `\nx9mark`</SCRIPT>", "x9mark", "template_literal"},
		{"a script as the response", "cb(`a\nx9mark`)", "x9mark", "template_literal"},

		{"between literals on one line", in("x = `a` + x9mark + `b`;"), "x9mark", "body"},
		{"between literals on several lines", in("x = `a`;\ny = x9mark;\nz = `b`;"), "x9mark", "body"},
		{"between scripts", "<script>x = `a`</script><p>x9mark</p><script>y = `b`</script>", "x9mark", "body"},
		{"text of a page", "<p>Unknown column `x9mark` in query</p>", "x9mark", "body"},
		{"text of a page after a line break", "\ufeff\r\n<p>Unknown column `x9mark` in query</p>", "x9mark", "body"},
		{"text before the first tag", "Unknown column `x9mark`<script>x = 1</script>", "x9mark", "body"},
		{"comment", in("// see `x9mark`\n/* `x9mark` */"), "x9mark", "body"},
		{"JSON", `{"error": "Unknown column ` + "`x9mark`" + `"}`, "x9mark", "body"},
	} {
		if got := New().AnalyzeReflection(c.body, c.value); got.Type != c.want || got.IsDangerous != (c.want != "body") {
			t.Errorf("%s: got %q (dangerous: %v), want %q", c.name, got.Type, got.IsDangerous, c.want)
		}
	}
}

// Regression: a sample from the middle of a page had "..." in the place of the
// value. It shows the reflection that made the finding, not an earlier one.
func TestSampleShowsTheValue(t *testing.T) {
	long := strings.Repeat("some text ", 50)
	for _, c := range []struct{ name, body, value, near string }{
		{"text", "<p>" + long + "x9mark" + long + "</p>", "x9mark", "x9mark"},
		{"tag", "<p>" + long + "<b/x9mark" + long + "</p>", "<b/x9mark", "<b/x9mark"},
		{"attribute", `<a title="` + long + `" href="` + long + "x9mark" + long + `">`, "x9mark", "x9mark"},
		{"template literal", "<p>x9mark</p><script>x = `\n" + long + "= x9mark" + long + "`</script>", "x9mark", "= x9mark"},
		{"value longer than a sample", long + strings.Repeat("v", 150) + long, strings.Repeat("v", 150), "vvv...vvv"},
	} {
		got := New().AnalyzeReflection(c.body, c.value).Sample
		if !strings.Contains(got, c.near) || len(got) > 103 {
			t.Errorf("%s: sample %q", c.name, got)
		}
	}
}
