package extractor

import (
	"strings"
	"testing"
)

func names(t *testing.T, html string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, p := range NewHTMLExtractor().ExtractHiddenParameters(html, "https://t.com/") {
		if _, dup := out[p.Name]; dup {
			t.Errorf("duplicate hidden param %q", p.Name)
		}
		out[p.Name] = p.Value
	}
	return out
}

func TestExtractHiddenParameters(t *testing.T) {
	html := `<form>
<input type="hidden" name="csrf" value="tok1">
<input name="next" type="hidden" value="/home">
<INPUT TYPE="HIDDEN" NAME="SessionID" VALUE="abc">
<input type='hidden' name='mode'>
<input type="text" name="user">
<input type="hidden" name="csrf" value="tok1">
</form>`
	got := names(t, html)
	want := map[string]string{"csrf": "tok1", "next": "/home", "SessionID": "abc", "mode": ""}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if gv, ok := got[k]; !ok || gv != v {
			t.Errorf("%s: got %q (present=%v), want %q", k, gv, ok, v)
		}
	}
}

func TestUppercaseFormInputIsHidden(t *testing.T) {
	params := NewHTMLExtractor().ExtractParameters(`<INPUT NAME="Token" TYPE="HIDDEN"><input name="q">`, "https://t.com/")
	types := map[string]string{}
	for _, p := range params {
		types[p.Name] = p.Type
	}
	if types["Token"] != "hidden" || types["q"] != "normal" {
		t.Fatalf("types = %v", types)
	}
}

// Regression: `[^>]+name=` also matched data-name=/ng-name=, and being greedy it
// picked the last one, so the real parameter was replaced by an attribute value.
func TestDataNameAttributeIgnored(t *testing.T) {
	html := `<input name="q" data-name="search"><input type="hidden" name="csrf" data-type="x" data-name="tok">` +
		`<select name="sort" data-name="s"></select><textarea name="msg" ng-name="m"></textarea>`
	got := map[string]bool{}
	for _, p := range NewHTMLExtractor().ExtractParameters(html, "https://t.com/") {
		got[p.Name] = true
	}
	for _, want := range []string{"q", "csrf", "sort", "msg"} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, got)
		}
	}
	for _, bad := range []string{"search", "tok", "s", "m"} {
		if got[bad] {
			t.Errorf("data-*/ng-* attribute value %q extracted as a parameter", bad)
		}
	}
	if h := names(t, html); len(h) != 1 {
		t.Errorf("hidden params = %v, want only csrf", h)
	} else if _, ok := h["csrf"]; !ok {
		t.Errorf("hidden params = %v, want only csrf", h)
	}
}

func extracted(html string) map[string]string {
	out := map[string]string{}
	for _, p := range NewHTMLExtractor().ExtractParameters(html, "https://t.com/dir/page") {
		if _, dup := out[p.Name]; !dup {
			out[p.Name] = p.Type + "/" + p.SourceType + "/" + p.Value
		}
	}
	return out
}

func TestExtractParameterSources(t *testing.T) {
	for _, c := range []struct{ name, html, param, want string }{
		{"unquoted attributes", `<input type=text name=bare value=v1>`, "bare", "normal/form/v1"},
		{"unquoted hidden", `<input type=hidden name=h value=v2>`, "h", "hidden/form/v2"},
		{"value before name", `<input value="first" name="q">`, "q", "normal/form/first"},
		{"entity in value", `<input name="q" value="a&amp;b">`, "q", "normal/form/a&b"},
		{"button", `<button name="act" value="save">Go</button>`, "act", "normal/form/save"},
		{"greater-than in attribute", `<input title="a>b" name="q">`, "q", "normal/form/"},
		{"relative link", `<a href="/item?rel=5&amp;cat=2">x</a>`, "rel", "reusable/url/5"},
		{"entity-escaped ampersand", `<a href="/item?rel=5&amp;cat=2">x</a>`, "cat", "reusable/url/2"},
		{"entity-escaped, absolute", `<p>https://t.com/i?one=1&amp;two=2</p>`, "two", "reusable/url/2"},
		{"form action", `<form action="?step=2"></form>`, "step", "reusable/url/2"},
		{"script URL with a value", `<script>fetch("/api?jsq=1&jsr=2")</script>`, "jsr", "reusable/javascript_url/"},
		{"script URL ending in =", `<script>go('/api?jse='+x)</script>`, "jse", "reusable/javascript_url/"},
		{"script object key", `<script>var o={"token_id":"9"}</script>`, "token_id", "reusable/javascript/9"},
		{"input inside a script string", `<script>t='<input name="tpl">'</script>`, "tpl", "normal/form/"},
		{"commented-out input", `<!-- <input type="hidden" name="debug" value="0"> -->`, "debug", "hidden/form/0"},
		{"noscript input", `<noscript><input name="ns"></noscript>`, "ns", "normal/form/"},
	} {
		if got := extracted(c.html)[c.param]; got != c.want {
			t.Errorf("%s: %q = %q, want %q", c.name, c.param, got, c.want)
		}
	}
	if got := extracted(`<input name=""><input type="text"><a href="/plain">x</a>`); len(got) != 0 {
		t.Errorf("nameless fields gave %v", got)
	}
}

func TestExtractLinks(t *testing.T) {
	html := `<a href="next?p=1&amp;q=2#frag">n</a><area href="//t.com/area"><iframe src="/frame"></iframe>
		<form action="/search"></form><form method="POST" action="/save"></form><a href="next?p=1&amp;q=2">dup</a>
		<a href="mailto:x@y.z">m</a><a href="javascript:x()">j</a><a>none</a><script src="/s.js"></script>
		<!-- <a href="/old">old</a> -->`
	got := NewHTMLExtractor().ExtractLinks(html, "https://t.com/dir/page")
	want := []string{"https://t.com/dir/next?p=1&q=2", "https://t.com/area", "https://t.com/frame", "https://t.com/search", "https://t.com/old"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	got = NewHTMLExtractor().ExtractLinks(`<base href="/app/"><a href="x">x</a>`, "https://t.com/dir/page")
	if len(got) != 1 || got[0] != "https://t.com/app/x" {
		t.Errorf("<base> ignored: %v", got)
	}
}
