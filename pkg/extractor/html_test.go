package extractor

import (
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
