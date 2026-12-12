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
