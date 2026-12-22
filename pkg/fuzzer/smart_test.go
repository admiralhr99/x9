package fuzzer

import (
	"net/url"
	"testing"
)

// -sm keeps a form field's default value and applies -vs to it, so a server
// that validates the start of the value (lang=en...) still accepts it.
func TestSmartInjectionUsesDefaultValue(t *testing.T) {
	const page = `<input type="hidden" name="lang" value="en"><input name="empty">`
	const mark = "<b/x9mark"
	for _, c := range []struct {
		smart       bool
		vs, gs, ip  string
		chunk       int
		lang, empty string
	}{
		{false, "suffix", "combine", "query", 1, mark, mark},
		{true, "suffix", "combine", "query", 1, "en" + mark, mark},
		{true, "suffix", "add", "query", 1, "en" + mark, mark},
		{true, "suffix", "replace", "query", 1, "en" + mark, mark},
		{true, "prefix", "combine", "query", 1, mark + "en", mark},
		{true, "replace", "combine", "query", 1, mark, mark},
		{true, "suffix", "combine", "query", 5, "en" + mark, mark},
		{true, "suffix", "combine", "body", 1, "en" + mark, mark},
		{true, "suffix", "combine", "body", 5, "en" + mark, mark},
	} {
		base, _ := pageServer(t, map[string]string{"/f": page})
		f, w := newTestFuzzer(t, FuzzOptions{ExtractParams: true, SmartInjection: c.smart, ValueStrategy: c.vs,
			GenerationStrategy: c.gs, InjectPoint: c.ip, ChunkSize: c.chunk})
		if err := f.FuzzURL(base+"/f", nil, false); err != nil {
			t.Fatal(err)
		}
		got := url.Values{}
		for _, r := range w.res {
			raw := r.Body
			if u, err := url.Parse(r.URL); err == nil && c.ip == "query" {
				raw = u.RawQuery
			}
			vals, _ := url.ParseQuery(raw)
			for k, v := range vals {
				got[k] = v
			}
		}
		if got.Get("lang") != c.lang || got.Get("empty") != c.empty {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}
