package extractor

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

func pageNames(html string) string {
	seen := map[string]bool{}
	var out []string
	for _, p := range NewHTMLExtractor().ExtractParameters(html, "https://t.example/") {
		if !seen[p.Name] {
			seen[p.Name] = true
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

// Pages of single-page applications carry their data (translations, feature
// flags, module lists) as JSON with thousands of keys.
func TestEmbeddedDataIsNotParameters(t *testing.T) {
	var data strings.Builder
	for i := range 101 {
		fmt.Fprintf(&data, `"label_%d":"text",`, i)
	}
	page := `<script type="application/json">{` + data.String() + `"link":"/p?in_data=1"}</script>
<script>var cfg = {"userId": 5, "sortOrder": "asc"}</script>`
	if got := pageNames(page); got != "in_data sortOrder userId" {
		t.Errorf("got %q", got)
	}
}

func TestNumbersAndIDsAreNotParameters(t *testing.T) {
	long := strings.Repeat("Account_passkeys_", 3)
	page := `<script>m = {"0": "a", "17": "b", "7449693274664730630": "c", "0EqsmfZ": "d", "` + long + `": "e", "page_size": 5}</script>`
	if got := pageNames(page); got != "page_size" {
		t.Errorf("got %q", got)
	}
}

// Content management systems put JSON into attributes, with escaped quotes.
func TestEscapedJSONInAttributes(t *testing.T) {
	for page, want := range map[string]string{
		`<a data-cta="{&quot;link&quot;:&quot;https://t.example/x?real=1&quot;,&quot;target&quot;:&quot;_self&quot;,&quot;a&quot;:&quot;b=c&quot;}">`: "real",
		`<a data-m="{&#34;u&#34;:&#34;referral:https://m.t.example/?gnav=x&#34;,&#34;v&#34;:1}">`:                                                     "gnav",
		`<a data-m='{&#x27;u&#x27;:&#x27;/list?page=2&amp;size=5&#x27;}'>`:                                                                            "page size",
		`<a data-m="{&quot;u&quot;:&quot;https://t.example/?intcmp\u003dhp\u0026cat\u003dsuv&quot;}">`:                                                "cat intcmp",
		`<a data-m="/x??twice=1">`:                  "twice",
		`<p>https://t.example/?a=1&unknown;b=2</p>`: "a",
	} {
		if got := pageNames(page); got != want {
			t.Errorf("%s: got %q, want %q", page, got, want)
		}
	}
}
