package extractor

import (
	"sort"
	"strings"
	"testing"
	"time"
)

func TestExtractScriptParameters(t *testing.T) {
	for _, c := range []struct{ name, js, want string }{
		{"URL in a string", `fetch("/api/list?page=1&sort=" + s)`, "page sort"},
		{"template literal", "fetch(`/api/item?ref=${r}&lang=en`)", "lang ref"},
		{"full URL", `var u = "https://www.t.example/a?token=1";`, "token"},
		{"query read by name", `const p = new URLSearchParams(location.search); p2 = p; next(params.get("redirect_to"))`, "redirect_to"},
		{"query read inline", `go(new URLSearchParams(window.location.search).get('next'))`, "next"},
		{"url.searchParams", `u.searchParams.set("q", v); u.searchParams.append('tag[]', t)`, "q tag[]"},
		{"HTML in a string", `el.innerHTML = "<input name=\"nick\" type=\"hidden\">"`, "nick"},
		{"React element", `(0,r.jsx)("input",{type:"text",name:"email",id:"e"}),r.jsx("select",{name:'country'})`, "country email"},
		{"Vue element", `h("textarea", { class: "x", name: "bio" })`, "bio"},
		{"object keys are not parameters", `x = {"some.key": "text", "other": 1}`, ""},
		{"name of another element", `r.jsx("div",{name:"nope"}); r.jsx(Input,{name:"nope"})`, ""},
		{"other get calls", `headers.get("accept"); cache.get("k"); $.get("/x"); map.set("y", 1)`, ""},
		{"code between two strings", `"a"===t?(yb||e!="b"):n?e="c":'d'?f='g':0`, ""},
		{"index expression", `"x"in e&&a[e.propertyName]=="y"&&b="z"`, ""},
		{"quotes in regex literals", `s.replace(/"/g,"&quot;").split(/['"/]/);t="/p?after_regex=1";u=a/b;v="/q?after_division=2"/c`, "after_division after_regex"},
		{"comments", "// don't\n/* \"it's */ x='/p?after_comment=1'", "after_comment"},
		{"nested templates", "`/a?x_out=${f(`/b?x_in=${n}`,{a:\"}\"})}&x_end=1`", "x_end x_in x_out"},
		{"escaped quotes", `x="/p\"q\"?yes=1";y='/it\'s?a=1\u0026b=2'`, "a b yes"},
		{"query pieces", `u+="&sort="+s;u+="?dir=" +d;t="a &b=c";v="Tom & x=1"`, "dir sort"},
		{"entities are not parameters", `x="1&nbsp;=2&amp;real=3"`, "real"},
		{"absolute URL of the site", `a="https://api.t.example/v1?own=1"`, "own"},
		{"absolute URL of another site", `a="https://reactjs.org/docs/error-decoder.html?invariant="+e;b="//cdn.other.example?v=1"`, ""},
		{"unterminated string", "x='abc\ny=\"/p?next_line=1\"", "next_line"},
		{"comparison signs", `for(i=0;i<n&&a<b;i++){if(a>b)c("d?e")}`, ""},
		{"CSS selectors", "x=`&[aria-expanded=true]{color:red}`;y='/p?[a=1&ok=2'", "ok"},
		{"core-js feature test", `new URL("b?a=1&b=2&c=3","http://a");new URLSearchParams("a=1&a=2&b=3");z="/p?a=1"`, "a"},
		{"scrambled code", `x="\x07F,&EP=\x16";y="a^b&Oj=1";z="q\\w?Kk=1";ok="/caf\u00e9?fine=1"`, "fine"},
		{"computed names", "x = `<input name=\"${n}\">`; y = '<a href=\"?${k}=1\">'", ""},
	} {
		var got []string
		seen := map[string]bool{}
		for _, p := range NewHTMLExtractor().ExtractScriptParameters(c.js, "http://www.t.example/") {
			if !seen[p.Name] {
				seen[p.Name] = true
				got = append(got, p.Name)
			}
		}
		sort.Strings(got)
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s: got %q, want %q", c.name, g, c.want)
		}
	}
}

// Inline scripts are read the same way.
func TestInlineScriptReadsQuery(t *testing.T) {
	got := extracted(`<script>go(new URLSearchParams(location.search).get("return_url"))</script>`)
	if _, ok := got["return_url"]; !ok {
		t.Errorf("got %v", got)
	}
}

// Unusual or broken input must neither crash nor take long.
func TestScriptScannerIsRobust(t *testing.T) {
	begin := time.Now()
	for _, unit := range []string{"`${", "`", "'", `"\\`, "/", "/[", "/*", "${`", "}", "`${{", "<input name=", "a?b", `"?a=1"`} {
		e := NewHTMLExtractor()
		e.ExtractScriptParameters(unit, "http://t/")
		long := strings.Repeat(unit, 300_000/len(unit))
		e.ExtractScriptParameters(long, "http://t/")
		IndexInTemplate(long, "x9mark")
		IndexInTemplate("<script>"+long, "x9mark")
	}
	if d := time.Since(begin); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestExtractQueryParameters(t *testing.T) {
	ps := NewHTMLExtractor().ExtractQueryParameters("http://t/api?user%5Bid%5D=7&q=a", "http://t/")
	if len(ps) != 2 || ps[0].Name != "user[id]" || ps[0].Value != "7" || ps[1].Name != "q" {
		t.Errorf("got %+v", ps)
	}
}
