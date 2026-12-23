package extractor

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/internal/utils"
)

var (
	// searchParams.get("x"), new URLSearchParams(location.search).get("x"), ...
	jsQueryRegex = regexp.MustCompile("(?i)(?:params|URLSearchParams\\([^()]*\\))\\.(?:get|getAll|has|set|append)\\(\\s*[\"'`]([\\w.\\-\\[\\]]+)[\"'`]")
	// jsx("input",{type:"text",name:"x"}), h("select", {name: "x"}), ...
	jsElementRegex = regexp.MustCompile(`["'](?:input|select|textarea)["'],\s*\{[^{}]*?\bname:\s*["']([\w.\-\[\]]+)["']`)
	// A parameter name in a URL or in a piece of one ("&sort=" + s).
	jsNameRegex = regexp.MustCompile(`[?&]([\w.\-%][\w.\-\[\]%]*)=`)
	// Words after which a slash starts a regex and does not divide.
	jsBeforeRegex = regexp.MustCompile(`(?:^|[^\w$.])(?:return|typeof|case|in|of|delete|void|throw|new|else|do)$`)
)

// polyfillStrings are URLs with which core-js, part of most bundles, tests the
// browser's own functions.
var polyfillStrings = map[string]bool{"b?a=1&b=2&c=3": true, "a=1&a=2&b=3": true}

const (
	// placeholder stands for ${...} in template strings. It is not usable as a name.
	placeholder = "{}"
	// maxRegexLiteral bounds the search for the end of a regex literal.
	maxRegexLiteral = 1000
)

// ExtractScriptParameters extracts the parameters that JavaScript puts into
// URLs, reads from the query, or gives to the form fields it creates.
// sourceURL is the page that uses the script. Object keys do not count, unlike
// in ExtractParameters: a bundle has thousands.
func (e *HTMLExtractor) ExtractScriptParameters(js, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	add := func(name, sourceType string) {
		params = append(params, models.ParameterInfo{
			Name: name, Type: "reusable", SourceURL: sourceURL, SourceType: sourceType,
		})
	}
	page, _ := url.Parse(sourceURL)
	texts, _ := scanJS(js)
	for _, s := range texts {
		if strings.Contains(s, "<") {
			els := appendElements(nil, s, false)
			params = append(params, formParams(els, sourceURL)...)
			params = append(params, linkParams(els, sourceURL)...)
			continue
		}
		if !strings.Contains(s, "=") || polyfillStrings[s] || strings.ContainsFunc(s, notInURL) || !ownURL(s, page) {
			continue
		}
		for _, match := range jsNameRegex.FindAllStringSubmatch(unescapeAmp(s), -1) {
			if name, err := url.QueryUnescape(match[1]); err == nil && isUsableName(name) {
				add(name, "javascript_url")
			}
		}
	}
	for _, re := range []*regexp.Regexp{jsQueryRegex, jsElementRegex} {
		for _, match := range re.FindAllStringSubmatch(js, -1) {
			add(match[1], "javascript")
		}
	}
	return params
}

// notInURL reports whether r cannot be part of a URL in a script. Scrambled
// code is full of such strings.
func notInURL(r rune) bool { return r <= ' ' || r == 0x7f || r == '\\' || r == '^' }

// ownURL reports whether s, a URL or a piece of one, does not name another
// site: libraries link to their documentation and to trackers.
func ownURL(s string, page *url.URL) bool {
	_, rest, ok := strings.Cut(s, "//")
	if !ok || page == nil || !(strings.HasPrefix(s, "http") || strings.HasPrefix(s, "//")) {
		return true
	}
	host := rest
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	u := url.URL{Host: host}
	return host == "" || strings.Contains(host, placeholder) || utils.SameSite(u.Hostname(), page.Hostname())
}

// span is the part of a text from one index up to another.
type span struct{ from, to int }

// IndexInTemplate returns the index of the first value in body that starts in
// a JavaScript template literal (`...`, including its ${code}), or -1. body is
// a page, of which only the scripts count, or a script.
func IndexInTemplate(body, value string) int {
	if !strings.Contains(body, "`") {
		return -1
	}
	_, scripts := splitScripts(body)
	if len(scripts) == 0 && !strings.HasPrefix(strings.TrimLeft(body, "\ufeff \t\r\n"), "<") {
		scripts = []span{{0, len(body)}}
	}
	for _, s := range scripts {
		_, templates := scanJS(body[s.from:s.to])
		for _, t := range templates {
			// The value can begin with what ends the literal or the script.
			from, to := s.from+t.from, s.from+t.to
			if i := strings.Index(body[from:min(len(body), to+len(value))], value); i >= 0 {
				return from + i
			}
		}
	}
	return -1
}

// splitScripts separates the text of a page's <script> elements from the rest.
func splitScripts(page string) (markup string, scripts []span) {
	var rest strings.Builder
	z := html.NewTokenizer(strings.NewReader(page))
	inScript := false
	for at := 0; ; at += len(z.Raw()) {
		switch tt := z.Next(); tt {
		case html.ErrorToken:
			return rest.String(), scripts
		case html.TextToken:
			if inScript {
				scripts = append(scripts, span{at, at + len(z.Raw())})
				continue
			}
			rest.Write(z.Raw())
		default:
			rest.Write(z.Raw())
			name, _ := z.TagName()
			inScript = tt == html.StartTagToken && string(name) == "script"
		}
	}
}

// scanJS returns the contents of all string literals and templates in js, and
// where the templates are that are not inside another one. One that does not end
// goes up to the end of js. A regex over the whole code cannot find them: it
// takes the code between two strings for a string.
func scanJS(js string) (out []string, templates []span) {
	start := 0 // of the outermost open template
	// template is a template string that is interrupted by ${ code }.
	type template struct {
		text   strings.Builder
		braces int // open in the code
	}
	var open []*template
	// resume reads template text from i to its end or to the next ${.
	resume := func(i int) int {
		t := open[len(open)-1]
		for i < len(js) {
			switch {
			case js[i] == '\\':
				i += unescape(&t.text, js[i:])
			case js[i] == '`':
				out = append(out, t.text.String())
				if open = open[:len(open)-1]; len(open) == 0 {
					templates = append(templates, span{start, i})
				}
				return i + 1
			case strings.HasPrefix(js[i:], "${"):
				t.text.WriteString(placeholder)
				return i + 2
			default:
				t.text.WriteByte(js[i])
				i++
			}
		}
		return i
	}

	last := 0 // end of the last token that is not a comment
	for i := 0; i < len(js); {
		switch c := js[i]; {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
			continue
		case c == '"' || c == '\'':
			var text strings.Builder
			for i++; i < len(js) && js[i] != c && js[i] != '\n'; {
				if js[i] == '\\' {
					i += unescape(&text, js[i:])
				} else {
					text.WriteByte(js[i])
					i++
				}
			}
			if i < len(js) && js[i] == c {
				out = append(out, text.String())
			}
			i++
		case c == '`':
			if len(open) == 0 {
				start = i + 1
			}
			open = append(open, &template{})
			i = resume(i + 1)
		case c == '{' && len(open) > 0:
			open[len(open)-1].braces++
			i++
		case c == '}' && len(open) > 0:
			if t := open[len(open)-1]; t.braces > 0 {
				t.braces--
				i++
			} else {
				i = resume(i + 1)
			}
		case strings.HasPrefix(js[i:], "//"):
			if end := strings.IndexByte(js[i:], '\n'); end >= 0 {
				i += end
			} else {
				i = len(js)
			}
			continue
		case strings.HasPrefix(js[i:], "/*"):
			if end := strings.Index(js[i+2:], "*/"); end >= 0 {
				i += end + 4
			} else {
				i = len(js)
			}
			continue
		case c == '/' && startsRegex(js[:last]):
			i += regexLength(js[i:])
		default:
			i++
		}
		last = min(i, len(js))
	}
	if len(open) > 0 {
		templates = append(templates, span{start, len(js)})
	}
	return out, templates
}

// startsRegex reports whether a slash after the code before starts a regex.
func startsRegex(before string) bool {
	if before == "" || strings.IndexByte("(,=:[!&|?{;+-*%~^<>", before[len(before)-1]) >= 0 {
		return true
	}
	return jsBeforeRegex.MatchString(before[max(0, len(before)-8):])
}

// regexLength returns the length of the regex literal at the start of js, or 1
// if there is none.
func regexLength(js string) int {
	class := false
	for i := 1; i < min(len(js), maxRegexLiteral); i++ {
		switch js[i] {
		case '\\':
			i++
		case '[':
			class = true
		case ']':
			class = false
		case '/':
			if !class {
				return i + 1
			}
		case '\n':
			return 1
		}
	}
	return 1
}

// unescape writes the character for the escape sequence at the start of js and
// returns the sequence's length.
func unescape(to *strings.Builder, js string) int {
	if len(js) < 2 {
		return 1
	}
	digits := 0
	switch js[1] {
	case 'n', 'r', 't':
		to.WriteByte(' ')
		return 2
	case 'x':
		digits = 2
	case 'u':
		digits = 4
	}
	if digits > 0 && len(js) >= 2+digits {
		if n, err := strconv.ParseUint(js[2:2+digits], 16, 32); err == nil {
			to.WriteRune(rune(n))
			return 2 + digits
		}
	}
	to.WriteByte(js[1])
	return 2
}
