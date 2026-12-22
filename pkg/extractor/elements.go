package extractor

import (
	"net/url"
	"strings"

	"golang.org/x/net/html"

	"github.com/admiralhr99/x9/internal/models"
)

// element is a start tag that can carry parameters or lead to another page.
type element struct {
	tag   string
	attrs map[string]string
}

var wantedTags = map[string]bool{
	"input": true, "select": true, "textarea": true, "button": true,
	"a": true, "area": true, "iframe": true, "frame": true, "form": true, "base": true,
}

// jsUnescaper undoes the escaping of HTML inside JavaScript strings.
var jsUnescaper = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\/`, `/`)

// elements returns the wanted start tags of a page in document order,
// including those in comments, <noscript> and HTML built by scripts:
// commented-out and script-generated fields are often still accepted.
func elements(page string) []element { return appendElements(nil, page, true) }

func appendElements(out []element, src string, nested bool) []element {
	z := html.NewTokenizer(strings.NewReader(src))
	for {
		switch z.Next() {
		case html.ErrorToken: // end of input
			return out
		case html.TextToken, html.CommentToken:
			raw := strings.TrimPrefix(string(z.Raw()), "<!--")
			if nested && strings.Contains(raw, "<") {
				out = appendElements(out, jsUnescaper.Replace(raw), false)
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			name, more := z.TagName()
			el := element{tag: string(name)}
			if !wantedTags[el.tag] {
				continue
			}
			el.attrs = make(map[string]string)
			for more {
				var k, v []byte
				k, v, more = z.TagAttr()
				if _, dup := el.attrs[string(k)]; !dup { // browsers keep the first
					el.attrs[string(k)] = strings.TrimSpace(string(v))
				}
			}
			out = append(out, el)
		}
	}
}

// formParams returns the named form fields.
func formParams(els []element, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	for _, el := range els {
		switch el.tag {
		case "input", "select", "textarea", "button":
		default:
			continue
		}
		if !isUsableName(el.attrs["name"]) {
			continue
		}
		p := models.ParameterInfo{
			Name:       el.attrs["name"],
			Type:       "normal",
			SourceURL:  sourceURL,
			SourceType: "form",
			Value:      el.attrs["value"],
		}
		if el.tag == "input" && strings.EqualFold(el.attrs["type"], "hidden") {
			p.Type = "hidden"
		}
		params = append(params, p)
	}
	return params
}

// target returns the URL an element leads to, or "" if it has none.
func (el element) target() string {
	switch el.tag {
	case "a", "area":
		return el.attrs["href"]
	case "iframe", "frame":
		return el.attrs["src"]
	case "form":
		return el.attrs["action"]
	}
	return ""
}

// linkParams returns the query parameters of links, frames and form actions.
func linkParams(els []element, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	for _, el := range els {
		u, err := url.Parse(el.target())
		if err != nil || (u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https") {
			continue // mailto:, javascript:, ...
		}
		params = append(params, queryParams(u.RawQuery, sourceURL)...)
	}
	return params
}

// queryParams returns a query's parameters in their original order.
func queryParams(rawQuery, sourceURL string) []models.ParameterInfo {
	var params []models.ParameterInfo
	for _, pair := range strings.Split(rawQuery, "&") {
		k, v, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(k)
		if err != nil || !isUsableName(name) {
			continue
		}
		value, err := url.QueryUnescape(v)
		if err != nil {
			value = ""
		}
		params = append(params, models.ParameterInfo{
			Name:       name,
			Type:       "reusable", // Parameters in URLs are typically reusable
			SourceURL:  sourceURL,
			SourceType: "url",
			Value:      value,
		})
	}
	return params
}

// ExtractLinks returns the absolute http(s) URLs a page leads to with a GET:
// links, frames and GET form actions, without fragments or duplicates.
func (e *HTMLExtractor) ExtractLinks(page, pageURL string) []string {
	base, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	els := elements(page)
	for _, el := range els {
		if href, ok := el.attrs["href"]; ok && el.tag == "base" {
			if u, err := base.Parse(href); err == nil {
				base = u
			}
			break
		}
	}

	var links []string
	seen := make(map[string]bool)
	for _, el := range els {
		t := el.target()
		// Quotes, braces and spaces mean a template or string concatenation.
		if t == "" || strings.ContainsAny(t, "'\"<>{} \t\n") {
			continue
		}
		if m := el.attrs["method"]; el.tag == "form" && m != "" && !strings.EqualFold(m, "get") {
			continue
		}
		u, err := base.Parse(t)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		u.Fragment, u.RawFragment = "", ""
		if s := u.String(); !seen[s] {
			seen[s] = true
			links = append(links, s)
		}
	}
	return links
}

// isUsableName rejects empty names and leftovers of script-built HTML, such as
// ${name} and {{name}}, and of entities.
func isUsableName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "'\"<>\\{}`;")
}

// unescapeAmp decodes &amp; in a URL cut out of HTML source. Decoding every
// entity would break names like &copy= that only look like one.
func unescapeAmp(s string) string { return strings.ReplaceAll(s, "&amp;", "&") }
