package fuzzer

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/admiralhr99/x9/internal/models"
)

// Parameter types. A parameter is classified relative to the page under test:
//
//   - normal:   used by this page: in the URL's own query string, or a form
//     field on this page (-e).
//   - reusable: seen elsewhere on the same site: another input URL's query
//     string, or a page fetched for another URL, or a link/JS key (-e).
//   - hidden:   not visible in normal use: an <input type="hidden"> field, or a
//     wordlist (-p) name never seen anywhere on the site.
const (
	TypeNormal   = "normal"
	TypeReusable = "reusable"
	TypeHidden   = "hidden"
	// TypeExternal is accepted by -pt as an alias for "every -p wordlist
	// parameter" (it used to be the type of all of them).
	TypeExternal = "external"
)

// Source types recorded on ParameterInfo.SourceType.
const (
	sourceWordlist = "wordlist" // from -p
	sourceSite     = "site"     // from another URL of the same site (-reuse)
)

// paramNameRegex keeps names that look like real parameters; junk from passive
// sources (long tokens, encoded garbage) is not worth reusing on every page.
var paramNameRegex = regexp.MustCompile(`^[A-Za-z0-9_\-.\[\]]{1,64}$`)

// siteRegistry records, per site (host[:port]), the parameter names seen on it.
// It drives the hidden/reusable classification and -reuse. Memory grows with
// the number of distinct names per site, not with the number of URLs.
type siteRegistry struct {
	mu    sync.RWMutex
	sites map[string]*siteParams
}

type siteParams struct {
	names []string // first-seen order, so -reuse output is deterministic
	seen  map[string]bool
}

func newSiteRegistry() *siteRegistry {
	return &siteRegistry{sites: make(map[string]*siteParams)}
}

func siteKey(u *url.URL) string { return strings.ToLower(u.Host) }

func (r *siteRegistry) observe(site string, names ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sites[site]
	if s == nil {
		s = &siteParams{seen: make(map[string]bool)}
		r.sites[site] = s
	}
	for _, n := range names {
		if !s.seen[n] && paramNameRegex.MatchString(n) {
			s.seen[n] = true
			s.names = append(s.names, n)
		}
	}
}

func (r *siteRegistry) has(site, name string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.sites[site]
	return s != nil && s.seen[name]
}

// names returns a copy of the site's parameter names in first-seen order.
func (r *siteRegistry) names(site string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s := r.sites[site]
	if s == nil {
		return nil
	}
	return append([]string(nil), s.names...)
}

// queryNames returns the parameter names of a raw query in their original
// order (url.Values loses it), without duplicates.
func queryNames(rawQuery string) []string {
	var names []string
	seen := map[string]bool{}
	for _, pair := range strings.Split(rawQuery, "&") {
		name, _, _ := strings.Cut(pair, "=")
		if n, err := url.QueryUnescape(name); err == nil {
			name = n
		}
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

// buildParamList assembles and classifies the parameters to test on one page:
// the URL's own (in query order), those found by -e, the -p wordlist, then
// with ReuseParams every other name seen on the site. -pt is applied last.
func (f *Fuzzer) buildParamList(page *url.URL, existing map[string][]string, discovered []models.ParameterInfo, wordlist []string) []models.ParameterInfo {
	site := siteKey(page)
	var params []models.ParameterInfo
	inList := make(map[string]bool)
	add := func(p models.ParameterInfo) {
		if !inList[p.Name] {
			inList[p.Name] = true
			params = append(params, p)
		}
	}

	for _, name := range queryNames(page.RawQuery) {
		values, ok := existing[name]
		if !ok {
			continue
		}
		p := models.ParameterInfo{Name: name, Type: TypeNormal, SourceURL: page.String(), SourceType: "query"}
		if len(values) > 0 {
			p.Value = values[0]
		}
		add(p)
	}

	for _, p := range discovered {
		f.registry.observe(site, p.Name)
		// A field of a crawled page (-d) is reusable on this one.
		if p.Type == TypeNormal && !samePage(p.SourceURL, page) {
			p.Type = TypeReusable
		}
		// Only -sm builds on a field's default value; otherwise the payload is
		// sent on its own.
		if !f.options.SmartInjection {
			p.Value = ""
		}
		add(p)
	}

	for _, name := range wordlist {
		typ := TypeHidden
		if f.registry.has(site, name) {
			typ = TypeReusable
		}
		add(models.ParameterInfo{Name: name, Type: typ, SourceURL: "parameters-file", SourceType: sourceWordlist})
	}

	if f.options.ReuseParams {
		for _, name := range f.registry.names(site) {
			add(models.ParameterInfo{Name: name, Type: TypeReusable, SourceURL: page.Scheme + "://" + page.Host, SourceType: sourceSite})
		}
	}

	return filterParamTypes(params, f.options.ParamTypes)
}

// filterParamTypes applies -pt: a comma list of types, "all" (or empty) for
// everything; "external" selects every -p wordlist parameter.
func filterParamTypes(params []models.ParameterInfo, spec string) []models.ParameterInfo {
	want := make(map[string]bool)
	for _, t := range strings.Split(spec, ",") {
		if t = strings.TrimSpace(t); t != "" {
			want[t] = true
		}
	}
	if len(want) == 0 || want["all"] {
		return params
	}
	var kept []models.ParameterInfo
	for _, p := range params {
		if want[p.Type] || (want[TypeExternal] && p.SourceType == sourceWordlist) {
			kept = append(kept, p)
		}
	}
	return kept
}

// samePage reports whether src (a page URL) is the same host and path as page.
func samePage(src string, page *url.URL) bool {
	u, err := url.Parse(src)
	return err == nil && strings.EqualFold(u.Host, page.Host) && u.Path == page.Path
}

// ObserveURL records the parameter names of a target URL for its site. Call it
// for every input URL before fuzzing so parameters can be classified (and,
// with ReuseParams, reused) across the whole list. FuzzURLs does this itself.
func (f *Fuzzer) ObserveURL(urlStr string) {
	u, err := url.Parse(urlStr)
	if err != nil || u.Host == "" {
		return
	}
	f.registry.observe(siteKey(u), queryNames(u.RawQuery)...)
}
