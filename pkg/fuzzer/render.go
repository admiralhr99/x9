package fuzzer

import (
	"crypto/sha256"
	"net/url"
	"strings"

	"github.com/projectdiscovery/gologger"

	"github.com/admiralhr99/x9/internal/utils"
	"github.com/admiralhr99/x9/pkg/browser"
)

// Renderer loads a page in a browser and returns it after its JavaScript ran.
type Renderer interface {
	Render(url string) (*browser.Page, error)
}

// renderPage reads a page with the browser: what the server sent, the page and
// its frames as scripts left them, the scripts, and the URLs they requested.
// It reports false if the page has to be read without the browser.
func (f *Fuzzer) renderPage(pageURL string) (page, bool) {
	release := f.acquire()
	p, err := f.options.Renderer.Render(pageURL)
	release()
	if err != nil {
		gologger.Warning().Msgf("Could not render %s, reading it without JavaScript: %s", pageURL, err)
		return page{}, false
	}
	if p.Status < 200 || p.Status >= 500 {
		return page{}, true
	}

	// Other sites' frames and requests (ads, analytics) say nothing about this one.
	own := func(raw string) bool {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" { // inline and eval code, about:srcdoc
			return true
		}
		at, err := url.Parse(p.URL)
		return err == nil && utils.SameSite(u.Hostname(), at.Hostname())
	}
	docs := []browser.Document{{URL: p.URL, HTML: p.Source}}
	for _, d := range p.Documents {
		if own(d.URL) {
			docs = append(docs, d)
		}
	}
	if len(p.Documents) == 0 {
		gologger.Warning().Msgf("%s kept its tab busy; only the HTML the server sent was read", pageURL)
	}

	if p.Skipped > 0 {
		gologger.Warning().Msgf("%s loads too much JavaScript; %d scripts were not read", pageURL, p.Skipped)
	}

	var site string
	if u, err := url.Parse(pageURL); err == nil {
		site = siteKey(u)
	}
	c := f.collect(pageURL)
	for _, d := range docs {
		c.add(f.extractor.ExtractHiddenParameters(d.HTML, pageURL))
	}
	for _, d := range docs {
		c.add(f.extractor.ExtractParameters(d.HTML, pageURL))
		base := d.URL
		if !strings.HasPrefix(base, "http") {
			base = p.URL
		}
		c.link(d.HTML, base)
	}
	for _, s := range p.Scripts {
		// Many sites serve their code from a domain of its own (fbcdn.net), so
		// only the scripts of well-known services are left out.
		if u, err := url.Parse(s.URL); own(s.URL) || (err == nil && !utils.IsThirdParty(u.Hostname())) {
			// Pages of a site share their scripts; read each one once. Another
			// site needs its own reading: the URLs of other sites are left out.
			sum := sha256.Sum256([]byte(s.Source))
			c.add(f.pages.get("script:"+site+":"+string(sum[:]), func() page {
				sc := f.collect(pageURL)
				sc.add(f.extractor.ExtractScriptParameters(s.Source, pageURL))
				return sc.page
			}).params)
		}
	}
	for _, r := range p.Requests {
		if r != pageURL && own(r) {
			c.add(f.extractor.ExtractQueryParameters(r, pageURL))
		}
	}
	return c.done(), true
}
