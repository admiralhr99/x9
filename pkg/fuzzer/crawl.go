package fuzzer

import (
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/internal/utils"
	"github.com/admiralhr99/x9/pkg/input"
)

const (
	// maxCrawlPages caps the linked pages read for one input URL (-d), so an
	// endless site (calendars, generated paths) can't keep the crawl going.
	maxCrawlPages = 100
	// maxCachedPages bounds the page cache's memory on large inputs.
	maxCachedPages = 20000
)

// unsafeLinkRegex matches links the crawler must not follow: a GET may log the
// session out or change data, and -C can make it an authenticated one.
var unsafeLinkRegex = regexp.MustCompile(`(?i)(log|sign)[-_ ]?(out|off)|delete|remove|destroy|unsubscribe|deactivate|cancel`)

// page is what -e learned from one page.
type page struct {
	params  []models.ParameterInfo
	links   []string
	offsite bool // the request was redirected to another host
}

// pageCache holds fetched pages by endpoint (host, path and parameter names),
// so workers and crawls that meet the same page request it once.
type pageCache struct {
	mu      sync.Mutex
	entries map[string]*pageEntry
}

type pageEntry struct {
	once sync.Once
	page page
}

func newPageCache() *pageCache { return &pageCache{entries: make(map[string]*pageEntry)} }

func (c *pageCache) get(key string, fetch func() page) page {
	c.mu.Lock()
	e := c.entries[key]
	if e == nil {
		if len(c.entries) >= maxCachedPages {
			c.entries = make(map[string]*pageEntry)
		}
		e = &pageEntry{}
		c.entries[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.page = fetch() })
	return e.page
}

// discover returns the parameters found on a page and, with CrawlDepth above
// 1, on the pages it links to on the same host. Crawled pages only contribute
// parameter names; they are not tested themselves. The caller must not hold a
// request slot.
func (f *Fuzzer) discover(start *url.URL) []models.ParameterInfo {
	var params []models.ParameterInfo
	known := make(map[string]bool)
	seen := map[string]bool{input.EndpointKey(start.String()): true}
	crawled := 0
	level := []string{start.String()}

	for depth := 1; len(level) > 0; depth++ {
		var next []string
		for _, pg := range f.readPages(level) {
			if pg.offsite && depth > 1 {
				continue
			}
			for _, p := range pg.params {
				if !known[p.Name] {
					known[p.Name] = true
					params = append(params, p)
				}
			}
			if depth >= f.options.CrawlDepth {
				continue
			}
			for _, link := range pg.links {
				key := input.EndpointKey(link)
				if seen[key] || !crawlable(start, link) {
					continue
				}
				if crawled == maxCrawlPages {
					break
				}
				seen[key] = true
				crawled++
				next = append(next, link)
			}
		}
		level = next
	}
	if crawled == maxCrawlPages {
		gologger.Info().Msgf("Crawl of %s stopped at %d linked pages", start, maxCrawlPages)
	}
	return params
}

// readPages reads pages concurrently and returns them in order.
func (f *Fuzzer) readPages(urls []string) []page {
	pages := make([]page, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pages[i] = f.pages.get(input.EndpointKey(u), func() page { return f.readPage(u) })
		}()
	}
	wg.Wait()
	return pages
}

// readPage reads one page and extracts its parameters and links. A failure
// only skips extraction: the URL's own and wordlist parameters still run.
func (f *Fuzzer) readPage(pageURL string) page {
	if f.options.Renderer != nil {
		if pg, ok := f.renderPage(pageURL); ok {
			return pg
		}
	}
	release := f.acquire()
	resp, body, status, err := f.client.Get(pageURL)
	release()
	if err != nil {
		gologger.Warning().Msgf("Error fetching URL %s for extraction: %s", pageURL, err)
		return page{}
	}
	if status < 200 || status >= 500 {
		return page{}
	}

	html := string(body)
	c := f.collect(pageURL)
	// Hidden fields first: a name used by several fields counts as hidden.
	c.add(f.extractor.ExtractHiddenParameters(html, pageURL))
	c.add(f.extractor.ExtractParameters(html, pageURL))

	final := pageURL
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
		if u, err := url.Parse(pageURL); err == nil {
			c.page.offsite = !strings.EqualFold(u.Host, resp.Request.URL.Host)
		}
	}
	c.link(html, final)
	return c.done()
}

// collector gathers what one page contains, without duplicates.
type collector struct {
	f     *Fuzzer
	url   string
	page  page
	names map[string]bool
	seen  map[string]bool // links
}

func (f *Fuzzer) collect(pageURL string) *collector {
	return &collector{f: f, url: pageURL, names: make(map[string]bool), seen: make(map[string]bool)}
}

func (c *collector) add(params []models.ParameterInfo) {
	for _, p := range params {
		if c.names[p.Name] {
			continue
		}
		// Copies: names and values are slices of the body, and the cache
		// would keep all of it in memory.
		p.Name, p.Value = strings.Clone(p.Name), strings.Clone(p.Value)
		p.SourceURL = c.url // a shared script was read for another page
		c.names[p.Name] = true
		c.f.stats.AddParameter(p.Name, p.Type, c.url)
		c.page.params = append(c.page.params, p)
	}
}

// link adds the links of html, a page at base, if the crawl can go deeper.
func (c *collector) link(html, base string) {
	if c.f.options.CrawlDepth <= 1 {
		return
	}
	for _, link := range c.f.extractor.ExtractLinks(html, base) {
		if !c.seen[link] {
			c.seen[link] = true
			c.page.links = append(c.page.links, link)
		}
	}
}

func (c *collector) done() page {
	gologger.Debug().Msgf("Found %d parameters and %d links on %s", len(c.page.params), len(c.page.links), c.url)
	return c.page
}

// crawlable reports whether the crawler may follow link: same host as the
// input URL, not a static file, and nothing that looks like it changes state.
func crawlable(start *url.URL, link string) bool {
	u, err := url.Parse(link)
	if err != nil || (start.Scheme == "https" && u.Scheme != "https") {
		return false // http would send headers and cookies unencrypted
	}
	// The server sees the decoded query: do=%64elete is do=delete.
	query, err := url.QueryUnescape(u.RawQuery)
	return err == nil && strings.EqualFold(u.Host, start.Host) &&
		!utils.IsCommonFileExtension(link) && !unsafeLinkRegex.MatchString(u.Path+"?"+query)
}
