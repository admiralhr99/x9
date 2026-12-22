package fuzzer

import (
	"encoding/json"
	"net/url"
	"strings"

	"github.com/admiralhr99/x9/internal/models"
)

// generate builds the requests for one page. The URL's own parameters are
// always changed one at a time, so pages that need every parameter and value
// keep loading. With ChunkSize > 1 the added parameters (wordlist, reused,
// extracted) go ChunkSize per request, all carrying the same payload; a hit is
// later re-tested one parameter at a time (splitChunk).
func (f *Fuzzer) generate(page *url.URL, params []models.ParameterInfo) []models.FuzzResult {
	size := f.options.ChunkSize
	if size <= 1 {
		return f.generateFor(page, params, f.options.FuzzValues)
	}

	own := page.Query()
	var single, added []models.ParameterInfo
	for _, p := range params {
		if _, ok := own[p.Name]; ok {
			single = append(single, p)
		} else {
			added = append(added, p)
		}
	}

	results := f.generateFor(page, single, f.options.FuzzValues)
	for start := 0; start < len(added); start += size {
		chunk := added[start:min(start+size, len(added))]
		if len(chunk) == 1 {
			results = append(results, f.generateFor(page, chunk, f.options.FuzzValues)...)
			continue
		}
		for _, payload := range f.options.FuzzValues {
			results = append(results, f.chunkRequest(page, chunk, payload))
		}
	}
	return results
}

// generateFor builds one request per parameter and value with the configured
// generation strategy (query) or injection point (body, json, header).
func (f *Fuzzer) generateFor(page *url.URL, params []models.ParameterInfo, values []string) []models.FuzzResult {
	if len(params) == 0 {
		return nil
	}
	switch f.options.InjectPoint {
	case "", PointQuery:
		strategy := newStrategy(f.options.GenerationStrategy, f.options.ValueStrategy)
		results := strategy.GenerateFuzzedURLs(page, params, values)
		// Honour -X for query injection too (sendFuzz only switches off the
		// plain GET path when Method is set).
		if f.options.Method != "" {
			for i := range results {
				results[i].Method = f.options.Method
			}
		}
		return results
	default:
		return generateInjectionRequests(page, params, values,
			f.options.InjectPoint, f.options.ValueStrategy, f.options.Method)
	}
}

// chunkRequest puts every parameter of chunk into one request with payload.
// Added parameters have no original value, so every -vs gives the payload.
func (f *Fuzzer) chunkRequest(page *url.URL, chunk []models.ParameterInfo, payload string) models.FuzzResult {
	names := make([]string, len(chunk))
	for i, p := range chunk {
		names[i] = p.Name
	}
	r := models.FuzzResult{
		Parameter:       strings.Join(names, ","),
		ParameterType:   commonField(chunk, func(p models.ParameterInfo) string { return p.Type }),
		ParameterSource: commonField(chunk, func(p models.ParameterInfo) string { return p.SourceType }),
		Payload:         payload,
		ChunkParams:     names,
		Method:          f.options.Method,
	}

	switch f.options.InjectPoint {
	case "", PointQuery:
		u := *page
		q := page.Query()
		if f.options.GenerationStrategy == "replace" {
			q = url.Values{} // replace sends only the tested parameters
		}
		for _, n := range names {
			q.Set(n, payload)
		}
		u.RawQuery = q.Encode()
		r.URL = u.String()
	case PointBody:
		form := url.Values{}
		for _, n := range names {
			form.Set(n, payload)
		}
		r.URL, r.InjectPoint = page.String(), PointBody
		r.Method = methodOr(f.options.Method, "POST")
		r.Body = form.Encode()
		r.ContentType = "application/x-www-form-urlencoded"
	case PointJSON:
		obj := make(map[string]string, len(names))
		for _, n := range names {
			obj[n] = payload
		}
		b, _ := json.Marshal(obj) // map[string]string always marshals
		r.URL, r.InjectPoint = page.String(), PointJSON
		r.Method = methodOr(f.options.Method, "POST")
		r.Body = string(b)
		r.ContentType = "application/json"
	case PointHeader:
		r.URL, r.InjectPoint = page.String(), PointHeader
		r.Method = methodOr(f.options.Method, "GET")
		r.InjectHeader = r.Parameter
		r.ExtraHeaders = make(map[string]string, len(names))
		for _, n := range names {
			r.ExtraHeaders[n] = payload
		}
	}
	return r
}

// commonField returns the field's value if every parameter shares it, else "mixed".
func commonField(params []models.ParameterInfo, field func(models.ParameterInfo) string) string {
	v := field(params[0])
	for _, p := range params[1:] {
		if field(p) != v {
			return "mixed"
		}
	}
	return v
}
