package fuzzer

import (
	"encoding/json"
	"net/url"

	"github.com/admiralhr99/x9/internal/models"
)

// Injection points for the payload.
const (
	PointQuery  = "query"
	PointBody   = "body"
	PointJSON   = "json"
	PointHeader = "header"
)

// generateInjectionRequests builds fuzz requests that place the payload
// somewhere other than the query string: a form body, a JSON body, or a
// request header. The URL keeps its original query parameters so the endpoint
// still routes and renders normally. method overrides the default verb
// (POST for body/json, GET for headers) when non-empty.
func generateInjectionRequests(parsedURL *url.URL, params []models.ParameterInfo, fuzzValues []string, point, valueStrategy, method string) []models.FuzzResult {
	existing := map[string]string{}
	for k, v := range parsedURL.Query() {
		if len(v) > 0 {
			existing[k] = v[0]
		} else {
			existing[k] = ""
		}
	}

	baseURL := parsedURL.String()
	var results []models.FuzzResult
	for _, p := range params {
		original, ok := existing[p.Name]
		if !ok {
			original = p.Value
		}
		for _, fuzz := range fuzzValues {
			value := applyValueStrategy(original, fuzz, valueStrategy)
			r := models.FuzzResult{
				URL:           baseURL,
				Parameter:     p.Name,
				ParameterType: p.Type,
				Payload:       fuzz,
				InjectPoint:   point,
			}
			switch point {
			case PointBody:
				r.Method = methodOr(method, "POST")
				form := url.Values{p.Name: {value}}
				r.Body = form.Encode()
				r.ContentType = "application/x-www-form-urlencoded"
			case PointJSON:
				r.Method = methodOr(method, "POST")
				r.Body = jsonObject(p.Name, value)
				r.ContentType = "application/json"
			case PointHeader:
				r.Method = methodOr(method, "GET")
				r.InjectHeader = p.Name
				r.ExtraHeaders = map[string]string{p.Name: value}
			default:
				continue
			}
			results = append(results, r)
		}
	}
	return results
}

func methodOr(method, fallback string) string {
	if method != "" {
		return method
	}
	return fallback
}

// jsonObject builds a single-key JSON object with both key and value properly
// escaped, e.g. {"redirect":"\"<b/marker"}.
func jsonObject(key, value string) string {
	k, _ := json.Marshal(key)
	v, _ := json.Marshal(value)
	return "{" + string(k) + ":" + string(v) + "}"
}
