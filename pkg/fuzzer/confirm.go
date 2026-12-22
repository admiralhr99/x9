package fuzzer

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/projectdiscovery/gologger"

	"github.com/admiralhr99/x9/internal/models"
	"github.com/admiralhr99/x9/pkg/baseline"
)

// confirm checks that a changed response is the parameter's doing: it must
// change again, and differ from the response to a made-up parameter with the
// same payload. If those two are alike, the server blocks the client, dislikes
// the payload or shows the name of any parameter.
func (f *Fuzzer) confirm(page *url.URL, r models.FuzzResult, byName map[string]models.ParameterInfo, base *baseline.Baseline) bool {
	changes := func() (baseline.Probe, bool) {
		p, ok := f.probe(r)
		if !ok {
			return p, false
		}
		changed, _ := base.Compare(p.Status, p.BodyLen, 0)
		return p, changed
	}
	again, ok := changes()
	if !ok {
		return false
	}
	control, ok := f.probe(f.control(page, r, byName))
	if !ok {
		return false
	}
	if !base.StatusCodes[control.Status] {
		if _, warned := f.unstable.LoadOrStore(page.String(), true); !warned {
			gologger.Warning().Msgf("%s now answers a made-up parameter with status %d: the site may be blocking requests or the payload", page, control.Status)
		}
	}
	diff := again.BodyLen - control.BodyLen
	if again.Status == control.Status && max(diff, -diff) <= base.MaxLen-base.MinLen {
		return false
	}
	_, ok = changes() // a server with occasional errors can fail twice in a row
	return ok
}

// probe sends r and returns what the baseline compares. A failed request
// proves nothing.
func (f *Fuzzer) probe(r models.FuzzResult) (baseline.Probe, bool) {
	_, body, status, err := f.sendFuzz(r)
	if err != nil {
		gologger.Debug().Msgf("Could not check %s: %s", r.URL, err)
		return baseline.Probe{}, false
	}
	return baseline.Probe{Status: status, BodyLen: echoFreeLen(string(body), r)}, true
}

// control returns r with random parameter names of the same length.
func (f *Fuzzer) control(page *url.URL, r models.FuzzResult, byName map[string]models.ParameterInfo) models.FuzzResult {
	names := r.ChunkParams
	if len(names) == 0 {
		names = []string{r.Parameter}
	}
	params := make([]models.ParameterInfo, len(names))
	for i, n := range names {
		params[i] = models.ParameterInfo{Name: randomName(len(n)), Value: byName[n].Value}
	}
	if len(params) > 1 {
		return f.chunkRequest(page, params, r.Payload)
	}
	if v, ok := page.Query()[r.Parameter]; ok && len(v) > 0 {
		params[0].Value = v[0] // the payload was added to this
	}
	return f.generateFor(page, params, []string{r.Payload})[0]
}

// tooLarge are the answers to a request that is longer than a server accepts
// (IIS uses 404).
var tooLarge = []int{
	http.StatusBadRequest, http.StatusNotFound, http.StatusRequestEntityTooLarge,
	http.StatusRequestURITooLong, http.StatusRequestHeaderFieldsTooLarge,
}

// fitChunk returns how many parameters, at most size, the page accepts in one
// request. Without it a server with a lower limit answers every chunk with an
// error, and the parameters in it are never really tested.
func (f *Fuzzer) fitChunk(page *url.URL, size int) int {
	release := f.acquire()
	defer release()
	payload := ""
	for _, v := range f.options.FuzzValues {
		if len(v) > len(payload) {
			payload = v
		}
	}
	refused := func(size int) bool {
		params := make([]models.ParameterInfo, size)
		for i := range params {
			params[i].Name = randomName(12)
		}
		// The payload itself may be blocked, which is not about the size.
		_, _, status, err := f.sendFuzz(f.chunkRequest(page, params, strings.Repeat("1", len(url.QueryEscape(payload)))))
		return err != nil || slices.Contains(tooLarge, status)
	}
	if size <= 1 || !refused(size) {
		return size
	}
	if refused(1) { // it always answers like this
		return size
	}
	fits := size
	for fits > 1 {
		if fits /= 2; fits <= 1 || !refused(fits) {
			break
		}
	}
	gologger.Info().Msgf("%s refuses %d parameters per request, using %d", page, size, fits)
	return fits
}
