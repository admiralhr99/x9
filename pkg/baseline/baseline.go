// Package baseline learns how a URL responds to arbitrary unknown parameters
// and detects when a candidate parameter makes the response differ — a
// parameter that changes the page or status without reflecting is a strong
// signal of a hidden/accepted parameter. This complements reflection-based
// detection, which misses parameters that never echo their value.
package baseline

import (
	"fmt"
	"sort"
)

// Probe is one learning response: its status code and body length.
type Probe struct {
	Status  int
	BodyLen int
}

// Baseline is the learned "normal" reaction to an unknown parameter.
type Baseline struct {
	StatusCodes map[int]bool // every status seen while learning
	MinLen      int          // smallest body length seen
	MaxLen      int          // largest body length seen
	Samples     int
}

// Learn builds a Baseline from n probes. fetch(i) performs probe i (typically a
// request to the target with a distinct random unknown parameter) and returns
// its Probe; a probe that returns an error is skipped. It fails only if every
// probe errored.
func Learn(n int, fetch func(i int) (Probe, error)) (*Baseline, error) {
	b := &Baseline{StatusCodes: make(map[int]bool), MinLen: -1}
	var lastErr error
	for i := 0; i < n; i++ {
		p, err := fetch(i)
		if err != nil {
			lastErr = err
			continue
		}
		b.add(p)
	}
	if b.Samples == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("all %d baseline probes failed: %w", n, lastErr)
		}
		return nil, fmt.Errorf("no baseline probes were run")
	}
	return b, nil
}

func (b *Baseline) add(p Probe) {
	b.StatusCodes[p.Status] = true
	if b.MinLen < 0 || p.BodyLen < b.MinLen {
		b.MinLen = p.BodyLen
	}
	if p.BodyLen > b.MaxLen {
		b.MaxLen = p.BodyLen
	}
	b.Samples++
}

// bandWidth is the natural length variance observed while learning.
func (b *Baseline) bandWidth() int { return b.MaxLen - b.MinLen }

// Compare reports whether a response differs from the baseline. injectedExtra
// is the number of bytes that only echo the request itself (its query string
// or injected pair); it is subtracted from bodyLen so that an endpoint echoing
// its own URL is not mistaken for a structural change. Probe lengths passed to
// Learn must have the same echo removed. The length check
// requires the adjusted length to fall outside the learned band widened by the
// band's own width, so natural variance never flags on its own.
func (b *Baseline) Compare(status, bodyLen, injectedExtra int) (bool, string) {
	if !b.StatusCodes[status] {
		return true, fmt.Sprintf("status %s -> %d", formatStatuses(b.StatusCodes), status)
	}
	adjusted := bodyLen - injectedExtra
	tol := b.bandWidth() // require exceeding natural variance by its own width
	if adjusted < b.MinLen-tol {
		return true, fmt.Sprintf("length %d below baseline [%d,%d]", adjusted, b.MinLen, b.MaxLen)
	}
	if adjusted > b.MaxLen+tol {
		return true, fmt.Sprintf("length %d above baseline [%d,%d]", adjusted, b.MinLen, b.MaxLen)
	}
	return false, ""
}

func formatStatuses(set map[int]bool) string {
	codes := make([]int, 0, len(set))
	for c := range set {
		codes = append(codes, c)
	}
	sort.Ints(codes)
	switch len(codes) {
	case 0:
		return "none"
	case 1:
		return fmt.Sprintf("%d", codes[0])
	default:
		return fmt.Sprintf("%v", codes)
	}
}
