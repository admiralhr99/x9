package fuzzer

import (
	"fmt"
	"strconv"
	"strings"
)

// StatusFilter is a set of response status ranges (-fs). Empty keeps everything.
type StatusFilter []statusRange

type statusRange struct{ min, max int }

// ParseStatusFilter parses a comma-separated list of codes and ranges, such as
// "200,301-399".
func ParseStatusFilter(spec string) (StatusFilter, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, nil
	}
	var f StatusFilter
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		lo, hi, isRange := strings.Cut(part, "-")
		if !isRange {
			hi = lo
		}
		r := statusRange{parseStatus(lo), parseStatus(hi)}
		if r.min == 0 || r.max == 0 || r.min > r.max {
			return nil, fmt.Errorf("invalid status code or range %q (example: 200,301-399)", part)
		}
		f = append(f, r)
	}
	return f, nil
}

// parseStatus returns 0 for anything but a three-digit status code.
func parseStatus(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 100 || n > 999 {
		return 0
	}
	return n
}

// Match reports whether a result with this status code is kept.
func (f StatusFilter) Match(code int) bool {
	if len(f) == 0 {
		return true
	}
	for _, r := range f {
		if code >= r.min && code <= r.max {
			return true
		}
	}
	return false
}
