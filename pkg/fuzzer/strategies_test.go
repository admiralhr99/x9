package fuzzer

import (
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/admiralhr99/x9/internal/models"
)

func urlsOf(rs []models.FuzzResult) []string {
	var out []string
	for _, r := range rs {
		out = append(out, r.URL)
	}
	sort.Strings(out)
	return out
}

// Regression: combine fuzzed every existing query param even when the -pt
// filter had removed it from params.
func TestCombineRespectsParamFilter(t *testing.T) {
	u, _ := url.Parse("https://t.com/p?a=1&b=2")
	params := []models.ParameterInfo{{Name: "b", Type: "hidden"}}
	got := (&CombineStrategy{ValueStrategy: "suffix"}).GenerateFuzzedURLs(u, params, []string{"X"})
	if len(got) != 1 || got[0].Parameter != "b" || got[0].ParameterType != "hidden" {
		t.Fatalf("got %+v, want only b", got)
	}
	if got[0].URL != "https://t.com/p?a=1&b=2X" {
		t.Errorf("url = %q", got[0].URL)
	}
}

// Regression: replace kept the original query and ignored -vs.
func TestReplaceDropsExistingQuery(t *testing.T) {
	u, _ := url.Parse("https://t.com/p?a=1&b=2")
	params := []models.ParameterInfo{{Name: "a"}, {Name: "x"}}
	got := urlsOf((&ReplaceStrategy{ValueStrategy: "suffix"}).GenerateFuzzedURLs(u, params, []string{"X"}))
	want := []string{"https://t.com/p?a=1X", "https://t.com/p?x=X"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// Regression: combine and add walked a map, so every run listed the URLs in a
// different order.
func TestOrderIsStable(t *testing.T) {
	u, _ := url.Parse("https://t.com/p?h=1&b=2&g=3&a=4&f=5")
	var params []models.ParameterInfo
	want := "h b g a f z y x"
	for _, n := range strings.Fields(want) {
		params = append(params, models.ParameterInfo{Name: n})
	}
	for _, name := range []string{"combine", "add", "replace"} {
		var got []string
		for _, r := range newStrategy(name, "suffix").GenerateFuzzedURLs(u, params, []string{"X"}) {
			got = append(got, r.Parameter)
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %v, want %s", name, got, want)
		}
	}
}
