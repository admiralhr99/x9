package browser

import (
	"net/url"
	"strings"
	"testing"
)

// The user's headers and cookies hold sessions and tokens.
func TestHeadersStayOnTheOrigin(t *testing.T) {
	for _, c := range []struct {
		page, request string
		want          bool
	}{
		{"https://t.example/a", "https://t.example/b", true},
		{"https://t.example/", "https://T.example:443/b", true},
		{"http://t.example/", "https://t.example/", true}, // the usual upgrade
		{"https://t.example/", "http://t.example/", false},
		{"https://t.example/", "https://t.example:8443/", false},
		{"http://t.example:8080/", "https://t.example/", false},
		{"https://t.example/", "https://api.t.example/", false},
	} {
		page, _ := url.Parse(c.page)
		request, _ := url.Parse(c.request)
		if got := sameOrigin(page, request); got != c.want {
			t.Errorf("page %s, request %s: %v", c.page, c.request, got)
		}
	}
}

func TestHeadersDoNotReachAnotherPort(t *testing.T) {
	parallel(t)
	other := serve(t, map[string]string{"/lib.js": `window.lib = 1`}, nil)
	s := serve(t, map[string]string{"/": `<script src="` + other.URL + `/lib.js"></script>`}, nil)
	render(t, start(t, Options{Headers: map[string]string{"Authorization": "secret"}}), s.URL+"/")
	if r := other.request("/lib.js"); r == nil || r.Header.Get("Authorization") != "" {
		t.Errorf("missing, or credentials sent to another port: %v", r)
	}
}

func TestCookiesOfSecurePagesAreSecure(t *testing.T) {
	b := &Browser{cookies: [][2]string{{"sid", "abc"}, {"__Host-x", "1"}}}
	secure := func(page string) string {
		u, _ := url.Parse(page)
		var out []string
		for _, c := range b.cookiesFor(u) {
			if c.Secure {
				out = append(out, c.Name)
			}
		}
		return strings.Join(out, " ")
	}
	if got := secure("https://t.example/"); got != "sid __Host-x" {
		t.Errorf("https page: secure cookies %q", got)
	}
	if got := secure("http://t.example/"); got != "__Host-x" {
		t.Errorf("http page: secure cookies %q", got)
	}
}

func TestSandboxIsNotTurnedOffSilently(t *testing.T) {
	for _, c := range []struct {
		os      string
		uid     int
		off, ok bool
	}{
		{"linux", 0, false, false},
		{"linux", 0, true, true},
		{"linux", 1000, false, true},
		{"darwin", 0, false, true},
		{"windows", -1, false, true},
	} {
		if err := checkSandbox(c.os, c.uid, c.off); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}
