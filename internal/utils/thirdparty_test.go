package utils

import "testing"

func TestIsThirdParty(t *testing.T) {
	for host, want := range map[string]bool{
		"www.googletagmanager.com": true,
		"GoogleTagManager.com":     true,
		"connect.facebook.net":     true,
		"bat.bing.com":             true,
		// Hosts that sites serve their own code from.
		"static.xx.fbcdn.net":          false,
		"sf16.tiktokcdn-eu.com":        false,
		"www.bing.com":                 false,
		"static.licdn.com":             false,
		"notgoogletagmanager.com":      false,
		"googletagmanager.com.evil.io": false,
		"":                             false,
	} {
		if got := IsThirdParty(host); got != want {
			t.Errorf("IsThirdParty(%q) = %v", host, got)
		}
	}
}
