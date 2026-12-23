package utils

import (
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// IsCommonFileExtension checks if a URL has a common file extension
func IsCommonFileExtension(rawURL string) bool {
	extensions := []string{
		".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico",
		".css", ".js", ".woff", ".woff2", ".ttf", ".eot",
		".pdf", ".doc", ".docx", ".xls", ".xlsx", ".zip", ".rar",
		".mp3", ".mp4", ".avi", ".mov",
	}

	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return false
	}

	path := parsedURL.Path
	for _, ext := range extensions {
		if strings.HasSuffix(strings.ToLower(path), ext) {
			return true
		}
	}

	return false
}

// SameSite reports whether two hosts belong to the same registered domain.
func SameSite(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return true
	}
	if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
		return false
	}
	siteA, errA := publicsuffix.EffectiveTLDPlusOne(a)
	siteB, errB := publicsuffix.EffectiveTLDPlusOne(b)
	return errA == nil && errB == nil && siteA == siteB
}
