package utils

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// GenerateRandomString generates a random string of the given length
func GenerateRandomString(length int) (string, error) {
	bytes := make([]byte, length/2)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

// GetDomainFromURL extracts the domain from a URL
func GetDomainFromURL(rawURL string) (string, error) {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	return parsedURL.Hostname(), nil
}

// IsSubdomain checks if the given domain is a subdomain of the base domain
func IsSubdomain(domain, baseDomain string) bool {
	return strings.HasSuffix(domain, "."+baseDomain)
}

// GetUniqueItems returns unique items from a slice
func GetUniqueItems(items []string) []string {
	uniqueMap := make(map[string]bool)
	var uniqueItems []string

	for _, item := range items {
		if !uniqueMap[item] {
			uniqueMap[item] = true
			uniqueItems = append(uniqueItems, item)
		}
	}

	return uniqueItems
}

// ContainsAny checks if a string contains any of the given substrings
func ContainsAny(s string, substrings []string) bool {
	for _, substring := range substrings {
		if strings.Contains(s, substring) {
			return true
		}
	}
	return false
}

// IsURLValid checks if a URL is valid
func IsURLValid(rawURL string) bool {
	_, err := url.ParseRequestURI(rawURL)
	return err == nil
}

// SanitizeString sanitizes a string for safe use in URLs
func SanitizeString(s string) string {
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "<", "")
	s = strings.ReplaceAll(s, ">", "")
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "'", "")
	s = strings.ReplaceAll(s, ";", "")
	s = strings.ReplaceAll(s, "\\", "")
	s = strings.ReplaceAll(s, ")", "")
	s = strings.ReplaceAll(s, "(", "")
	return s
}

// URLEncodeWithoutSpecials URL encodes a string but preserves special chars used in payloads
func URLEncodeWithoutSpecials(s string) string {
	// Preserve these characters in payloads
	preserveChars := map[byte]bool{
		'<':  true,
		'>':  true,
		'"':  true,
		'\'': true,
		'/':  true,
	}

	var result strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if preserveChars[c] {
			result.WriteByte(c)
		} else {
			result.WriteString(url.QueryEscape(string(c)))
		}
	}

	return result.String()
}

// DecodeURL decodes a URL-encoded string
func DecodeURL(s string) (string, error) {
	return url.QueryUnescape(s)
}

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

// Min returns the minimum of two integers
func Min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Max returns the maximum of two integers
func Max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// HashString returns a simple hash of a string
func HashString(s string) string {
	if len(s) < 100 {
		return s
	}
	// Take samples from the beginning, middle and end
	return s[:30] + s[len(s)/2-15:len(s)/2+15] + s[len(s)-30:]
}

// IsInjectionPayload returns true if the string is an injection payload
func IsInjectionPayload(s string) bool {
	injectionMarkers := []string{
		"admiralinjected",
		"<b/",
		"'admiralinjected'",
		"\"admiralinjected\"",
	}

	return ContainsAny(s, injectionMarkers)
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
