package utils

import "testing"

func TestSameSite(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"www.example.com", "static.example.com", true},
		{"a.co.uk", "b.co.uk", false},
		{"Example.com", "example.COM", true},
		{"10.0.0.1", "10.1.0.1", false},
		{"127.0.0.1", "127.0.0.1", true},
		{"localhost", "localhost", true},
		{"localhost", "example.com", false},
		{"me.github.io", "you.github.io", false},
		{"[::1]", "[::1]", true},
	} {
		if got := SameSite(c.a, c.b); got != c.want {
			t.Errorf("SameSite(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
