//go:build !unix

package browser

func alive(int) bool { return false }
