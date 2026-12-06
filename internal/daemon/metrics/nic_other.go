//go:build !linux && !darwin

package metrics

import "strings"

// countedNIC counts every interface but loopback.
func countedNIC(name string) bool {
	l := strings.ToLower(name)
	return !strings.HasPrefix(l, "lo") && !strings.Contains(l, "loopback")
}
