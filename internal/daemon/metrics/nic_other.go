//go:build !linux && !darwin

package metrics

import "strings"

// countedNIC counts every interface but loopback.
func countedNIC(name string) bool {
	l := strings.ToLower(name)
	return !strings.HasPrefix(l, "lo") && !strings.Contains(l, "loopback")
}

// listedNIC is an interface shown on its own: the counted ones.
func listedNIC(name string) bool { return countedNIC(name) }

const loopbackName = "lo"
