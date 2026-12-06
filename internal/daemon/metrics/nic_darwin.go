//go:build darwin

package metrics

import "strings"

// countedNIC counts the en* interfaces (Ethernet, Wi-Fi, Thunderbolt Ethernet); loopback, VPN
// tunnels (utun), bridges and AWDL carry traffic the en* interfaces already count or none at all.
func countedNIC(name string) bool { return strings.HasPrefix(name, "en") }

// listedNIC is an interface shown on its own: anything but loopback.
func listedNIC(name string) bool { return !strings.HasPrefix(name, "lo") }

const loopbackName = "lo0"
