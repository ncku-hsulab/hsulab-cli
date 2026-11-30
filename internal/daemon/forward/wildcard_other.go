//go:build !linux

package forward

// wildcardListening is false off Linux: macOS lets a loopback alias share a port with a wildcard
// listener, so the port_in_use_by_local_wildcard case does not arise there.
func wildcardListening(int) bool { return false }
