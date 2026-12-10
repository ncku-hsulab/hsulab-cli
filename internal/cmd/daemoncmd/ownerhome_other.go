//go:build !darwin && !linux

package daemoncmd

// ownerHome is not used on Windows, where the per-user copy is not linked.
func ownerHome(OwnerIdentity) (string, error) { return "", nil }
