//go:build linux

package metrics

import "github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"

// countedNIC counts interfaces backed by a device (physical or virtio), as the inventory lists them.
func countedNIC(name string) bool { return inventory.PhysicalNIC("/", name) }
