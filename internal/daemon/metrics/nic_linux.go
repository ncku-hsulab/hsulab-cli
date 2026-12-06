//go:build linux

package metrics

import (
	"strings"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/inventory"
)

// countedNIC counts interfaces backed by a device (physical or virtio), as the inventory lists them.
func countedNIC(name string) bool { return inventory.PhysicalNIC("/", name) }

// listedNIC is an interface shown on its own: anything but loopback and the host end of a
// container's veth pair (one per container; the bridge they join is listed).
func listedNIC(name string) bool { return name != "lo" && !strings.HasPrefix(name, "veth") }

const loopbackName = "lo"
