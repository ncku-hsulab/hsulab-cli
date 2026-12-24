//go:build connect2 && linux

package daemoncmd

import (
	"errors"
	"log/slog"
	"os"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func configureDevice(c *mesh.Controller) {
	configureLinuxDevice(c, os.Geteuid(), "/dev/net/tun")
}

// Only a missing device selects userspace mode. Other failures remain visible
// and must not silently change the host network configuration.
func configureLinuxDevice(c *mesh.Controller, uid int, path string) {
	if uid != 0 {
		return
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		slog.Warn("TUN absent: using userspace WireGuard for Connect dial and SSH only")
		return
	}
	c.Device = mesh.CreateLinuxTUN
	c.DNS = mesh.LinuxDNS
}
