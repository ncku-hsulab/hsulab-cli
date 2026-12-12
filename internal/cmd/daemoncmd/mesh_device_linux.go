//go:build connect2 && linux

package daemoncmd

import (
	"os"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func configureDevice(c *mesh.Controller) {
	if os.Geteuid() == 0 {
		c.Device = mesh.CreateLinuxTUN
	}
}
