//go:build connect2 && windows

package daemoncmd

import (
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func configureDevice(c *mesh.Controller) { c.Device = mesh.CreateWindowsTUN }
