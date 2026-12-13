//go:build connect2 && !linux && !darwin && !windows

package daemoncmd

import (
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func configureDevice(c *mesh.Controller) {}
