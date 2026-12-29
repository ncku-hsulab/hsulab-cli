//go:build connect2 && windows

package daemoncmd

import (
	"context"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func configureDevice(c *mesh.Controller) {
	c.Device = mesh.CreateWindowsTUN
	c.DNS = mesh.WindowsDNS
}

func cleanupMeshDNS(ctx context.Context, h Host) error {
	if h.Root != "" || h.GOOS != "windows" {
		return nil
	}
	return mesh.CleanupWindowsDNS(ctx)
}
