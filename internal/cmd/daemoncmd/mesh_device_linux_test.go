//go:build connect2 && linux

package daemoncmd

import (
	"path/filepath"
	"testing"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
)

func TestMeshLinuxWithoutTUN(t *testing.T) {
	dir := t.TempDir()
	c := new(mesh.Controller)
	configureLinuxDevice(c, 0, filepath.Join(dir, "absent"))
	if c.Device != nil || c.DNS != nil {
		t.Fatal("missing device still requested host routes")
	}
	configureLinuxDevice(c, 1000, dir)
	if c.Device != nil || c.DNS != nil {
		t.Fatal("unprivileged process requested host routes")
	}
	configureLinuxDevice(c, 0, dir)
	if c.Device == nil || c.DNS == nil {
		t.Fatal("an existing but invalid device must still report the host error")
	}
}
