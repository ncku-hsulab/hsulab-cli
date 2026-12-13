//go:build connect2

package daemoncmd

import (
	"os"
	"runtime"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/mesh"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

func newMeshController(id *keys.Identity, store *policystore.Store, dir string, local func() string, tunnels *sshd.TunnelTable, key noise.Keypair) meshController {
	ctl := &mesh.Controller{Keys: &keys.MeshKeys{Identity: id}, Directory: store, StateDir: dir, Local: local, Direct: true, STUNServer: "stun.cloudflare.com:3478"}
	configureDevice(ctl)
	if ctl.Device != nil || (runtime.GOOS == "linux" && os.Geteuid() == 0) {
		ctl.SSH = &mesh.OwnerSSH{Store: store, Tunnels: tunnels, Noise: key}
	}
	return ctl
}

func configureMeshTrust(cache *directory.Cache, keys *directory.KeySet, store *policystore.Store) {
	cache.SetMeshSignerTrust(keys, store.RevokedKeys)
}
