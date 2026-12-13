//go:build !connect2

package daemoncmd

import (
	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/noise"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/directory"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/keys"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/policystore"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/sshd"
)

func newMeshController(id *keys.Identity, store *policystore.Store, dir string, local func() string, tunnels *sshd.TunnelTable, key noise.Keypair) meshController {
	return nil
}

func configureMeshTrust(*directory.Cache, *directory.KeySet, *policystore.Store) {}
