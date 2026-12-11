//go:build darwin || linux

package daemoncmd

import (
	"net"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// listenLocal opens the local API socket for the owner's account and root.
func listenLocal(layout service.Layout, owner core.Settings) (net.Listener, error) {
	return localapi.ListenUnix(layout.Endpoint, localapi.Allowlist{UIDs: []int{owner.OwnerUID}, OwnerUID: owner.OwnerUID})
}
