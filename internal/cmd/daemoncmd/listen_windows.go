//go:build windows

package daemoncmd

import (
	"net"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/core"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/service"
)

// listenLocal opens the named pipe for the owner's SID and Administrators.
func listenLocal(_ service.Layout, owner core.Settings) (net.Listener, error) {
	return localapi.ListenPipe(owner.OwnerSID)
}
