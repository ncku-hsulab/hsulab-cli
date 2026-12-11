package core

import (
	"context"
	"io"
	"net"

	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// errConnectUnavailable is returned when forwarding is not running on this daemon.
var errConnectUnavailable = &localapi.Problem{Code: "connect_unavailable", Message: "HsuLab Connect forwards are not running on this machine"}

// The methods below let the local API reach the forward manager. Hook: each one only forwards.

// ConnectStatus implements localapi.ConnectBackend.
func (a *API) ConnectStatus(ctx context.Context) (localapi.ConnectStatus, error) {
	if a.Connect == nil {
		return localapi.ConnectStatus{}, errConnectUnavailable
	}
	return a.Connect.ConnectStatus(ctx)
}

// ConnectSetAccess implements localapi.ConnectBackend.
func (a *API) ConnectSetAccess(ctx context.Context, req localapi.ConnectAccess) error {
	if a.Connect == nil {
		return errConnectUnavailable
	}
	return a.Connect.ConnectSetAccess(ctx, req)
}

// ConnectTrust implements localapi.ConnectBackend.
func (a *API) ConnectTrust(ctx context.Context, req localapi.ConnectTrust) error {
	if a.Connect == nil {
		return errConnectUnavailable
	}
	return a.Connect.ConnectTrust(ctx, req)
}

// ConnectSetService implements localapi.ConnectBackend.
func (a *API) ConnectSetService(ctx context.Context, req localapi.ConnectServiceToggle) error {
	if a.Connect == nil {
		return errConnectUnavailable
	}
	return a.Connect.ConnectSetService(ctx, req)
}

// ConnectSync implements localapi.ConnectSyncBackend: the relay resends the owner's AccessView on the
// current session. Without a session the request fails with relay_not_connected.
func (a *API) ConnectSync(context.Context) error {
	return a.Daemon.RequestAccessView()
}

// ConnectMachineAddress implements localapi.ConnectBackend.
func (a *API) ConnectMachineAddress(ctx context.Context, req localapi.ConnectMachineRef) (localapi.ConnectMachineAddress, error) {
	if a.Connect == nil {
		return localapi.ConnectMachineAddress{}, errConnectUnavailable
	}
	return a.Connect.ConnectMachineAddress(ctx, req)
}

// ConnectReleaseAddress implements localapi.ConnectBackend.
func (a *API) ConnectReleaseAddress(ctx context.Context, req localapi.ConnectMachineRef) error {
	if a.Connect == nil {
		return errConnectUnavailable
	}
	return a.Connect.ConnectReleaseAddress(ctx, req)
}

// ConnectPortListener implements localapi.ConnectPortBackend: the forward manager binds the owner port.
func (a *API) ConnectPortListener(ctx context.Context, req localapi.ConnectPortRequest) (net.Listener, error) {
	pb, ok := a.Connect.(localapi.ConnectPortBackend)
	if a.Connect == nil || !ok {
		return nil, errConnectUnavailable
	}
	return pb.ConnectPortListener(ctx, req)
}

// ConnectSSH implements localapi.ConnectBackend. Hook: SSH tunnels are opened by the forward manager.
func (a *API) ConnectSSH(ctx context.Context, machine, account string) (io.ReadWriteCloser, error) {
	if a.Connect == nil {
		return nil, errConnectUnavailable
	}
	return a.Connect.ConnectSSH(ctx, machine, account)
}
