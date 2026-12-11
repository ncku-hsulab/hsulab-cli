package localapi

import (
	"context"
	"errors"
	"io/fs"
	"net"
)

// ConnectPortRequest is the body of POST /v1/connect/port-listener: the owner port to open on the loopback address
// hsulabd gave the machine. The caller never names an address.
type ConnectPortRequest struct {
	MachineID string `json:"machineId"`
	Port      int    `json:"port"`
}

// ConnectPortBackend is implemented by a daemon that opens owner-port listeners on the machines' own loopback
// addresses (POST /v1/connect/port-listener, Unix only). Only the owner account may ask; the daemon checks that.
type ConnectPortBackend interface {
	ConnectPortListener(ctx context.Context, req ConnectPortRequest) (net.Listener, error)
}

// PortListenCode classifies a failed listen with a stable code, the one the owner's agent reports:
// local_port_in_use when another socket holds the port, local_port_permission when the system refuses the bind
// (privileged ports below 1024 on Unix), and local_port_failed for anything else.
func PortListenCode(err error) string {
	switch {
	case errors.Is(err, addrInUse):
		return "local_port_in_use"
	case errors.Is(err, fs.ErrPermission):
		return "local_port_permission"
	}
	return "local_port_failed"
}
