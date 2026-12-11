package connectcmd

import (
	"context"
	"errors"
	"net"
	"runtime"
	"strconv"

	"github.com/ncku-hsulab/hsulab-cli/internal/clierr"
	"github.com/ncku-hsulab/hsulab-cli/internal/daemon/localapi"
)

// portBoundByDaemon is true where hsulabd opens the owner port listeners and passes them to the agent. On Unix the
// system lets only root bind ports below 1024, and only on the wildcard address; hsulabd is root and binds on the
// machine's own loopback address, so every port takes this one path, and the owner check sits in one place. Windows has
// no such rule, so the agent binds the address directly there.
const portBoundByDaemon = runtime.GOOS != "windows"

// openPortListener opens the listener of an owner port on the machine's address. It runs only once the relay session is
// up, so a port is never bound while it cannot be served.
func openPortListener(ctx context.Context, e portEntry, address string) (net.Listener, error) {
	port := strconv.Itoa(e.Port)
	if portBoundByDaemon {
		body := mustJSON(localapi.ConnectPortRequest{MachineID: e.MachineID, Port: e.Port})
		ln, err := newDaemon().PostListener(ctx, "connect/port-listener", body)
		if err != nil {
			return nil, listenError(err, address, port)
		}
		return ln, nil
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(address, port))
	if err != nil {
		return nil, listenError(err, address, port)
	}
	return ln, nil
}

// listenError turns a failed listen into the agent's error. A bind refused by the system or taken by another socket keeps
// its own code (local_port_in_use, local_port_permission, local_port_failed); any other failure is the daemon's.
func listenError(err error, address, port string) error {
	var p *localapi.Problem
	if errors.As(err, &p) {
		switch p.Code {
		case "local_port_in_use", "local_port_permission", "local_port_failed":
			return portListenError(p.Code, err, address, port)
		}
		return daemonError(err)
	}
	if portBoundByDaemon {
		return daemonError(err)
	}
	return portListenError(localapi.PortListenCode(err), err, address, port)
}

func portListenError(code string, err error, address, port string) error {
	return &clierr.Error{Exit: clierr.ExitError, Code: code, Message: msg.T(code, address+":"+port), Err: err}
}
