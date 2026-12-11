//go:build windows

package localapi

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

// PipeName is the local API named pipe.
const PipeName = `\\.\pipe\hsulabd`

// ListenPipe creates the named pipe with an SDDL that grants access only to the machine owner's
// SID and to Administrators (and LocalSystem, the daemon itself). Every other account is denied
// by the pipe's security descriptor before any connection is accepted.
func ListenPipe(ownerSID string) (net.Listener, error) {
	return listenPipeAt(PipeName, ownerSID)
}

// listenPipeAt is ListenPipe for any pipe name; tests use a private name so they never touch a
// running daemon's pipe.
func listenPipeAt(name, ownerSID string) (net.Listener, error) {
	if ownerSID == "" {
		return nil, errors.New("owner SID is required for the named pipe")
	}
	sddl := "D:P(A;;GA;;;" + ownerSID + ")(A;;GA;;;BA)(A;;GA;;;SY)"
	ln, err := winio.ListenPipe(name, &winio.PipeConfig{SecurityDescriptor: sddl, MessageMode: false})
	if err != nil {
		return nil, err
	}
	return pipeListener{Listener: ln, ownerSID: ownerSID}, nil
}

func dialer(path string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		timeout := 3 * time.Second
		if deadline, ok := ctx.Deadline(); ok {
			timeout = time.Until(deadline)
		}
		return winio.DialPipe(path, &timeout)
	}
}
