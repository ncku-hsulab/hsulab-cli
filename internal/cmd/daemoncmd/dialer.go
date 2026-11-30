package daemoncmd

import (
	"path/filepath"

	"github.com/ncku-hsulab/hsulab-connect-protocol/pkg/transport"
)

// newDialer returns the relay dialer: the QUIC, TCP and WebSocket race from hsulab-connect, with
// the per-network path memory kept in the daemon's state directory.
func newDialer(stateDir string) (transport.Dialer, error) {
	memory, err := transport.OpenPathMemory(filepath.Join(stateDir, "paths.json"))
	if err != nil {
		return nil, err
	}
	return &transport.Client{Memory: memory}, nil
}
