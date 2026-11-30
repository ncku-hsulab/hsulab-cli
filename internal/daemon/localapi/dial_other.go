//go:build !darwin && !linux && !windows

package localapi

import (
	"context"
	"net"
)

func dialer(path string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		return nil, ErrNoDaemon
	}
}
