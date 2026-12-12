//go:build connect2 && !unix

package sshd

import (
	"context"
	"net"
)

// ServeOverlay is unavailable on platforms without the Unix principals helper.
func ServeOverlay(context.Context, *net.TCPConn) error { return ErrPortalCertUnsupported }
