//go:build !(darwin || linux)

package localapi

import (
	"context"
	"errors"
	"net"
	"net/http"
)

// registerPortListener is a no-op where the listening socket cannot be passed (Windows binds in the agent).
func registerPortListener(*http.ServeMux, ConnectPortBackend) {}

// PostListener is unavailable on this platform: the owner agent binds its own listeners here.
func (c *Client) PostListener(context.Context, string, []byte) (net.Listener, error) {
	return nil, errors.New("hsulabd passes listening sockets only on Unix")
}
