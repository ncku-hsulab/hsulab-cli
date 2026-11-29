package route

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/ncku-hsulab/hsulab-cli/internal/cmdutil"
	"github.com/ncku-hsulab/hsulab-cli/internal/whoami"
)

// testServer is the built-in "who am I" service behind `hsulab expose --test`.
type testServer struct {
	server *whoami.Server
	http   *http.Server
	port   int
}

// startTestServer listens on a free port of addr (the address the gateway reaches) and
// verifies identity signatures against the signed-in Portal's published keys.
func startTestServer(f *cmdutil.Factory, addr netip.Addr) (*testServer, error) {
	manager, err := f.Auth()
	if err != nil {
		return nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		return nil, err
	}
	t := &testServer{server: &whoami.Server{Verifier: whoami.NewVerifier(manager.Portal, f.HTTP())}}
	t.port = listener.Addr().(*net.TCPAddr).Port
	t.http = &http.Server{Handler: t.server, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := t.http.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cmdutil.Status(f.IOStreams, "warning: the test server stopped: %v", err)
		}
	}()
	return t, nil
}

func (t *testServer) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = t.http.Shutdown(ctx)
}
