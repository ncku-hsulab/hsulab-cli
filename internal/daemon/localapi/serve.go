package localapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// MeshDialConfig connects the local owner endpoint to the verified mesh
// directory. DialContext must never delegate to system DNS or the host network.
type MeshDialConfig struct {
	OwnerUID    int
	OwnerSID    string
	DialContext func(context.Context, string, string) (net.Conn, error)
}

// Serve runs the API on l until ctx is canceled. Connections from peers that fail the
// allowlist are closed before any HTTP is read (checked by the platform listener).
func Serve(ctx context.Context, l net.Listener, b Backend, mesh ...MeshDialConfig) error {
	srv := &http.Server{
		Handler:           handlerWithMesh(b, mesh),
		ConnContext:       connContext,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err := srv.Serve(l)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
