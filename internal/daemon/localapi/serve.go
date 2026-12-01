package localapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"time"
)

// Serve runs the API on l until ctx is canceled. Connections from peers that fail the
// allowlist are closed before any HTTP is read (checked by the platform listener).
func Serve(ctx context.Context, l net.Listener, b Backend) error {
	srv := &http.Server{
		Handler:           Handler(b),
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
