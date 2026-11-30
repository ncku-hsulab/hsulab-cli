//go:build !windows

package daemoncmd

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// serviceMain runs fn until the process is told to stop: launchd and systemd send SIGTERM.
func serviceMain(parent context.Context, fn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}
