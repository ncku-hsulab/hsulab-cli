//go:build unix

package service

import (
	"context"
	"os/exec"
	"syscall"
)

// spawnDetached starts a command in its own session and does not wait for it. launchd ends a job's own process group
// when the job is unloaded, so a helper that unloads and reloads the job must not share it.
func spawnDetached(name string, args ...string) error {
	cmd := exec.CommandContext(context.Background(), name, args...) //nolint:gosec // fixed system tools with arguments the daemon built
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
