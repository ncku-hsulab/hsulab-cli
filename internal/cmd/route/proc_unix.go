//go:build !windows

package route

import (
	"errors"
	"syscall"
)

// processAlive reports whether pid is a running process (one we may signal or not).
func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// interruptProcess asks a running `hsulab service` to stop as Ctrl-C would.
func interruptProcess(pid int) error { return syscall.Kill(pid, syscall.SIGINT) }

// detachConsole is needed on Windows only.
func detachConsole() {}
