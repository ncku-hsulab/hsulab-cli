//go:build !windows && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package cmdutil

// flushTerminalInput is not available here; a prompt still reads exactly one line.
func flushTerminalInput(int) {}
