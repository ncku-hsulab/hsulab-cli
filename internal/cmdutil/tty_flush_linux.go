//go:build linux

package cmdutil

import "golang.org/x/sys/unix"

// flushTerminalInput drops the terminal's pending input (tcflush TCIFLUSH).
func flushTerminalInput(fd int) { _ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH) }
