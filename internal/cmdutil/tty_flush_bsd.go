//go:build darwin || freebsd || netbsd || openbsd || dragonfly

package cmdutil

import "golang.org/x/sys/unix"

// flushTerminalInput drops the terminal's pending input (TIOCFLUSH with FREAD).
func flushTerminalInput(fd int) { _ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 1) }
