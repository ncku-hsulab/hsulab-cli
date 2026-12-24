//go:build !windows

package smbcmd

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// hideInput turns off the echo of the terminal and returns how to turn it on again. Ctrl-C keeps working.
func hideInput(f *os.File) (func(), error) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return nil, err
	}
	hidden := *old
	hidden.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, setTermios, &hidden); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, setTermios, old) }, nil
}

// ownedByThisUser reports whether the file belongs to the account this process runs as: root, in the root step.
func ownedByThisUser(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
