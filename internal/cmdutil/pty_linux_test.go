//go:build linux

package cmdutil

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// ptySlaveName unlocks the master and returns the slave's path.
func ptySlaveName(master int) (string, error) {
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		return "", err
	}
	n, err := unix.IoctlGetInt(master, unix.TIOCGPTN)
	if err != nil {
		return "", err
	}
	return "/dev/pts/" + strconv.Itoa(n), nil
}
